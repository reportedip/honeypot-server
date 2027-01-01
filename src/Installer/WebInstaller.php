<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Installer;

use ReportedIp\Honeypot\Admin\Panel;
use ReportedIp\Honeypot\Admin\ProxyCheck;
use ReportedIp\Honeypot\Content\ContentRepository;
use ReportedIp\Honeypot\Content\WordPressDefaults;
use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Core\Response;
use ReportedIp\Honeypot\Persistence\Database;
use ReportedIp\Honeypot\Persistence\Whitelist;

/**
 * Web installer, shown as long as config/config.php is missing.
 *
 * Everybody can open the website at that time, so the form only appears after
 * the visitor entered the token from data/setup-token.txt. That proves access
 * to the server. Until then the page does not say what is being installed.
 */
class WebInstaller
{
    private const DEFAULT_OPENAI_URL = 'https://api.openai.com/v1';
    private const MIN_PASSWORD_LENGTH = 12;

    /** First path segments that scanners try, or that the emulated CMS uses itself. */
    private const RESERVED_PATHS = [
        'admin', 'administrator', 'login', 'user', 'users', 'wp-admin', 'wp-login.php', 'wp-content', 'wp-includes', 'wp-json',
    ];

    private string $configFile;
    private string $dataDir;
    private string $tokenFile;

    public function __construct(string $baseDir)
    {
        $this->configFile = $baseDir . '/config/config.php';
        $this->dataDir = $baseDir . '/data';
        $this->tokenFile = $this->dataDir . '/setup-token.txt';
    }

    public function run(): void
    {
        $this->respond($_SERVER['REQUEST_METHOD'] ?? 'GET', $_POST)->send();
    }

    /**
     * @param array<string, mixed> $post
     */
    public function respond(string $method, array $post): Response
    {
        // One at a time: a second click must not meet a half-made installation.
        $lock = @fopen($this->dataDir . '/install.lock', 'c');
        if ($lock !== false) {
            flock($lock, LOCK_EX);
        }

        if (file_exists($this->configFile)) {
            return (new Response())->redirect('/');
        }

        // A lost config.php must not hand the recorded data to the next visitor.
        if (file_exists($this->dataDir . '/honeypot.sqlite')) {
            error_log('[honeypot] config/config.php is missing, but data/honeypot.sqlite exists. '
                . 'Restore config.php, or move the database away to install again.');

            return (new Response())->setStatusCode(503)->setContentType('text/plain; charset=utf-8')
                ->setHeader('Retry-After', '3600')->setBody('Service Unavailable');
        }

        // Arrays instead of strings count as missing.
        $post = array_map(static fn (mixed $value): string => is_string($value) ? $value : '', $post);

        $problem = $this->prepare();
        if ($problem !== '') {
            return $this->page('setup_token', ['error' => $problem, 'blocked' => true], 503);
        }

        $token = trim($post['setup_token'] ?? '');
        if ($method !== 'POST' || !hash_equals(trim((string) file_get_contents($this->tokenFile)), $token)) {
            return $this->page('setup_token', [
                'error'   => $method === 'POST' ? 'This is not the token from data/setup-token.txt.' : '',
                'blocked' => false,
            ]);
        }

        // The form was not sent yet, only the token.
        if (!isset($post['admin_path'])) {
            return $this->form([], [
                'setup_token' => $token,
                'admin_path'  => '/' . bin2hex(random_bytes(5)),
            ]);
        }

        $errors = $this->validate($post);
        if ($errors !== []) {
            return $this->form($errors, $post);
        }

        try {
            $this->install($post);
        } catch (\Throwable $e) {
            // Without this, the half-made database would block the next attempt.
            array_map('unlink', glob($this->dataDir . '/honeypot.sqlite*') ?: []);

            return $this->form(['install' => 'The installation failed: ' . $e->getMessage()], $post);
        }

        return $this->page('setup_done', [
            'admin_path' => $this->adminPath($post),
            'proxy'      => self::proxyToTrust($post),
        ]);
    }

    /**
     * Create the data directory and the token.
     *
     * @return string What prevents the installation, '' when nothing does.
     */
    private function prepare(): string
    {
        if (!is_dir($this->dataDir)) {
            @mkdir($this->dataDir, 0775, true);
        }
        foreach ([$this->dataDir, dirname($this->configFile)] as $dir) {
            if (!is_dir($dir) || !is_writable($dir)) {
                return 'The folder ' . basename($dir) . ' must exist and be writable for the web server. Change this, then reload the page.';
            }
        }

        // Before the token exists, so that it can never be fetched.
        if (!file_exists($this->dataDir . '/.htaccess')) {
            file_put_contents($this->dataDir . '/.htaccess', "Require all denied\n<IfModule !mod_authz_core.c>\n    Order deny,allow\n    Deny from all\n</IfModule>\n");
        }
        if (!file_exists($this->dataDir . '/index.php')) {
            file_put_contents($this->dataDir . '/index.php', "<?php\nhttp_response_code(403);\n");
        }

        // Mode x: of two simultaneous first visits only one writes a token.
        $handle = @fopen($this->tokenFile, 'x');
        if ($handle !== false) {
            fwrite($handle, bin2hex(random_bytes(16)) . "\n");
            fclose($handle);
            @chmod($this->tokenFile, 0640);
        }

        return strlen(trim((string) @file_get_contents($this->tokenFile))) >= 32
            ? ''
            : 'The file data/setup-token.txt cannot be read or is damaged. Delete it, then reload the page.';
    }

    /**
     * @param array<string, string> $post
     * @return array<string, string> Field => message.
     */
    private function validate(array $post): array
    {
        $errors = [];

        $missing = array_keys(array_filter(self::requirements(), static fn (bool $ok): bool => !$ok));
        if ($missing !== []) {
            $errors['install'] = 'This server lacks: ' . implode(', ', $missing) . '.';
        }
        if (!preg_match('/^\S+$/', trim($post['api_key'] ?? ''))) {
            $errors['api_key'] = 'Enter your Community Access Key, without spaces.';
        }
        if (!in_array($post['cms_profile'] ?? '', ['wordpress', 'drupal', 'joomla'], true)) {
            $errors['cms_profile'] = 'Choose one of the listed systems.';
        }

        $invalid = array_filter(self::trustedProxies($post), static fn (string $proxy): bool => !Whitelist::isIpOrRange($proxy));
        if ($invalid !== []) {
            $errors['trusted_proxies'] = 'Enter IP addresses such as 10.0.0.2 or ranges such as 10.0.0.0/24, separated by commas.';
        }

        $path = $this->adminPath($post);
        if (!preg_match('#^/[A-Za-z0-9_-]{3,}(/[A-Za-z0-9_-]+)*$#', $path)) {
            $errors['admin_path'] = 'Use at least three letters, digits, hyphens or underscores.';
        } elseif (in_array(strtolower(explode('/', $path)[1]), self::RESERVED_PATHS, true)) {
            $errors['admin_path'] = 'Attackers try this address. Choose one that nobody can guess.';
        }

        $password = $post['admin_password'] ?? '';
        if (mb_strlen($password) < self::MIN_PASSWORD_LENGTH) {
            $errors['admin_password'] = 'The password needs at least ' . self::MIN_PASSWORD_LENGTH . ' characters.';
        } elseif (strlen($password) > 72) {
            $errors['admin_password'] = 'The password is too long: bcrypt only uses the first 72 bytes.';
        }

        $url = trim($post['openai_base_url'] ?? '');
        if (trim($post['openai_key'] ?? '') !== '' && $url !== '' && $url !== self::DEFAULT_OPENAI_URL && !self::isPublicHttpsUrl($url)) {
            $errors['openai_base_url'] = 'Enter an https:// address of a public server.';
        }

        return $errors;
    }

    /**
     * @return array<string, bool>
     */
    private static function requirements(): array
    {
        return [
            'PHP 8.2 or newer'    => PHP_VERSION_ID >= 80200,
            'PHP extension pdo_sqlite' => extension_loaded('pdo_sqlite'),
            'PHP extension curl'  => extension_loaded('curl'),
            'PHP extension mbstring' => extension_loaded('mbstring'),
        ];
    }

    /**
     * Whether the URL uses https and every address of its host is public. Keeps
     * the content generator from being pointed at the internal network.
     */
    private static function isPublicHttpsUrl(string $url): bool
    {
        $parts = parse_url($url);
        if (!is_array($parts) || strtolower($parts['scheme'] ?? '') !== 'https' || isset($parts['user']) || !isset($parts['host'])) {
            return false;
        }

        $host = trim($parts['host'], '[]');
        $addresses = [$host];
        if (filter_var($host, FILTER_VALIDATE_IP) === false) {
            $addresses = array_merge(
                gethostbynamel($host) ?: [],
                array_column(@dns_get_record($host, DNS_AAAA) ?: [], 'ipv6')
            );
        }

        return $addresses !== [] && array_filter(
            $addresses,
            static fn (string $ip): bool => filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_GLOBAL_RANGE) === false
        ) === [];
    }

    /**
     * @param array<string, string> $post
     */
    private function adminPath(array $post): string
    {
        return '/' . trim($post['admin_path'] ?? '', "/ \t\r\n");
    }

    /**
     * Address of a reverse proxy that is missing in trusted_proxies.
     *
     * @param array<string, string> $post
     */
    private static function proxyToTrust(array $post): ?string
    {
        return ProxyCheck::missingProxy(new Request($_SERVER), self::trustedProxies($post));
    }

    /**
     * The proxies that the operator named.
     *
     * @param array<string, string> $post
     * @return list<string>
     */
    private static function trustedProxies(array $post): array
    {
        return preg_split('/[\s,]+/', $post['trusted_proxies'] ?? '', -1, PREG_SPLIT_NO_EMPTY) ?: [];
    }

    /**
     * @param array<string, string> $post Validated form.
     */
    private function install(array $post): void
    {
        $language = ($post['content_language'] ?? '') === 'de' ? 'de' : 'en';

        if (!is_dir($this->dataDir . '/cache')) {
            mkdir($this->dataDir . '/cache', 0775);
        }

        $db = new Database($this->dataDir . '/honeypot.sqlite');
        $db->initialize();

        $whitelist = new Whitelist($db);
        foreach (array_unique(array_filter(['127.0.0.1', '::1', $_SERVER['SERVER_ADDR'] ?? ''])) as $ip) {
            $whitelist->add($ip, 'This server (added by the installer)');
        }
        if ($post['cms_profile'] === 'wordpress') {
            WordPressDefaults::seedIfNeeded(new ContentRepository($db), $this->dataDir, $language);
        }

        // Last step: from now on the honeypot answers instead of the installer.
        $this->writeConfig($post, $language);
        @unlink($this->tokenFile);
    }

    /**
     * @param array<string, string> $post
     */
    private function writeConfig(array $post, string $language): void
    {
        $values = [
            'api_key'                   => trim($post['api_key']),
            'api_url'                   => 'https://reportedip.com/wp-json/reportedip/v2/report',
            'cms_profile'               => $post['cms_profile'],
            'admin_path'                => $this->adminPath($post),
            'admin_password_hash'       => password_hash($post['admin_password'], PASSWORD_BCRYPT),
            'db_path'                   => null, // relative to the file, see below
            'rate_limit_per_ip'         => 10,
            'category_cooldown_minutes' => 15,
            'report_rate_limit'         => 60,
            'report_batch_size'         => 10,
            'queue_mode'                => 'web',
            'trusted_proxies'           => self::trustedProxies($post),
            'log_retention_days'        => 90,
            'ca_bundle'                 => '',
            'openai_api_key'            => trim($post['openai_key'] ?? ''),
            'openai_base_url'           => trim($post['openai_base_url'] ?? '') ?: self::DEFAULT_OPENAI_URL,
            'openai_model'              => trim($post['openai_model'] ?? '') ?: 'gpt-4o-mini',
            'content_language'          => $language,
            'content_niche'             => '',
            'auto_update'               => true,
            'update_check_interval'     => 10800,
        ];
        if ($values['openai_api_key'] === '') {
            $values['openai_base_url'] = self::DEFAULT_OPENAI_URL; // not validated without a key
        }

        $code = "<?php\n\ndeclare(strict_types=1);\n\n// Written by the installer. All settings are explained in config.example.php.\n\nreturn [\n";
        foreach ($values as $key => $value) {
            $code .= "    '$key' => " . match (true) {
                $key === 'db_path' => "__DIR__ . '/../data/honeypot.sqlite'",
                is_array($value)   => '[' . implode(', ', array_map(static fn (string $v): string => var_export($v, true), $value)) . ']',
                default            => var_export($value, true),
            } . ",\n";
        }
        $code .= "];\n";

        // Swapped in as a whole: a visitor must never load half a file.
        $temporary = $this->configFile . '.tmp';
        if (file_put_contents($temporary, $code) !== strlen($code) || !rename($temporary, $this->configFile)) {
            @unlink($temporary);
            throw new \RuntimeException('config/config.php could not be written.');
        }
    }

    /**
     * @param array<string, string> $errors
     * @param array<string, string> $values
     */
    private function form(array $errors, array $values): Response
    {
        return $this->page('setup', [
            'errors'       => $errors,
            'values'       => $values + ['openai_base_url' => self::DEFAULT_OPENAI_URL, 'openai_model' => 'gpt-4o-mini'],
            'requirements' => self::requirements(),
            'proxy'        => self::proxyToTrust($values),
            'min_password' => self::MIN_PASSWORD_LENGTH,
        ], $errors === [] ? 200 : 422);
    }

    /**
     * @param array<string, mixed> $vars
     */
    private function page(string $template, array $vars, int $status = 200): Response
    {
        $nonce = base64_encode(random_bytes(16));
        $response = (new Response())->setStatusCode($status)->setContentType('text/html; charset=utf-8');
        foreach (Panel::securityHeaders($nonce) as $name => $value) {
            $response->setHeader($name, $value);
        }

        return $response->renderTemplate(
            dirname(__DIR__, 2) . '/templates/admin/' . $template . '.php',
            $vars + ['nonce' => $nonce, 'retention_days' => 90]
        );
    }
}
