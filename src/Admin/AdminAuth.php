<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Admin;

use ReportedIp\Honeypot\Core\Config;
use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Network\CidrMatcher;
use ReportedIp\Honeypot\Network\IpResolver;
use ReportedIp\Honeypot\Persistence\Whitelist;

/**
 * Admin panel authentication handler.
 *
 * Manages session-based authentication for the honeypot admin panel
 * using bcrypt password verification against the configured hash.
 */
final class AdminAuth
{
    private const SESSION_KEY = 'hp_admin_auth';
    public const SESSION_LIFETIME = 3600; // 1 hour
    private const COOKIE_NAME = 'hp_session';
    private const MAX_LOGIN_ATTEMPTS = 5;
    private const MAX_ATTEMPTS_TOTAL = 100; // failed attempts of all networks together
    private const LOCKOUT_WINDOW = 900; // 15 minutes
    private const ALL_NETWORKS = '*';

    private Config $config;

    /**
     * @param Whitelist|null $whitelist Its addresses are exempt from the limit of all networks together.
     */
    public function __construct(Config $config, private readonly ?Whitelist $whitelist = null)
    {
        $this->config = $config;
    }

    /**
     * Check if the current request is authenticated.
     */
    public function isAuthenticated(Request $request): bool
    {
        $this->ensureSession();

        if (!isset($_SESSION[self::SESSION_KEY])) {
            return false;
        }

        $sessionData = $_SESSION[self::SESSION_KEY];

        // Check session expiry
        if (!isset($sessionData['expires']) || $sessionData['expires'] < time()) {
            $this->logout();
            return false;
        }

        // Check IP binding (prevent session hijacking)
        if (isset($sessionData['ip']) && $sessionData['ip'] !== $request->getIp()) {
            $this->logout();
            return false;
        }

        return true;
    }

    /**
     * Seconds until the given IP may try again, 0 when it is not locked out.
     */
    public function getLockoutRemaining(string $ip): int
    {
        return $this->withAttempts(fn (array &$attempts): int => $this->lockoutOf($attempts, $ip));
    }

    /**
     * Attempt to log in with the given password.
     *
     * Returns true if authentication succeeds.
     */
    public function login(string $password, Request $request): bool
    {
        $hash = (string) $this->config->get('admin_password_hash', '');

        if ($hash === '') {
            return false;
        }

        // Count the attempt before checking the password: parallel requests
        // cannot get more guesses than one after the other.
        $network = self::networkOf($request->getIp());
        $allowed = $this->withAttempts(function (array &$attempts) use ($request, $network): bool {
            if ($this->lockoutOf($attempts, $request->getIp()) > 0) {
                return false;
            }
            foreach ([$network, self::ALL_NETWORKS] as $key) {
                $attempts[$key] = ['count' => ($attempts[$key]['count'] ?? 0) + 1, 'last' => time()];
            }
            return true;
        });

        if (!$allowed) {
            return false;
        }

        if (!password_verify($password, $hash)) {
            // Add a small delay to mitigate brute force
            usleep(random_int(200000, 500000));
            return false;
        }

        $this->withAttempts(static function (array &$attempts) use ($network): void {
            if (isset($attempts[$network], $attempts[self::ALL_NETWORKS])) {
                $attempts[self::ALL_NETWORKS]['count'] -= $attempts[$network]['count'];
                unset($attempts[$network]);
            }
        });

        $this->ensureSession();

        // Regenerate session ID on login to prevent fixation
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_regenerate_id(true);
            unset($_SESSION['csrf_token']);
        }

        $_SESSION[self::SESSION_KEY] = [
            'authenticated' => true,
            'ip'            => $request->getIp(),
            'expires'       => time() + self::SESSION_LIFETIME,
            'created'       => time(),
        ];

        return true;
    }

    /**
     * Destroy the current session and log out.
     */
    public function logout(): void
    {
        $this->ensureSession();

        // Clear all session data
        $_SESSION = [];

        // Delete session cookie
        if (ini_get('session.use_cookies')) {
            $params = session_get_cookie_params();
            setcookie(
                session_name(),
                '',
                time() - 42000,
                $params['path'],
                $params['domain'],
                $params['secure'],
                $params['httponly']
            );
        }

        if (session_status() === PHP_SESSION_ACTIVE) {
            session_destroy();
        }
    }

    /**
     * Extend the session expiry for active users.
     */
    public function touch(): void
    {
        if (isset($_SESSION[self::SESSION_KEY])) {
            $_SESSION[self::SESSION_KEY]['expires'] = time() + self::SESSION_LIFETIME;
        }
    }

    /**
     * Check if admin authentication is configured.
     */
    public function isConfigured(): bool
    {
        return (string) $this->config->get('admin_password_hash', '') !== '';
    }

    /**
     * Start or resume a session.
     */
    private function ensureSession(): void
    {
        if (session_status() === PHP_SESSION_NONE) {
            // Secure session settings
            $adminPath = $this->config->get('admin_path', '/_hp_admin');

            session_set_cookie_params([
                'lifetime' => 0, // the server ends the session, an hour after the last request
                'path'     => $adminPath,
                'secure'   => $this->isHttps(),
                'httponly'  => true,
                'samesite'  => 'Strict',
            ]);

            session_name(self::COOKIE_NAME);
            session_start();
        }
    }

    /**
     * Detect if the current request is over HTTPS.
     * Only trusts X-Forwarded-Proto header if the request comes from a trusted proxy.
     */
    private function isHttps(): bool
    {
        if (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') {
            return true;
        }
        if (isset($_SERVER['SERVER_PORT']) && (int) $_SERVER['SERVER_PORT'] === 443) {
            return true;
        }

        // Only trust forwarded headers from Cloudflare and configured proxies
        if (isset($_SERVER['HTTP_X_FORWARDED_PROTO']) && $_SERVER['HTTP_X_FORWARDED_PROTO'] === 'https') {
            return CidrMatcher::matchesAny(
                (string) ($_SERVER['REMOTE_ADDR'] ?? ''),
                [...(array) $this->config->get('trusted_proxies', []), ...IpResolver::CLOUDFLARE_RANGES]
            );
        }

        return false;
    }

    /**
     * Seconds of lockout left for an IP: either its own network or all networks
     * together have used up their attempts. The second limit would let strangers
     * keep the operator out, so it does not apply to whitelisted addresses.
     *
     * @param array<string, array{count: int, last: int}> $attempts
     */
    private function lockoutOf(array $attempts, string $ip): int
    {
        $remaining = 0;
        $limits = [self::networkOf($ip) => self::MAX_LOGIN_ATTEMPTS, self::ALL_NETWORKS => self::MAX_ATTEMPTS_TOTAL];
        foreach ($limits as $key => $limit) {
            if (($attempts[$key]['count'] ?? 0) >= $limit
                && !($key === self::ALL_NETWORKS && $this->whitelist?->isWhitelisted($ip))) {
                $remaining = max($remaining, $attempts[$key]['last'] + self::LOCKOUT_WINDOW - time());
            }
        }

        return $remaining;
    }

    /**
     * The unit that is locked out: a single IPv4 address or an IPv6 /64, which
     * is what one customer usually gets.
     */
    private static function networkOf(string $ip): string
    {
        $packed = @inet_pton($ip);
        if ($packed === false || strlen($packed) !== 16) {
            return $ip;
        }
        // IPv4 client on a dual-stack socket (::ffff:192.0.2.1)
        if (str_starts_with($packed, str_repeat("\0", 10) . "\xff\xff")) {
            return (string) inet_ntop(substr($packed, 12));
        }

        return inet_ntop(substr($packed, 0, 8) . str_repeat("\0", 8)) . '/64';
    }

    /**
     * Run a callback on the stored attempts while holding an exclusive lock, so
     * parallel PHP processes never lose a count. Expired entries are dropped.
     *
     * @template T
     * @param callable(array<string, array{count: int, last: int}>&): T $callback
     * @return T
     */
    private function withAttempts(callable $callback): mixed
    {
        $dbPath = (string) $this->config->get('db_path', '');
        $dir = $dbPath !== '' ? dirname($dbPath) : dirname(__DIR__, 2) . '/data';
        $handle = @fopen($dir . '/login_attempts.json', 'c+');
        if ($handle === false) {
            // Without a counter the panel would be open to guessing, but locking
            // the operator out of a honeypot with a full disk helps nobody.
            error_log('[honeypot] cannot write ' . $dir . '/login_attempts.json, failed logins are not limited');
            $attempts = [];
            return $callback($attempts);
        }

        flock($handle, LOCK_EX);
        try {
            $before = (string) stream_get_contents($handle);
            $decoded = json_decode($before, true);
            $attempts = array_filter(
                is_array($decoded) ? $decoded : [],
                static fn (mixed $info): bool => is_array($info) && isset($info['count'], $info['last'])
                    && $info['last'] + self::LOCKOUT_WINDOW > time()
            );

            $result = $callback($attempts);

            $after = (string) json_encode($attempts);
            if ($after !== $before) {
                ftruncate($handle, 0);
                rewind($handle);
                fwrite($handle, $after);
                fflush($handle);
            }

            return $result;
        } finally {
            flock($handle, LOCK_UN);
            fclose($handle);
        }
    }
}
