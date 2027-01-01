<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Core;

use ReportedIp\Honeypot\Detection\BotDetector;
use ReportedIp\Honeypot\Detection\DetectionPipeline;
use ReportedIp\Honeypot\Detection\Honeytoken;
use ReportedIp\Honeypot\Detection\RequestInput;
use ReportedIp\Honeypot\Network\IpResolver;
use ReportedIp\Honeypot\Persistence\Database;
use ReportedIp\Honeypot\Persistence\Logger;
use ReportedIp\Honeypot\Persistence\VisitorLogger;
use ReportedIp\Honeypot\Persistence\Whitelist;
use ReportedIp\Honeypot\Admin\AdminController;
use ReportedIp\Honeypot\Profile\CmsProfile;
use ReportedIp\Honeypot\Profile\DrupalProfile;
use ReportedIp\Honeypot\Profile\JoomlaProfile;
use ReportedIp\Honeypot\Profile\WordPressProfile;
use ReportedIp\Honeypot\Api\WebCronProcessor;
use ReportedIp\Honeypot\Trap;
use ReportedIp\Honeypot\Trap\DatabaseAwareInterface;
use ReportedIp\Honeypot\Trap\TrapInterface;

/**
 * Main application bootstrap and request lifecycle manager.
 *
 * Coordinates the full request flow: IP resolution, whitelist checking,
 * routing, detection analysis, logging, and trap response rendering.
 */
final class App
{
    private readonly Config $config;
    private readonly Database $db;
    private readonly CmsProfile $profile;
    private readonly Logger $logger;
    private readonly Whitelist $whitelist;

    /** @var array<string, TrapInterface> */
    private array $traps = [];

    public function __construct(Config $config)
    {
        $this->config = $config;
        $this->db = new Database($config->get('db_path', __DIR__ . '/../../data/honeypot.sqlite'));
        $this->db->initialize();
        SiteSeed::load(
            dirname((string) $config->get('db_path', __DIR__ . '/../../data/honeypot.sqlite')),
            implode('|', [$config->get('api_key'), $config->get('admin_password_hash'), $config->get('admin_path'), __DIR__])
        );

        $this->profile = $this->loadProfile($config->get('cms_profile', 'wordpress'));
        $this->logger = new Logger($this->db, $config);
        $this->whitelist = new Whitelist($this->db);
        $this->registerTraps();
        $this->maybeSeedDefaults();
        $this->profile->setContentRepository(new \ReportedIp\Honeypot\Content\ContentRepository($this->db));
    }

    /**
     * One-shot seed of the install defaults and the starter content.
     *
     * Marker files in the data directory make this a no-op after the first run.
     */
    private function maybeSeedDefaults(): void
    {
        $dbPath = (string) $this->config->get('db_path', '');
        if ($dbPath === '') {
            return;
        }
        $dataDir = dirname($dbPath);

        try {
            $repo = new \ReportedIp\Honeypot\Content\ContentRepository($this->db);
            $language = (string) $this->config->get('content_language', 'en');
            if ($this->profile->getName() === 'wordpress') {
                \ReportedIp\Honeypot\Content\WordPressDefaults::seedIfNeeded($repo, $dataDir, $language);
            }
            \ReportedIp\Honeypot\Content\StarterContent::seedIfNeeded($repo, $dataDir, $this->profile->getName(), $language);
        } catch (\Throwable $e) {
            // Silently ignore — seeding is best-effort and never blocks request handling.
        }
    }

    /**
     * Handle an incoming request through the full honeypot lifecycle.
     */
    public function handle(): void
    {
        $request = Request::fromGlobals();

        // Resolve real client IP
        $ipResolver = new IpResolver($this->config);
        $request->setIp($ipResolver->resolve($request));

        // Set the site URL on the profile for absolute URLs in responses
        $this->profile->setSiteUrl($request->getBaseUrl());

        // Route the request
        $router = new Router($this->profile, $this->config);

        // Admin panel path -- handled separately
        if ($router->isAdminPath($request)) {
            $this->handleAdmin($request);
            return;
        }

        // Check whitelist -- serve trap content but do not log or report
        $isWhitelisted = $this->whitelist->isWhitelisted($request->getIp());
        $results = [];

        $routeType = $this->profile->matchRoute(
            $request->getPath(),
            $request->getMethod(),
            $request->getQueryParams()
        );

        // Static assets embedded in honeypot templates: skip detection + visitor logging
        $isStaticAsset = self::isPageAsset($request);

        if (!$isWhitelisted && !$isStaticAsset) {
            $results = DetectionPipeline::createDefault()->analyze($request);

            $isCrawler = in_array($routeType, ['content', 'home', 'misc'], true)
                && BotDetector::isLegitimateBot($request->getUserAgent());
            $isLoginView = $routeType === 'login' && !$request->isPost();
            if ($isCrawler || $isLoginView) {
                $results = self::dropWeakSignals($results);
            }

            // Honeytoken reuse: replay of a leaked canary credential is a
            // confirmed-malicious signal regardless of what else matched.
            $honeytokenResult = (new Honeytoken($this->db))
                ->detectReuse($this->buildHoneytokenHaystack($request), $request->getIp());
            if ($honeytokenResult !== null) {
                $results[] = $honeytokenResult;
            }

            // Log detections
            if (!empty($results)) {
                $this->logger->log($request, $results);
            }
        }

        $this->maybeTarpit($request, $results);

        // Log visitor type for bot statistics (only for real page requests, not assets)
        if (!$isStaticAsset) {
            $this->logVisitor($request, $results, $routeType);
        }

        // Serve appropriate trap response regardless of whitelist status
        try {
            $this->serveTrap($request, $router);
        } catch (\Throwable $e) {
            // The detections are stored already; webhooks and queue still run
            ErrorPage::handle($e, $this->profile->getName());
        }

        // Post-response processing: flush to client first, then run
        // webhooks and web cron without delaying the trap response
        $detached = $this->flushResponse();
        $this->dispatchWebhooks($request, $results);
        $this->processWebCron($detached);
    }

    /**
     * Whether a browser loads this file as part of one of our pages.
     *
     * The file extension alone proves nothing: everything with a payload in the
     * query or another method goes through detection. Plugin and theme files
     * count only the way pages embed them, with ?ver= or our own Referer; asking
     * for a bare style.css is how scanners read the version. Scripts count only
     * in the directories of a CMS: /config.js or /env.js is a search for keys.
     */
    public static function isPageAsset(Request $request): bool
    {
        // Crawlers read links out of scripts and keep the escaped slashes ("\/").
        $path = str_replace('\\/', '/', rawurldecode($request->getPath()));
        $trick = '.*(?:\.(?:php\d?|phtml|json|ya?ml|toml|sql|xml|ini|conf|config|txt|log|bak|old|save|zip|gz|env|tfstate|key|pem|py|cgi)/|(?:\.|%(?:25)*2e){2}|;|/\.|[\x00-\x1f])';
        $keys = '/[\w-]+/(?:default/)?(?:[\w-]+[.-])?(?:env|config|settings|secrets?|credentials?)\.js$';
        $scripts = '(?:/(?:core|sites|media|modules|themes|templates|plugins|components|libraries|profiles|administrator)'
            . '|.*/wp-(?:includes|admin|content)|.*/sites/[\w.-]+/(?:files|modules|themes))/.*\.(?:js|map)';
        if (!in_array($request->getMethod(), ['GET', 'HEAD'], true)
            || preg_match("#^(?!{$trick}|{$keys})(?:.*\.(?:css(?:\.map)?|png|jpg|jpeg|gif|svg|ico|woff2?|ttf|eot)|{$scripts})$#i", $path) !== 1) {
            return false;
        }

        $query = explode('?', $request->getUri(), 2)[1] ?? '';
        if ($query !== '') {
            return preg_match('/^ver=[\w.\-]*$/', $query) === 1;
        }

        return preg_match('#/wp-content/(?:plugins|themes)/|^/.+/wp-(?:includes|admin|content)/.*\.(?:js|map)$#i', $path) !== 1
            || RequestInput::hasOwnReferer($request);
    }

    /**
     * Keep only results that stand on their own.
     *
     * Applied to clients that call themselves a known search engine or AI
     * crawler, and to views of the CMS's own login page. The crawler name is
     * unverified, so it excuses odd headers and paths, never an attack payload.
     *
     * @param array<int, \ReportedIp\Honeypot\Detection\DetectionResult> $results
     * @return array<int, \ReportedIp\Honeypot\Detection\DetectionResult>
     */
    public static function dropWeakSignals(array $results): array
    {
        return array_values(array_filter(
            $results,
            static fn ($result): bool => $result->getScore() >= 60
        ));
    }

    /**
     * Forward detections to user-configured webhook endpoints.
     *
     * @param array<int, \ReportedIp\Honeypot\Detection\DetectionResult> $results
     */
    private function dispatchWebhooks(Request $request, array $results): void
    {
        if (empty($results)) {
            return;
        }

        try {
            $repository = new \ReportedIp\Honeypot\Persistence\WebhookRepository($this->db);
            $dispatcher = new \ReportedIp\Honeypot\Api\WebhookDispatcher($repository, $this->config);
            $dispatcher->dispatch($request, $results);
        } catch (\Throwable $e) {
            // Webhook-Fehler dürfen die Honeypot-Funktion nie beeinträchtigen
        }
    }

    /**
     * Build the string scanned for honeytoken reuse: URI, body, POST values,
     * cookies and the Authorization header.
     *
     * A page on another site can send its visitors here with a token in the URL
     * or in a form. That does not make the visitor an attacker.
     */
    private function buildHoneytokenHaystack(Request $request): string
    {
        $parts = RequestInput::isForeignInitiated($request)
            ? []
            : [rawurldecode($request->getUri()), $request->getBody(), ...array_values($request->getFlatPost())];

        foreach ($request->getCookies() as $value) {
            if (is_string($value)) {
                $parts[] = $value;
            }
        }
        $auth = $request->getHeader('Authorization');
        if ($auth !== null) {
            $parts[] = $auth;
        }

        return implode("\n", $parts);
    }

    /**
     * Delay the response when the request carries a time-based blind SQL
     * injection payload (SLEEP, pg_sleep, BENCHMARK, WAITFOR DELAY).
     *
     * @param array<int, \ReportedIp\Honeypot\Detection\DetectionResult> $results
     */
    private function maybeTarpit(Request $request, array $results): void
    {
        if (!(bool) $this->config->get('tarpit_enabled', true) || !Tarpit::applies($request, $results)) {
            return;
        }

        $tarpit = new Tarpit(dirname((string) $this->config->get('db_path', __DIR__ . '/../../data/honeypot.sqlite')));
        if (!$tarpit->acquire($request->getIp())) {
            return;
        }

        $maxSeconds = (int) $this->config->get('tarpit_max_seconds', 6);
        $maxSeconds = max(2, min(15, $maxSeconds));
        usleep(random_int(2_000_000, $maxSeconds * 1_000_000));
        $tarpit->release();
    }

    /**
     * Get the database instance (for CLI tools and admin panel).
     */
    public function getDatabase(): Database
    {
        return $this->db;
    }

    /**
     * Get the logger instance (for CLI tools and admin panel).
     */
    public function getLogger(): Logger
    {
        return $this->logger;
    }

    /**
     * Get the whitelist instance (for CLI tools and admin panel).
     */
    public function getWhitelist(): Whitelist
    {
        return $this->whitelist;
    }

    /**
     * Get the CMS profile instance.
     */
    public function getProfile(): CmsProfile
    {
        return $this->profile;
    }

    /**
     * Get the configuration instance.
     */
    public function getConfig(): Config
    {
        return $this->config;
    }

    /**
     * Load the CMS profile based on configuration (falls back to WordPress).
     */
    private function loadProfile(string $profileName): CmsProfile
    {
        $profile = match (strtolower(trim($profileName))) {
            'drupal' => new DrupalProfile(),
            'joomla' => new JoomlaProfile(),
            default  => new WordPressProfile(),
        };
        $profile->setConfig($this->config->all());

        return $profile;
    }

    /**
     * Register all available trap handlers.
     */
    private function registerTraps(): void
    {
        $traps = [
            new Trap\ContentTrap(),
            new Trap\LoginTrap(),
            new Trap\AdminTrap(),
            new Trap\RestApiTrap(),
            new Trap\XmlRpcTrap(),
            new Trap\FakeVulnTrap(),
            new Trap\CommentTrap(),
            new Trap\SearchTrap(),
            new Trap\RegistrationTrap(),
            new Trap\ContactFormTrap(),
            new Trap\HomeTrap(),
            new Trap\NotFoundTrap(),
            new Trap\MiscTrap(),
            new Trap\SourceLeakTrap(),
            new Trap\DbAdminTrap(),
            new Trap\SystemInfoTrap(),
            new Trap\WebshellTrap(),
            new Trap\ExploitTrap(),
        ];

        foreach ($traps as $trap) {
            if ($trap instanceof DatabaseAwareInterface) {
                $trap->setDatabase($this->db);
            }
            $this->traps[$trap->getName()] = $trap;
        }
    }

    /**
     * Serve the trap response based on the route.
     */
    private function serveTrap(Request $request, Router $router): void
    {
        $name = Trap\ExploitTrap::applies($request, $this->profile) ? 'exploit' : $router->route($request)['trap'];
        $response = new Response();

        $trap = $this->traps[$name] ?? $this->traps['not_found'];
        $response = $trap->handle($request, $response, $this->profile);
        $this->profile->applyRouteHeaders($name, $request, $response);
        $response->send();
    }

    /**
     * Handle requests to the honeypot admin panel.
     */
    private function handleAdmin(Request $request): void
    {
        $controller = new AdminController($this->config, $this->db, $this->whitelist);
        $controller->handle($request);
    }

    /**
     * Log visitor classification for bot statistics.
     *
     * @param array<int, \ReportedIp\Honeypot\Detection\DetectionResult> $detectionResults
     */
    private function logVisitor(Request $request, array $detectionResults, string $routeType): void
    {
        // These routes have no legitimate purpose on a honeypot, so any UA hitting them is suspect.
        // Opening the login or registration page or the REST index is no attack in itself.
        // Good bots and AI agents are still preserved (a Googlebot probing /wp-admin/ stays good_bot).
        $suspiciousRoutes = ['admin', 'vuln', 'xmlrpc'];

        try {
            $classification = BotDetector::classify($request->getUserAgent());
            $visitorType = $classification['type'];
            $botName = $classification['name'];

            // Override to 'hacker' if detection pipeline found threats
            // but preserve classification for known good bots and AI agents
            if (!empty($detectionResults) && !in_array($visitorType, ['good_bot', 'ai_agent'], true)) {
                $visitorType = 'hacker';
            }

            // Route-based override: visiting trap routes alone is enough to classify as hacker.
            // Author archives share the 'vuln' route but are linked from every post.
            if (in_array($routeType, $suspiciousRoutes, true)
                && !str_starts_with($request->getPath(), '/author/')
                && !in_array($visitorType, ['good_bot', 'ai_agent', 'hacker'], true)) {
                $visitorType = 'hacker';
            }

            $visitorLogger = new VisitorLogger($this->db);
            $visitorLogger->log($request, $visitorType, $botName, $routeType);
        } catch (\Throwable $e) {
            // Silently ignore visitor logging errors
        }
    }

    /**
     * Flush the HTTP response to the client and continue processing in the background.
     *
     * @return bool True when the client no longer waits for this process.
     */
    private function flushResponse(): bool
    {
        foreach (['fastcgi_finish_request', 'litespeed_finish_request'] as $finish) {
            if (function_exists($finish)) {
                $finish();
                return true;
            }
        }

        ignore_user_abort(true);
        if (ob_get_level() > 0) {
            ob_end_flush();
        }
        flush();

        return false;
    }

    /**
     * Process the report queue via web cron if enabled.
     */
    private function processWebCron(bool $detached): void
    {
        if ($this->config->get('queue_mode', 'web') !== 'web') {
            return;
        }

        try {
            $processor = new WebCronProcessor($this->db, $this->config);
            // A client that still waits must not notice the reporting
            $processor->process($detached ? 10 : 2, !$detached);
        } catch (\Throwable $e) {
            // Silently ignore — errors logged to api_errors.log by ReportClient
        }

        try {
            $checker = new \ReportedIp\Honeypot\Update\UpdateChecker($this->config);
            $checker->maybeCheck();
        } catch (\Throwable $e) {
            // Silently ignore update check errors
        }
    }

}
