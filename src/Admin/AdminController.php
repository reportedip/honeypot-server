<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Admin;

use ReportedIp\Honeypot\Core\Config;
use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Core\Response;
use ReportedIp\Honeypot\Detection\VulnerabilityCatalog;
use ReportedIp\Honeypot\Persistence\Database;
use ReportedIp\Honeypot\Persistence\VisitorLogger;
use ReportedIp\Honeypot\Persistence\Whitelist;

/**
 * Admin panel controller.
 *
 * Guards the panel (login, CSRF token), routes each request and serves the
 * reading pages. Content, updates and webhooks have their own controllers.
 */
final class AdminController
{
    private Config $config;
    private Database $db;
    private Whitelist $whitelist;
    private AdminAuth $auth;
    private Panel $panel;

    public function __construct(Config $config, Database $db, Whitelist $whitelist)
    {
        $this->config = $config;
        $this->db = $db;
        $this->whitelist = $whitelist;
        $this->auth = new AdminAuth($config);
        $this->panel = new Panel($config);
    }

    /**
     * Handle an admin panel request.
     */
    public function handle(Request $request): void
    {
        $subPath = '/' . trim(substr($request->getPath(), strlen($this->panel->adminPath)), '/');
        $loggedIn = $this->auth->isAuthenticated($request);

        if ($subPath === '/login') {
            $loggedIn ? $this->panel->redirect('/') : $this->handleLogin($request);
            return;
        }
        if (!$loggedIn) {
            $this->panel->redirect('/login');
            return;
        }
        $this->auth->touch();

        // Every state change is a POST request and passes this check.
        if ($request->isPost() && !$this->panel->hasValidCsrfToken($request)) {
            if (str_starts_with($subPath, '/content/api/')) {
                $this->panel->json(['error' => 'Your session has changed. Reload the page and try again.'], 403);
                return;
            }
            $this->panel->redirect(
                '/' . explode('/', $subPath)[1],
                'Nothing was changed: the form had expired. Please send it again.',
                'error'
            );
            return;
        }

        match (explode('/', $subPath)[1]) {
            'logout'          => $this->handleLogout($request),
            'logs'            => $this->handleLogs($request, $subPath),
            'vulnerabilities' => $this->handleVulnerabilities($request),
            'visitors'        => $this->handleVisitors($request),
            'intel'           => $this->handleIntel($request, $subPath),
            'whitelist'       => $this->handleWhitelist($request),
            'webhooks'        => (new WebhookController($this->config, $this->db, $this->panel))->handle($request, $subPath),
            'content'         => (new ContentController($this->config, $this->db, $this->panel))->handle($request, $subPath),
            'updates'         => (new UpdateController($this->config, $this->panel))->handle($request, $subPath),
            default           => $this->handleDashboard($request),
        };
    }

    private function handleLogin(Request $request): void
    {
        $error = '';
        $lockout = $this->auth->getLockoutRemaining($request->getIp());

        if (!$this->auth->isConfigured()) {
            $error = 'No admin password is set. Add a bcrypt hash as admin_password_hash in config/config.php.';
        } elseif ($request->isPost() && $lockout === 0) {
            if (!$this->panel->hasValidCsrfToken($request)) {
                $error = 'The form had expired. Please enter the password again.';
            } elseif ($this->auth->login((string) $request->getPostParam('password'), $request)) {
                $this->panel->redirect('/');
                return;
            } else {
                $error = 'That password is not correct.';
                $this->logFailedLogin($request);
                $lockout = $this->auth->getLockoutRemaining($request->getIp());
            }
        }

        if ($lockout > 0) {
            $minutes = (int) ceil($lockout / 60);
            $error = sprintf('Too many failed attempts. Try again in %d minute%s.', $minutes, $minutes === 1 ? '' : 's');
        }

        $this->panel->render('login', ['error' => $error, 'locked' => $lockout > 0]);
    }

    /**
     * Keep failed panel logins visible in the log, without reporting them: the
     * operator's own typos must not end up in the community database.
     */
    private function logFailedLogin(Request $request): void
    {
        $this->db->insert('honeypot_logs', [
            'ip'             => $request->getIp(),
            'categories'     => '18',
            'comment'        => '[AdminLogin] Failed login to the honeypot panel (kept locally, never reported)',
            'user_agent'     => $request->getUserAgent(),
            'request_uri'    => $request->getUri(),
            'request_method' => $request->getMethod(),
            'sent'           => 2,
            'severity'       => 50,
            'analyzers'      => 'AdminLogin',
        ]);
    }

    private function handleLogout(Request $request): void
    {
        if ($request->isPost()) {
            $this->auth->logout();
        }
        $this->panel->redirect('/');
    }

    private function handleDashboard(Request $request): void
    {
        $dashboard = new Dashboard($this->db, $this->config);
        $this->panel->render('dashboard', $dashboard->getData((string) $request->getQueryParam('range'), $request));
    }

    private function handleLogs(Request $request, string $subPath): void
    {
        $viewer = new LogViewer($this->db);

        if (preg_match('#^/logs/view/(\d+)$#', $subPath, $m)) {
            $entry = $viewer->getEntry((int) $m[1]);
            if ($entry === null) {
                $this->panel->notFound('This log entry does not exist. It may have been deleted at the end of the retention period.', '/logs', 'Attack logs');
                return;
            }
            $this->panel->render('log_detail', ['entry' => $entry]);
            return;
        }

        $filters = $this->filters($request, ['period', 'severity', 'category', 'cve', 'sent', 'method', 'ip', 'search']);
        $this->panel->render('logs', $viewer->getPage((int) $request->getQueryParam('page'), $filters) + ['filters' => $filters]);
    }

    private function handleVulnerabilities(Request $request): void
    {
        $filters = $this->filters($request, ['search', 'type', 'sort']);
        $hits = (new LogViewer($this->db))->countByCve(gmdate('Y-m-d H:i:s', time() - 30 * 86400));

        $entries = array_filter(
            VulnerabilityCatalog::all(),
            static fn (array $entry): bool => ($filters['type'] === '' || $entry['type'] === $filters['type'])
                && ($filters['search'] === '' || stripos(
                    implode(' ', [$entry['cve'], $entry['product'], $entry['slug'], $entry['title'], $entry['impact']]),
                    $filters['search']
                ) !== false)
        );
        // Most attacked first unless another column is chosen, then the newest CVE.
        usort($entries, static fn (array $a, array $b): int => match ($filters['sort']) {
            'cve'     => 0,
            'product' => strcasecmp($a['product'], $b['product']),
            default   => ($hits[$b['cve']] ?? 0) <=> ($hits[$a['cve']] ?? 0),
        } ?: strnatcmp($b['cve'], $a['cve']));

        $this->panel->render('vulnerabilities', [
            'entries' => $entries,
            'total'   => count(VulnerabilityCatalog::all()),
            'types'   => array_count_values(array_column(VulnerabilityCatalog::all(), 'type')),
            'hits'    => $hits,
            'filters' => $filters,
        ]);
    }

    private function handleVisitors(Request $request): void
    {
        $visitors = new VisitorLogger($this->db);
        $filters = $this->filters($request, ['type', 'bot_name', 'ip']);

        $this->panel->render('visitors', $visitors->getPaginated((int) $request->getQueryParam('page'), 50, $filters) + [
            'filters' => $filters,
            'stats'   => $visitors->getStats(24),
        ]);
    }

    /**
     * Threat intel: honeytokens and captured payloads.
     */
    private function handleIntel(Request $request, string $subPath): void
    {
        $intel = new ThreatIntel($this->db);

        if (preg_match('#^/intel/capture/(\d+)(/download)?$#', $subPath, $m)) {
            $capture = $intel->getCapture((int) $m[1]);
            if ($capture === null) {
                $this->panel->notFound('This captured payload does not exist. It may have been deleted.', '/intel?tab=captures', 'Captured payloads');
            } elseif (isset($m[2])) {
                $this->sendCapture($capture);
            } else {
                $this->panel->render('intel_capture', ['capture' => $capture]);
            }
            return;
        }

        $tab = $request->getQueryParam('tab') === 'captures' ? 'captures' : 'tokens';
        $page = (int) $request->getQueryParam('page');
        $this->panel->render('intel', [
            'summary' => $intel->getSummary(),
            'tab'     => $tab,
            'list'    => $tab === 'captures' ? $intel->getCaptures($page) : $intel->getHoneytokens($page),
        ]);
    }

    /**
     * Send the original bytes of a payload as an inert attachment.
     *
     * @param array<string, mixed> $capture
     */
    private function sendCapture(array $capture): void
    {
        $name = preg_replace('/[^A-Za-z0-9._-]/', '_', (string) ($capture['filename'] ?? '')) ?: 'capture_' . (int) $capture['id'];

        $response = new Response();
        $response->setContentType('application/octet-stream')
            ->setHeader('Content-Disposition', 'attachment; filename="' . $name . '.bin"')
            ->setHeader('X-Content-Type-Options', 'nosniff')
            ->setHeader('Cache-Control', 'no-store')
            ->setBody((string) $capture['content'])
            ->send();
    }

    private function handleWhitelist(Request $request): void
    {
        if (!$request->isPost()) {
            $this->panel->render('whitelist', [
                'whitelist' => array_filter($this->whitelist->getAll(), static fn (array $entry): bool => (int) $entry['is_active'] === 1),
            ]);
            return;
        }

        $ip = trim((string) $request->getPostParam('ip'));
        if ($request->getPostParam('action') === 'remove') {
            $this->whitelist->remove($ip);
            $this->panel->redirect('/whitelist', $ip . ' is no longer whitelisted.');
            return;
        }

        if (!self::isIpOrRange($ip)) {
            $this->panel->redirect(
                '/whitelist',
                'Not added: enter a single address such as 192.0.2.10 or a range such as 192.0.2.0/24.',
                'error'
            );
            return;
        }
        $this->whitelist->add($ip, trim((string) $request->getPostParam('description')));
        $this->panel->redirect('/whitelist', $ip . ' is whitelisted. Its requests are neither logged nor reported.');
    }

    private static function isIpOrRange(string $value): bool
    {
        [$ip, $bits] = explode('/', $value, 2) + [1 => null];
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return false;
        }

        return $bits === null || (ctype_digit($bits) && (int) $bits <= (str_contains($ip, ':') ? 128 : 32));
    }

    /**
     * Read the named filters from the query string, '' when missing.
     *
     * @param list<string> $names
     * @return array<string, string>
     */
    private function filters(Request $request, array $names): array
    {
        $filters = [];
        foreach ($names as $name) {
            $filters[$name] = trim((string) $request->getQueryParam($name));
        }

        return $filters;
    }
}
