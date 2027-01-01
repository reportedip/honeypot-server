<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Admin;

use ReportedIp\Honeypot\Api\ReportClient;
use ReportedIp\Honeypot\Core\Config;
use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Core\Version;
use ReportedIp\Honeypot\Detection\CategoryRegistry;
use ReportedIp\Honeypot\Network\IpResolver;
use ReportedIp\Honeypot\Persistence\Database;
use ReportedIp\Honeypot\Persistence\VisitorLogger;
use ReportedIp\Honeypot\Update\UpdateChecker;

/**
 * Data of the dashboard: is it working, what was attacked, what needs attention.
 *
 * All figures of a period come from index range scans on the timestamp, so the
 * page stays fast with a full retention period in the log.
 */
final class Dashboard
{
    /** Period => seconds per bar, number of bars, label of the period. */
    public const RANGES = [
        '24h' => [3600, 24, 'Last 24 hours'],
        '7d'  => [21600, 28, 'Last 7 days'],
        '30d' => [86400, 30, 'Last 30 days'],
    ];

    private const TOP = 8;

    /** Cron runs every five minutes; web mode depends on visitors. */
    private const STALLED_AFTER_SECONDS = ['cron' => 1800, 'web' => 7200];

    public function __construct(
        private readonly Database $db,
        private readonly Config $config,
        private readonly string $reportClient = ReportClient::class
    ) {}
    /**
     * Start of a period. Full buckets only: the last bar is the current hour or
     * day. The filters of the log use it too, so that both show the same numbers.
     */
    public static function startOf(string $range): int
    {
        [$step, $bars] = self::RANGES[$range];

        return (intdiv(time(), $step) - $bars + 1) * $step;
    }


    /**
     * @param Request|null $request Request of the operator, shows whether a proxy is missing in the configuration.
     * @return array<string, mixed>
     */
    public function getData(string $range, ?Request $request = null): array
    {
        $range = isset(self::RANGES[$range]) ? $range : '24h';
        [$step, $bars] = self::RANGES[$range];
        $start = self::startOf($range);
        $since = gmdate('Y-m-d H:i:s', $start);
        $keyProblem = $this->getKeyProblem();
        $proxy = $request === null ? null : ProxyCheck::missingProxy(
            $request,
            (array) $this->config->get('trusted_proxies', IpResolver::CLOUDFLARE_RANGES)
        );
        $reporting = $this->getReporting($keyProblem, $proxy);

        return [
            'range'      => $range,
            'reporting'  => $reporting,
            'attention'  => $this->getAttention($keyProblem, $proxy),
            'top_cves'   => array_slice((new LogViewer($this->db))->countByCve($since), 0, self::TOP),
            'top_paths'  => $this->getTopPaths($since),
            'recent'     => $this->db->query('SELECT * FROM honeypot_logs ORDER BY timestamp DESC, id DESC LIMIT 8')->fetchAll(),
            'visitors'   => (new VisitorLogger($this->db))->getStats(24),
            'intel'      => (new ThreatIntel($this->db))->getSummary(),
            'system'     => $this->getSystem(),
        ] + $this->getSources($since) + $this->getDetections($start, $step, $bars);
    }

    /**
     * State of the reporting: queue, last run, last successful report, errors.
     *
     * @param array{since: int, http_code: int, message: string}|null $keyProblem
     * @return array<string, mixed> state is ok, warn or error.
     */
    public function getReporting(?array $keyProblem = null, ?string $proxy = null): array
    {
        $mode = $this->config->get('queue_mode', 'web') === 'cron' ? 'cron' : 'web';
        $run = $this->readRunStatus();
        $last = $run['last_result'];
        $lastRun = self::timestamp($run['last_run']);

        $lastSuccess = null;
        foreach ($run['history'] as $entry) {
            if ($entry['sent'] > 0) {
                $lastSuccess = self::timestamp($entry['time']);
                break;
            }
        }

        $queue = $this->db->query('SELECT COUNT(*) AS waiting, MIN(timestamp) AS oldest FROM honeypot_logs WHERE sent = 0')->fetch();
        $waiting = (int) $queue['waiting'];
        $oldest = $waiting > 0 ? (int) strtotime($queue['oldest'] . ' UTC') : null;
        $limit = self::STALLED_AFTER_SECONDS[$mode];
        $idle = $waiting > 0 && $oldest < time() - $limit && ($lastRun === null || $lastRun < time() - $limit);

        [$state, $headline, $text] = match (true) {
            (string) $this->config->get('api_key', '') === '' => [
                'error', 'Attacks are logged, but not reported',
                'No Community Access Key is configured.',
            ],
            $keyProblem !== null => [
                'error', 'reportedIP refuses your Community Access Key',
                'Attacks are logged, but nothing has been reported since ' . gmdate('j F Y, H:i', $keyProblem['since']) . ' UTC.',
            ],
            $proxy !== null => [
                'error', 'The attackers cannot be identified',
                'This website is behind a proxy that is missing in the configuration. See "Needs attention".',
            ],
            $idle && $mode === 'cron' => [
                'error', 'Reports are waiting because the cron job is not running',
                'Set up the cron job below, or set queue_mode to web in config/config.php.',
            ],
            $idle => [
                'warn', 'Reports are waiting for the next visit',
                'In web mode the queue is processed after a page view. With little traffic, a cron job is more reliable.',
            ],
            (bool) ($last['had_errors'] ?? false) && ($last['sent'] ?? 0) === 0 => [
                'error', 'The last reports could not be delivered',
                'They stay in the queue and are sent again. The reason is listed under "Needs attention".',
            ],
            (bool) ($last['had_errors'] ?? false) => [
                'warn', 'Reporting works, but the last run had errors',
                'Failed reports stay in the queue and are sent again.',
            ],
            $lastSuccess === null => [
                'ok', 'The honeypot is running',
                $waiting === 0 ? 'There was nothing to report yet.' : 'The first reports are in the queue.',
            ],
            default => [
                'ok', 'The honeypot is running and reporting',
                $waiting === 0 ? 'Every detection has been processed.' : 'The queue is being processed.',
            ],
        };

        return [
            'state'        => $state,
            'headline'     => $headline,
            'text'         => $text,
            'mode'         => $mode,
            'waiting'      => $waiting,
            'oldest'       => $oldest,
            'last_run'     => $lastRun,
            'last_success' => $lastSuccess,
            'total_sent'   => $run['total_sent'],
            'total_failed' => $run['total_failed'],
            'history'      => $run['history'],
        ];
    }

    /**
     * Things the operator should look at, most urgent first.
     *
     * @param array{since: int, http_code: int, message: string}|null $keyProblem
     * @return list<array{level: string, title: string, text: string, link: string, label: string}>
     */
    private function getAttention(?array $keyProblem, ?string $proxy): array
    {
        $items = [];
        $add = static function (string $level, string $title, string $text, string $link, string $label) use (&$items): void {
            $items[] = ['level' => $level, 'title' => $title, 'text' => $text, 'link' => $link, 'label' => $label];
        };

        if ((string) $this->config->get('api_key', '') === '') {
            $add('error', 'Add your Community Access Key', 'Enter it as api_key in config/config.php. You get a free key from 1@reportedip.com.', 'mailto:1@reportedip.com', 'Request a key');
        }

        if ($keyProblem !== null) {
            $add('error', 'Check your Community Access Key', sprintf(
                'The API answered with HTTP %d: %s. Correct api_key in config/config.php, or write to 1@reportedip.com.',
                $keyProblem['http_code'],
                rtrim($keyProblem['message'], '. ') ?: 'no reason given'
            ), 'mailto:1@reportedip.com', 'Ask for help');
        }

        if ($proxy === ProxyCheck::CLOUDFLARE) {
            $add('error', 'Cloudflare is missing in trusted_proxies', 'Requests arrive through Cloudflare, but its networks are not trusted. Reports would name Cloudflare instead of the attackers. Copy the list from config/config.example.php into config/config.php.', '', '');
        } elseif ($proxy !== null) {
            $add('error', 'Add the proxy ' . $proxy . ' to trusted_proxies', sprintf(
                'Every visitor appears with the address of this proxy, so no attacker is reported. In config/config.php, add \'%s\' to the list trusted_proxies.',
                $proxy
            ), '', '');
        }

        // A refusal because the address is whitelisted upstream is normal. A
        // refused key is listed above.
        $failure = $this->db->query(
            "SELECT id, last_failure_reason FROM honeypot_logs
              WHERE last_failure_at >= datetime('now', '-1 day') AND COALESCE(last_failure_reason, '') NOT LIKE '%whitelist%'
              ORDER BY last_failure_at DESC LIMIT 1"
        )->fetch();
        if ($failure !== false && $keyProblem === null) {
            $add('error', 'A report failed in the last 24 hours', 'Answer of the API: ' . ($failure['last_failure_reason'] ?: 'no reason given'), '/logs/view/' . (int) $failure['id'], 'Show entry');
        }

        $webhooks = $this->db->query(
            'SELECT name, last_status FROM honeypot_webhooks WHERE enabled = 1 AND failure_count > 0 ORDER BY failure_count DESC'
        )->fetchAll();
        foreach ($webhooks as $webhook) {
            $add('warn', 'Webhook "' . $webhook['name'] . '" is failing', 'Last answer: ' . $webhook['last_status'], '/webhooks', 'Check webhook');
        }

        $update = (new UpdateChecker($this->config))->loadStatus();
        if ($update['update_available'] ?? false) {
            $add('warn', 'Version ' . ($update['latest_version'] ?? '') . ' is available', 'You are running ' . Version::current() . '.', '/updates', 'Open updates');
        }

        $replayed = (int) $this->db->query(
            "SELECT COUNT(*) FROM honeypot_honeytokens WHERE triggered = 1 AND triggered_at >= datetime('now', '-1 day')"
        )->fetchColumn();
        if ($replayed > 0) {
            $add('info', $replayed === 1 ? 'A honeytoken was used in the last 24 hours' : $replayed . ' honeytokens were used in the last 24 hours', 'Someone tried credentials that only this honeypot has handed out.', '/intel', 'Show tokens');
        }

        return $items;
    }

    /**
     * Detections of the period: bars, severity classes and categories, from a
     * single grouped scan.
     *
     * @return array<string, mixed>
     */
    private function getDetections(int $start, int $step, int $bars): array
    {
        $chart = [];
        for ($i = 0; $i < $bars; $i++) {
            $chart[intdiv($start, $step) + $i] = ['start' => $start + $i * $step, 'count' => 0];
        }

        $severities = array_fill_keys(array_keys(Severity::CLASSES), 0);
        $categories = [];
        $total = 0;
        $rows = $this->db->query(
            "SELECT CAST(strftime('%s', timestamp) AS INTEGER) / $step AS slot, severity, categories, COUNT(*) AS cnt
               FROM honeypot_logs WHERE timestamp >= ? GROUP BY slot, severity, categories",
            [gmdate('Y-m-d H:i:s', $start)]
        );
        while ($row = $rows->fetch()) {
            $count = (int) $row['cnt'];
            $total += $count;
            if (isset($chart[$row['slot']])) {
                $chart[$row['slot']]['count'] += $count;
            }
            $severities[Severity::classOf(Severity::score((int) $row['severity'], $row['categories']))] += $count;
            foreach (explode(',', $row['categories']) as $id) {
                $categories[$id] = ($categories[$id] ?? 0) + $count;
            }
        }
        arsort($categories);

        $previous = (int) $this->db->query(
            'SELECT COUNT(*) FROM honeypot_logs WHERE timestamp >= ? AND timestamp < ?',
            [gmdate('Y-m-d H:i:s', $start - $bars * $step), gmdate('Y-m-d H:i:s', $start)]
        )->fetchColumn();

        $top = [];
        foreach (array_slice($categories, 0, self::TOP, true) as $id => $count) {
            $top[] = ['id' => (int) $id, 'name' => CategoryRegistry::getName((int) $id), 'count' => $count];
        }

        return [
            'chart'          => array_values($chart),
            'total'          => $total,
            'previous'       => $previous,
            'severities'     => $severities,
            'top_categories' => $top,
        ];
    }

    /**
     * @return array{sources: int, top_sources: list<array<string, mixed>>}
     */
    private function getSources(string $since): array
    {
        // The unary plus keeps SQLite from walking the whole IP index instead of
        // the time range (2 s instead of 15 ms with 200,000 rows).
        $rows = $this->db->query(
            'SELECT ip, COUNT(*) AS count, COUNT(*) OVER () AS sources FROM honeypot_logs
              WHERE timestamp >= ? GROUP BY +ip ORDER BY count DESC LIMIT ?',
            [$since, self::TOP]
        )->fetchAll();

        return ['sources' => (int) ($rows[0]['sources'] ?? 0), 'top_sources' => $rows];
    }

    /**
     * Most requested paths without their query strings.
     *
     * @return list<array{path: string, count: int}>
     */
    private function getTopPaths(string $since): array
    {
        return $this->db->query(
            'SELECT ' . LogViewer::PATH . " AS path, COUNT(*) AS count
               FROM honeypot_logs WHERE timestamp >= ? GROUP BY path ORDER BY count DESC LIMIT ?",
            [$since, self::TOP]
        )->fetchAll();
    }

    /**
     * @return array<string, string|int>
     */
    private function getSystem(): array
    {
        $dbPath = (string) $this->config->get('db_path', '');

        return [
            'version'     => Version::current(),
            'php'         => PHP_VERSION,
            'cms_profile' => (string) $this->config->get('cms_profile', 'wordpress'),
            'db_size'     => Html::bytes((int) @filesize($dbPath)),
            'log_entries' => (int) $this->db->query('SELECT COUNT(*) FROM honeypot_logs')->fetchColumn(),
        ];
    }

    /**
     * Set when the API refuses the key.
     *
     * @return array{since: int, http_code: int, message: string}|null
     */
    private function getKeyProblem(): ?array
    {
        return method_exists($this->reportClient, 'getKeyProblem') ? $this->reportClient::getKeyProblem($this->config) : null;
    }

    /**
     * Status of the queue runs. The file may come from an older version or be
     * damaged, so every value gets its type here.
     *
     * @return array{last_run: string, last_result: array<string, mixed>, total_sent: int, total_failed: int, history: list<array{time: string, sent: int, failed: int}>}
     */
    private function readRunStatus(): array
    {
        $file = dirname((string) $this->config->get('db_path', '')) . '/cron_status.json';
        $data = is_file($file) ? json_decode((string) file_get_contents($file), true) : null;
        $data = is_array($data) ? $data : [];
        $text = static fn (mixed $value): string => is_string($value) ? $value : '';

        $history = [];
        foreach (array_filter((array) ($data['history'] ?? []), 'is_array') as $run) {
            $history[] = ['time' => $text($run['time'] ?? ''), 'sent' => (int) ($run['sent'] ?? 0), 'failed' => (int) ($run['failed'] ?? 0)];
        }

        return [
            'last_run'     => $text($data['last_run'] ?? ''),
            'last_result'  => (array) ($data['last_result'] ?? []),
            'total_sent'   => (int) ($data['total_sent'] ?? 0),
            'total_failed' => (int) ($data['total_failed'] ?? 0),
            'history'      => $history,
        ];
    }

    /** The status file holds server-local time, unlike the database. */
    private static function timestamp(string $local): ?int
    {
        $ts = strtotime($local);

        return $ts === false ? null : $ts;
    }
}
