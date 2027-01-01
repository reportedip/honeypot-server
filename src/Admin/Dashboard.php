<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Admin;

use ReportedIp\Honeypot\Core\Config;
use ReportedIp\Honeypot\Core\Version;
use ReportedIp\Honeypot\Detection\CategoryRegistry;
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
        private readonly Config $config
    ) {}

    /**
     * @return array<string, mixed>
     */
    public function getData(string $range): array
    {
        $range = isset(self::RANGES[$range]) ? $range : '24h';
        [$step, $bars] = self::RANGES[$range];
        // Full buckets only: the last bar is the current hour or day.
        $start = (intdiv(time(), $step) - $bars + 1) * $step;
        $since = gmdate('Y-m-d H:i:s', $start);
        $reporting = $this->getReporting();

        return [
            'range'      => $range,
            'reporting'  => $reporting,
            'attention'  => $this->getAttention($reporting),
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
     * @return array<string, mixed> state is ok, warn or error.
     */
    public function getReporting(): array
    {
        $mode = $this->config->get('queue_mode', 'web') === 'cron' ? 'cron' : 'web';
        $run = $this->readRunStatus();
        $last = $run['last_result'] ?? [];
        $lastRun = self::timestamp($run['last_run'] ?? null);

        $lastSuccess = null;
        foreach ($run['history'] ?? [] as $entry) {
            if (($entry['sent'] ?? 0) > 0) {
                $lastSuccess = self::timestamp($entry['time'] ?? null);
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
            'total_sent'   => (int) ($run['total_sent'] ?? 0),
            'total_failed' => (int) ($run['total_failed'] ?? 0),
            'history'      => array_reverse($run['history'] ?? []),
        ];
    }

    /**
     * Things the operator should look at, most urgent first.
     *
     * @param array<string, mixed> $reporting
     * @return list<array{level: string, title: string, text: string, link: string, label: string}>
     */
    private function getAttention(array $reporting): array
    {
        $items = [];
        $add = static function (string $level, string $title, string $text, string $link, string $label) use (&$items): void {
            $items[] = ['level' => $level, 'title' => $title, 'text' => $text, 'link' => $link, 'label' => $label];
        };

        if ((string) $this->config->get('api_key', '') === '') {
            $add('error', 'Add your Community Access Key', 'Enter it as api_key in config/config.php. You get a free key from 1@reportedip.com.', 'mailto:1@reportedip.com', 'Request a key');
        }

        // A refusal because the address is whitelisted upstream is normal.
        $failure = $this->db->query(
            "SELECT id, last_failure_reason FROM honeypot_logs
              WHERE last_failure_at >= datetime('now', '-1 day') AND COALESCE(last_failure_reason, '') NOT LIKE '%whitelist%'
              ORDER BY last_failure_at DESC LIMIT 1"
        )->fetch();
        if ($failure !== false) {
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
            "SELECT CASE WHEN instr(request_uri, '?') > 0
                         THEN substr(request_uri, 1, instr(request_uri, '?') - 1)
                         ELSE request_uri END AS path,
                    COUNT(*) AS count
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
     * Status of the queue runs, written by cli.php and WebCronProcessor.
     *
     * @return array<string, mixed>
     */
    private function readRunStatus(): array
    {
        $file = dirname((string) $this->config->get('db_path', '')) . '/cron_status.json';
        $data = is_file($file) ? json_decode((string) file_get_contents($file), true) : null;

        return is_array($data) ? $data : [];
    }

    /** The status file holds server-local time, unlike the database. */
    private static function timestamp(?string $local): ?int
    {
        $ts = $local === null ? false : strtotime($local);

        return $ts === false ? null : $ts;
    }
}
