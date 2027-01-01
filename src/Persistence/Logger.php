<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Persistence;

use ReportedIp\Honeypot\Api\ReportComment;
use ReportedIp\Honeypot\Core\Config;
use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Detection\DetectionPipeline;
use ReportedIp\Honeypot\Detection\DetectionResult;
use ReportedIp\Honeypot\Network\IpResolver;

/**
 * Honeypot event logger.
 *
 * Records detection events into the SQLite database with per-IP rate limiting
 * to prevent log flooding from single sources.
 */
final class Logger
{
    /** Values of honeypot_logs.sent. Only STATUS_PENDING rows are in the queue. */
    public const STATUS_PENDING = 0;
    public const STATUS_SENT = 1;
    /** The API refused the report for good. Older rows: also whitelisted IPs. */
    public const STATUS_REJECTED = 2;
    /** Private or reserved address, a proxy, or unclear who it was: never reported. */
    public const STATUS_NOT_PUBLIC = 3;
    /** Another website made the visitor's browser send it: never reported. */
    public const STATUS_CROSS_SITE = 4;
    /** IP is on the local whitelist or on the one of the API. */
    public const STATUS_WHITELISTED = 5;
    /** Waited too long in the queue to be reported as a current attack. */
    public const STATUS_EXPIRED = 6;

    private const MAX_PENDING_HOURS = 48;

    /** Longer values are cut before they are stored. */
    private const MAX_POST_BYTES = 65536;
    private const MAX_URI_BYTES = 4096;
    private const MAX_USER_AGENT_BYTES = 1024;
    private const MAX_COMMENT_BYTES = 4096;

    private Database $db;
    private Config $config;

    /** @var array<string, int[]> In-memory rate limit tracker: IP => [timestamps] */
    private array $rateLimitCache = [];

    public function __construct(Database $db, Config $config)
    {
        $this->db = $db;
        $this->config = $config;
    }

    /**
     * Log a request with its detection results.
     *
     * @param DetectionResult[] $detectionResults
     */
    public function log(Request $request, array $detectionResults): void
    {
        $ip = $request->getIp();
        $status = match (true) {
            DetectionPipeline::isCausedByOtherSite($request, $detectionResults) => self::STATUS_CROSS_SITE,
            !(new IpResolver($this->config))->isReportable($request)           => self::STATUS_NOT_PUBLIC,
            default                                                            => self::STATUS_PENDING,
        };

        $postData = $request->getPostData();
        $postJson = null;
        if (!empty($postData)) {
            $encoded = json_encode($postData, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
            $postJson = $encoded !== false ? $encoded : '{"error":"encoding failed"}';
            if (strlen($postJson) > self::MAX_POST_BYTES) {
                $postJson = (string) json_encode([
                    'truncated' => mb_strcut($postJson, 0, self::MAX_POST_BYTES, 'UTF-8'),
                ], JSON_UNESCAPED_SLASHES);
            }
        }

        // Parallel requests of one scanner must see each other's rows
        $this->db->exclusive(function () use ($request, $detectionResults, $ip, $status, $postJson): void {
            if (!$this->isRateLimited($ip)) {
                $this->insertNews($request, $detectionResults, $ip, $status, $postJson);
            }
        });
    }

    /**
     * Store what is new about the request: categories and CVE IDs that were not
     * logged for this IP within the cooldown. Stores nothing if there are none.
     *
     * @param DetectionResult[] $detectionResults
     */
    private function insertNews(Request $request, array $detectionResults, string $ip, int $status, ?string $postJson): void
    {
        $loggedCategories = [];

        $cooldownMinutes = (int) $this->config->get('category_cooldown_minutes', 15);
        if ($cooldownMinutes > 0) {
            [$loggedCategories, $loggedCves] = $this->getRecentlyLogged($ip, $cooldownMinutes, $status);

            $detectionResults = array_filter(
                $detectionResults,
                static fn (DetectionResult $r): bool => array_diff($r->getCategories(), $loggedCategories) !== []
                    || array_diff($r->getCves(), $loggedCves) !== []
            );
            if ($detectionResults === []) {
                return;
            }
        }

        $allCategories = array_unique(array_merge(...array_map(
            static fn (DetectionResult $r): array => $r->getCategories(),
            array_values($detectionResults)
        )));
        sort($allCategories);
        // A new CVE in known categories is stored with all of its categories
        $categories = array_diff($allCategories, $loggedCategories) ?: $allCategories;

        usort($detectionResults, static fn (DetectionResult $a, DetectionResult $b): int => $b->getScore() <=> $a->getScore());

        $this->db->insert('honeypot_logs', [
            'ip'             => $ip,
            'categories'     => implode(',', $categories),
            'comment'        => mb_strcut(ReportComment::join(array_map(
                static fn (DetectionResult $r): string => $r->getComment(),
                $detectionResults
            )), 0, self::MAX_COMMENT_BYTES, 'UTF-8'),
            'user_agent'     => mb_strcut($request->getUserAgent(), 0, self::MAX_USER_AGENT_BYTES, 'UTF-8'),
            'request_uri'    => mb_strcut($request->getUri(), 0, self::MAX_URI_BYTES, 'UTF-8'),
            'request_method' => $request->getMethod(),
            'post_data'      => $postJson,
            'severity'       => max(array_map(static fn (DetectionResult $r): int => $r->getScore(), $detectionResults)),
            'analyzers'      => implode(',', array_unique(array_map(
                static fn (DetectionResult $r): string => $r->getAnalyzerName(),
                $detectionResults
            ))),
            'cve'            => implode(',', array_unique(array_merge(...array_map(
                static fn (DetectionResult $r): array => $r->getCves(),
                $detectionResults
            )))),
            'host'           => substr($request->getHeader('Host') ?? '', 0, 255),
            'sent'           => $status,
        ]);

        // Track for rate limiting
        $this->trackRequest($ip);
    }

    /**
     * Get recent log entries.
     *
     * @return array<int, array<string, mixed>>
     */
    public function getRecentLogs(int $limit = 100, int $offset = 0): array
    {
        $stmt = $this->db->query(
            'SELECT * FROM honeypot_logs ORDER BY timestamp DESC LIMIT ? OFFSET ?',
            [$limit, $offset]
        );
        return $stmt->fetchAll();
    }

    /**
     * Get log entries for a specific IP.
     *
     * @return array<int, array<string, mixed>>
     */
    public function getLogsByIp(string $ip, int $limit = 50): array
    {
        $stmt = $this->db->query(
            'SELECT * FROM honeypot_logs WHERE ip = ? ORDER BY timestamp DESC LIMIT ?',
            [$ip, $limit]
        );
        return $stmt->fetchAll();
    }

    /**
     * Get unsent log entries (pending API reporting).
     *
     * @return array<int, array<string, mixed>>
     */
    public function getUnsent(?int $limit = null): array
    {
        if ($limit !== null) {
            $stmt = $this->db->query(
                'SELECT * FROM honeypot_logs WHERE sent = 0 ORDER BY timestamp ASC LIMIT ?',
                [$limit]
            );
        } else {
            $stmt = $this->db->query(
                'SELECT * FROM honeypot_logs WHERE sent = 0 ORDER BY timestamp ASC'
            );
        }
        return $stmt->fetchAll();
    }

    /**
     * Mark log entries as sent to the API.
     *
     * @param int[] $ids
     */
    public function markSent(array $ids): void
    {
        if (empty($ids)) {
            return;
        }

        $placeholders = implode(',', array_fill(0, count($ids), '?'));
        $this->db->query(
            sprintf('UPDATE honeypot_logs SET sent = 1 WHERE id IN (%s)', $placeholders),
            $ids
        );
    }

    /**
     * Take reports out of the queue that waited too long: the address may
     * belong to somebody else by now.
     *
     * @return int Number of rows closed.
     */
    public static function expirePending(Database $db): int
    {
        return $db->query(
            'UPDATE honeypot_logs SET sent = ? WHERE sent = 0 AND timestamp < datetime(\'now\', ?)',
            [self::STATUS_EXPIRED, '-' . self::MAX_PENDING_HOURS . ' hours']
        )->rowCount();
    }

    /**
     * Get aggregate statistics.
     *
     * @return array<string, mixed>
     */
    public function getStats(): array
    {
        $pdo = $this->db->getConnection();

        $total = (int) $pdo->query('SELECT COUNT(*) FROM honeypot_logs')->fetchColumn();

        $today = (int) $this->db->query(
            'SELECT COUNT(*) FROM honeypot_logs WHERE DATE(timestamp) = DATE(\'now\')'
        )->fetchColumn();

        $uniqueIps = (int) $pdo->query('SELECT COUNT(DISTINCT ip) FROM honeypot_logs')->fetchColumn();

        $pending = (int) $pdo->query('SELECT COUNT(*) FROM honeypot_logs WHERE sent = 0')->fetchColumn();

        // Top categories
        $catStmt = $pdo->query(
            'SELECT categories, COUNT(*) as cnt FROM honeypot_logs GROUP BY categories ORDER BY cnt DESC LIMIT 10'
        );
        $topCategories = $catStmt->fetchAll();

        // Top IPs
        $ipStmt = $pdo->query(
            'SELECT ip, COUNT(*) as cnt FROM honeypot_logs GROUP BY ip ORDER BY cnt DESC LIMIT 10'
        );
        $topIps = $ipStmt->fetchAll();

        return [
            'total'          => $total,
            'today'          => $today,
            'unique_ips'     => $uniqueIps,
            'pending'        => $pending,
            'top_categories' => $topCategories,
            'top_ips'        => $topIps,
        ];
    }

    /**
     * Delete log entries older than the given number of days.
     *
     * @return int Number of deleted entries.
     */
    public function cleanup(int $days): int
    {
        $stmt = $this->db->query(
            'DELETE FROM honeypot_logs WHERE timestamp < datetime(\'now\', ?)',
            ['-' . $days . ' days']
        );
        return $stmt->rowCount();
    }

    /**
     * Check if the given IP has exceeded the per-minute rate limit.
     */
    public function isRateLimited(string $ip): bool
    {
        $limit = (int) $this->config->get('rate_limit_per_ip', 10);
        $now = time();
        $windowStart = $now - 60;

        // Check in-memory cache first
        if (isset($this->rateLimitCache[$ip])) {
            $this->rateLimitCache[$ip] = array_filter(
                $this->rateLimitCache[$ip],
                static function (int $ts) use ($windowStart): bool {
                    return $ts >= $windowStart;
                }
            );

            if (count($this->rateLimitCache[$ip]) >= $limit) {
                return true;
            }
        }

        // Also check database for cross-request persistence
        $count = (int) $this->db->query(
            'SELECT COUNT(*) FROM honeypot_logs WHERE ip = ? AND timestamp >= datetime(\'now\', \'-1 minute\')',
            [$ip]
        )->fetchColumn();

        return $count >= $limit;
    }

    /**
     * Get category and CVE IDs already logged for an IP within the given time window.
     *
     * @param bool $ignoreCrossSite Leave out rows that are never reported, so
     *                              they cannot hide a later genuine attack.
     * @return array{0: int[], 1: string[]}
     */
    private function getRecentlyLogged(string $ip, int $minutes, int $status): array
    {
        $ignored = match ($status) {
            self::STATUS_CROSS_SITE => [],
            self::STATUS_PENDING    => [self::STATUS_CROSS_SITE, self::STATUS_NOT_PUBLIC],
            default                 => [self::STATUS_CROSS_SITE],
        };
        $rows = $this->db->query(
            'SELECT categories, cve FROM honeypot_logs WHERE ip = ? AND timestamp >= datetime(\'now\', ?)'
                . ($ignored === [] ? '' : ' AND sent NOT IN (' . implode(',', $ignored) . ')'),
            [$ip, '-' . $minutes . ' minutes']
        )->fetchAll();

        return [
            array_map('intval', explode(',', implode(',', array_column($rows, 'categories')))),
            explode(',', implode(',', array_column($rows, 'cve'))),
        ];
    }

    /**
     * Track a request timestamp for rate limiting.
     */
    private function trackRequest(string $ip): void
    {
        if (!isset($this->rateLimitCache[$ip])) {
            $this->rateLimitCache[$ip] = [];
        }
        $this->rateLimitCache[$ip][] = time();
    }
}
