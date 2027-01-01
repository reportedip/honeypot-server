<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Api;

use ReportedIp\Honeypot\Core\Config;
use ReportedIp\Honeypot\Network\IpResolver;
use ReportedIp\Honeypot\Persistence\Database;
use ReportedIp\Honeypot\Persistence\Logger;
use ReportedIp\Honeypot\Persistence\Whitelist;

/**
 * Report queue processor.
 *
 * Reads unsent log entries from the database, bundles them per IP, sends them
 * to the reportedip.com API in batches, and marks them as sent.
 */
final class ReportQueue
{
    /**
     * Days an IP stays on the local whitelist after the API rejected a report
     * for it as whitelisted. Long enough to stop the pointless retries, short
     * enough that an IP losing its upstream whitelisting is picked up again.
     */
    private const UPSTREAM_WHITELIST_TTL_DAYS = 7;

    /** Whoever has an IPv6 /64 can use a new address for every request. */
    private const MAX_REPORTS_PER_IPV6_NETWORK = 5;

    private Database $db;
    private ReportClient $client;
    private Config $config;
    private Whitelist $whitelist;
    private IpResolver $ipResolver;

    /** @var string[] Host names of this honeypot. */
    private array $ownHosts = [];

    public function __construct(Database $db, ReportClient $client, Config $config)
    {
        $this->db = $db;
        $this->client = $client;
        $this->config = $config;
        $this->whitelist = new Whitelist($db);
        $this->ipResolver = new IpResolver($config);
    }

    /**
     * Send pending reports until the queue is empty, the rate limit or a
     * backoff stops the run, or the time budget is used up.
     *
     * All pending rows of one IP go out as ONE report. Must only run while the
     * queue lock is held (see QueueRunner), otherwise reports are sent twice.
     *
     * @return array{sent: int, failed: int, skipped: int, whitelisted: int, errors: string[]}
     *         sent and failed count reports, skipped counts rows.
     */
    public function process(int $timeBudget = 10): array
    {
        $batchSize = max(1, (int) $this->config->get('report_batch_size', 10));
        $deadline = microtime(true) + $timeBudget;
        $result = ['sent' => 0, 'failed' => 0, 'skipped' => 0, 'whitelisted' => 0, 'errors' => []];
        $this->ownHosts = $this->findOwnHosts();
        $failedIps = [];
        $networks = [];

        // The API files a report under the current time
        $result['skipped'] += Logger::expirePending($this->db);

        do {
            $ips = $this->nextIps($batchSize, $failedIps, $networks);

            foreach ($ips as $ip) {
                if (microtime(true) >= $deadline) {
                    return $result;
                }

                if (!$this->ipResolver->isReportableAddress($ip)) {
                    $result['skipped'] += $this->close($ip, Logger::STATUS_NOT_PUBLIC);
                    continue;
                }

                // The IP may have landed on the whitelist after this entry was
                // queued, either mirrored from the API's own verdict or added by
                // the operator. Sending it would just earn another rejection.
                if ($this->whitelist->isWhitelisted($ip)) {
                    $result['skipped'] += $this->close($ip, Logger::STATUS_WHITELISTED);
                    continue;
                }

                if ($this->client->isBackedOff()) {
                    $result['errors'][] = 'Backoff active, stopping batch';
                    return $result;
                }

                if ($this->client->isRateLimited()) {
                    $result['errors'][] = 'Rate limit reached, stopping batch';
                    return $result;
                }

                if (!$this->reportIp($ip, $result)) {
                    $failedIps[$ip] = true;
                }
            }
        } while ($ips !== []);

        return $result;
    }

    /**
     * Pick the IPs to report next: the worst attacks first. Waiting counts as
     * well, so that even the slightest one comes up within the 48 hours a row
     * has, and every failure sets an IP back behind fresh ones.
     *
     * @param array<string, true> $failedIps One attempt per IP and run.
     * @param array<string, int>  $networks  IPs picked in this run per IPv6 /64.
     * @return string[]
     */
    private function nextIps(int $limit, array $failedIps, array &$networks): array
    {
        $rows = $this->db->query(
            "SELECT ip FROM honeypot_logs WHERE sent = 0 GROUP BY ip
              ORDER BY MAX(COALESCE(severity, 0)) + (julianday('now') - julianday(MIN(timestamp))) * 50
                       - 25 * MAX(COALESCE(failed_attempts, 0)) DESC, MIN(id)"
        );
        $ips = [];
        while (count($ips) < $limit && ($ip = $rows->fetchColumn()) !== false) {
            $ip = (string) $ip;
            if (isset($failedIps[$ip])) {
                continue;
            }
            if (str_contains($ip, ':')) {
                $network = bin2hex(substr((string) @inet_pton($ip), 0, 8));
                if (($networks[$network] ?? 0) >= self::MAX_REPORTS_PER_IPV6_NETWORK) {
                    continue;
                }
                $networks[$network] = ($networks[$network] ?? 0) + 1;
            }
            $ips[] = $ip;
        }
        $rows->closeCursor();

        return $ips;
    }

    /**
     * The names this honeypot is reached by. A single client can send any Host
     * header, so a name counts when several different clients used it.
     *
     * @return string[]
     */
    private function findOwnHosts(): array
    {
        return $this->db->query(
            "SELECT host FROM (SELECT host, ip FROM honeypot_logs WHERE host <> '' ORDER BY id DESC LIMIT 5000)
              GROUP BY host HAVING COUNT(DISTINCT ip) >= 3 ORDER BY COUNT(DISTINCT ip) DESC LIMIT 3"
        )->fetchAll(\PDO::FETCH_COLUMN);
    }

    /**
     * Send one report for all rows currently pending for an IP.
     *
     * @param array{sent: int, failed: int, skipped: int, whitelisted: int, errors: string[]} $result
     * @return bool False when the rows stay in the queue for a later attempt.
     */
    private function reportIp(string $ip, array &$result): bool
    {
        // post_data and the user agent are not needed and can be large
        $rows = $this->db->query(
            'SELECT id, categories, severity, cve, host, request_method,
                    substr(comment, 1, 2000) AS comment, substr(request_uri, 1, 500) AS request_uri
               FROM honeypot_logs WHERE ip = ? AND sent = 0 ORDER BY id',
            [$ip]
        )->fetchAll();
        // Rows logged while the request is under way have a higher ID and stay queued
        $lastId = (int) ($rows[count($rows) - 1]['id'] ?? 0);

        $categories = array_unique(array_filter(array_map(
            'intval',
            explode(',', implode(',', array_column($rows, 'categories')))
        )));
        sort($categories);

        if ($categories === []) {
            $result['skipped'] += $this->close($ip, Logger::STATUS_SENT, $lastId);
            return true;
        }

        $success = $this->client->report(
            IpResolver::normalize($ip),
            implode(',', $categories),
            ReportComment::build($rows, (string) ($_SERVER['HTTP_HOST'] ?? ''), $this->ownHosts)
        );

        if ($success) {
            $this->close($ip, Logger::STATUS_SENT, $lastId);
            $result['sent']++;
            return true;
        }

        $error = $this->client->getLastError();
        $this->markFailure($ip, $lastId, $error);
        if ($error !== null) {
            $result['errors'][] = sprintf('#%d [%s] %s', $lastId, $ip, $error);
        }

        if (!$this->client->wasPermanentlyRejected()) {
            $result['failed']++;
            return false;
        }

        // A retry can never succeed, so the rows leave the queue.
        $whitelisted = $this->client->wasWhitelistedUpstream();
        $result['skipped'] += $this->close($ip, $whitelisted ? Logger::STATUS_WHITELISTED : Logger::STATUS_REJECTED, $lastId);

        // The API rejected this IP as whitelisted (verified crawlers and the
        // like). Mirror that verdict locally for a while so the honeypot stops
        // detecting, queueing and sending reports for an IP the API will keep
        // refusing.
        if ($whitelisted && $this->mirrorUpstreamWhitelist($ip)) {
            $result['whitelisted']++;
        }

        return true;
    }

    /**
     * Get the number of unsent entries in the queue.
     */
    public function getQueueSize(): int
    {
        return (int) $this->db->query(
            'SELECT COUNT(*) FROM honeypot_logs WHERE sent = 0'
        )->fetchColumn();
    }

    /**
     * Copy the API's whitelist verdict into the local whitelist.
     *
     * Only exact IPs are mirrored — the API reports the verdict for the single
     * address that was submitted, not for the range it may come from. Private
     * addresses and proxies never are: that would hide every visitor behind them.
     *
     * @return bool True when the IP was written to the whitelist.
     */
    private function mirrorUpstreamWhitelist(string $ip): bool
    {
        if (!$this->ipResolver->isReportableAddress($ip)) {
            return false;
        }

        $this->whitelist->add(
            $ip,
            sprintf('Auto: %s (reportedip.com)', $this->client->getWhitelistReason()),
            self::UPSTREAM_WHITELIST_TTL_DAYS
        );

        return true;
    }

    /**
     * Take the pending rows of an IP out of the queue.
     *
     * @param int $status One of the Logger::STATUS_* values.
     * @param int $lastId Leave rows with a higher ID pending.
     * @return int Number of rows closed.
     */
    private function close(string $ip, int $status, int $lastId = PHP_INT_MAX): int
    {
        return $this->db->query(
            'UPDATE honeypot_logs SET sent = ? WHERE ip = ? AND sent = 0 AND id <= ?',
            [$status, $ip, $lastId]
        )->rowCount();
    }

    /**
     * Persist failure metadata on the log rows so the dashboard can display recent failures.
     */
    private function markFailure(string $ip, int $lastId, ?string $reason): void
    {
        $this->db->query(
            "UPDATE honeypot_logs
                SET failed_attempts = COALESCE(failed_attempts, 0) + 1,
                    last_failure_at = datetime('now'),
                    last_failure_reason = ?
              WHERE ip = ? AND sent = 0 AND id <= ?",
            [$reason !== null ? mb_substr($reason, 0, 500) : null, $ip, $lastId]
        );
    }
}
