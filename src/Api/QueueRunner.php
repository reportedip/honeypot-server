<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Api;

use ReportedIp\Honeypot\Core\Config;
use ReportedIp\Honeypot\Persistence\Cleanup;
use ReportedIp\Honeypot\Persistence\Database;

/**
 * One run over the report queue: send, clean up, save the status.
 *
 * Shared by the web cron and "cli.php process-queue". An exclusive lock on
 * data/queue.lock makes sure only one process at a time sends reports and
 * writes cron_status.json. The operating system releases the lock when the
 * process ends, however it ends.
 */
final class QueueRunner
{
    private const CLEANUP_INTERVAL_SECONDS = 3600;

    public function __construct(
        private readonly Database $db,
        private readonly Config $config,
    ) {}

    /**
     * @param string $mode       'web' or 'cron', shown in the dashboard.
     * @param int    $timeBudget Seconds after which no further report is started.
     * @param bool   $visitorWaits True when a visitor still waits for this process.
     * @return array{sent: int, failed: int, skipped: int, whitelisted: int, errors: string[], remaining: int, cleanup: array<string, int>|null}|null
     *         Null when another process is at work. cleanup is null when none was due.
     */
    public function run(string $mode, int $timeBudget, bool $visitorWaits = false): ?array
    {
        $lock = $this->acquireLock();
        if ($lock === null) {
            return null;
        }

        try {
            if ((string) $this->config->get('api_key', '') === '') {
                $result = ['sent' => 0, 'failed' => 0, 'skipped' => 0, 'whitelisted' => 0, 'errors' => ['No Community Access Key configured']];
            } else {
                // The client reads backoff and rate limit from disk, so it must
                // be created after the previous holder is done.
                $result = (new ReportQueue($this->db, new ReportClient($this->config, $visitorWaits), $this->config))->process($timeBudget);
            }

            $result['remaining'] = (int) $this->db->query('SELECT COUNT(*) FROM honeypot_logs WHERE sent = 0')->fetchColumn();
            $result['cleanup'] = $mode === 'cron' || $this->isCleanupDue()
                ? (new Cleanup($this->db, $this->config))->run((int) $this->config->get('log_retention_days', 90))
                : null;

            // Page visits during a backoff do nothing and are not worth a history entry
            if ($mode === 'cron' || $result['cleanup'] !== null || $result['sent'] + $result['failed'] + $result['skipped'] > 0) {
                $this->saveStatus($mode, $result);
            }

            return $result;
        } finally {
            fclose($lock);
        }
    }

    /**
     * Whether the last cleanup is more than an hour ago.
     */
    public function isCleanupDue(): bool
    {
        return time() - (int) ($this->loadStatus()['last_cleanup_ts'] ?? 0) >= self::CLEANUP_INTERVAL_SECONDS;
    }

    /**
     * @return resource|null Null when another process holds the lock.
     */
    private function acquireLock()
    {
        $file = $this->dataDir() . '/queue.lock';
        // Read access is enough for flock(): the file may belong to the cron user
        $lock = @fopen($file, 'c') ?: @fopen($file, 'r');
        if ($lock === false) {
            return null;
        }

        if (!flock($lock, LOCK_EX | LOCK_NB)) {
            fclose($lock);
            return null;
        }

        return $lock;
    }

    /**
     * @return array<string, mixed>
     */
    private function loadStatus(): array
    {
        $data = json_decode((string) @file_get_contents($this->dataDir() . '/cron_status.json'), true);

        return is_array($data) ? $data : [];
    }

    /**
     * Save the run for the admin dashboard. Needs the lock: totals are added up.
     *
     * @param array{sent: int, failed: int, skipped: int, whitelisted: int, errors: string[], remaining: int, cleanup: array<string, int>|null} $result
     */
    private function saveStatus(string $mode, array $result): void
    {
        $status = $this->loadStatus();
        $now = date('Y-m-d H:i:s');

        $status['last_run'] = $now;
        $status['queue_mode'] = $mode;
        $status['last_result'] = [
            'sent'        => $result['sent'],
            'failed'      => $result['failed'],
            'skipped'     => $result['skipped'],
            'whitelisted' => $result['whitelisted'],
            'remaining'   => $result['remaining'],
            'cleaned'     => $result['cleanup']['log entries'] ?? 0,
            'had_errors'  => $result['errors'] !== [],
        ];

        // Keep the last 24 runs
        $status['history'] = array_slice([
            ['time' => $now, 'sent' => $result['sent'], 'failed' => $result['failed']],
            ...array_values((array) ($status['history'] ?? [])),
        ], 0, 24);

        $status['total_sent'] = (int) ($status['total_sent'] ?? 0) + $result['sent'];
        $status['total_failed'] = (int) ($status['total_failed'] ?? 0) + $result['failed'];
        $status['runs_count'] = (int) ($status['runs_count'] ?? 0) + 1;
        $status['last_cleanup_ts'] = $result['cleanup'] !== null ? time() : (int) ($status['last_cleanup_ts'] ?? 0);

        @file_put_contents($this->dataDir() . '/cron_status.json', json_encode($status, JSON_PRETTY_PRINT), LOCK_EX);
    }

    private function dataDir(): string
    {
        $dbPath = (string) $this->config->get('db_path', '');

        return $dbPath !== '' ? dirname($dbPath) : dirname(__DIR__, 2) . '/data';
    }
}
