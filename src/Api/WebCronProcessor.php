<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Api;

use ReportedIp\Honeypot\Core\Config;
use ReportedIp\Honeypot\Persistence\Database;

/**
 * Web-based cron processor for automatic queue processing.
 *
 * Works on the report queue after a page visit, eliminating the need for an
 * external cron job on shared hosting.
 */
final class WebCronProcessor
{
    public function __construct(
        private readonly Database $db,
        private readonly Config $config,
    ) {}

    /**
     * Send pending reports and run the hourly cleanup.
     *
     * Called after the HTTP response has been flushed to the client. Returns at
     * once when there is nothing to do or another process is already at work;
     * rows that process misses are picked up by the next visit.
     *
     * @param int $timeBudget Seconds this PHP worker may spend on sending.
     * @param bool $visitorWaits True when the visitor still waits for this process.
     */
    public function process(int $timeBudget = 10, bool $visitorWaits = false): void
    {
        $runner = new QueueRunner($this->db, $this->config);

        if ($runner->isCleanupDue() || $this->hasPendingReports()) {
            $runner->run('web', $timeBudget, $visitorWaits);
        }
    }

    private function hasPendingReports(): bool
    {
        return (string) $this->config->get('api_key', '') !== ''
            && $this->db->query('SELECT 1 FROM honeypot_logs WHERE sent = 0 LIMIT 1')->fetchColumn() !== false;
    }
}
