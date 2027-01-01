<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Persistence;

use ReportedIp\Honeypot\Core\Config;

/**
 * Retention: removes everything older than the configured number of days.
 *
 * Shared by the web cron, "process-queue" and "cleanup".
 */
final class Cleanup
{
    /** Log files are cut to the last part once they exceed the limit. */
    private const LOG_MAX_BYTES = 2097152;
    private const LOG_KEEP_BYTES = 262144;

    public function __construct(
        private readonly Database $db,
        private readonly Config $config,
    ) {}

    /**
     * @return array<string, int> What was removed => how many.
     */
    public function run(int $days): array
    {
        $dbPath = (string) $this->config->get('db_path', '');
        $dataDir = $dbPath !== '' ? dirname($dbPath) : dirname(__DIR__, 2) . '/data';

        $removed = [
            'reports too old to send'   => Logger::expirePending($this->db),
            'log entries'               => (new Logger($this->db, $this->config))->cleanup($days),
            'visitor entries'           => (new VisitorLogger($this->db))->cleanup($days),
            'captured payloads'         => (new PayloadCapture($this->db))->cleanup($days),
            'honeytokens'               => $this->db->query(
                "DELETE FROM honeypot_honeytokens WHERE COALESCE(triggered_at, issued_at) < datetime('now', ?)",
                ['-' . $days . ' days']
            )->rowCount(),
            // Entries mirrored from the API expire on their own
            'expired whitelist entries' => (new Whitelist($this->db))->purgeExpired(),
            'login counters'            => $this->removeLoginCounters(),
            'log files trimmed'         => (int) self::rotate($dataDir . '/cron.log')
                + (int) self::rotate($dataDir . '/api_errors.log'),
        ];
        $this->db->query(
            "DELETE FROM honeypot_honeytoken_uses
              WHERE last_at < datetime('now', ?) OR token_id NOT IN (SELECT id FROM honeypot_honeytokens)",
            ['-' . $days . ' days']
        );

        return $removed;
    }

    /**
     * Cut a log file that grew beyond 2 MB to its last lines.
     *
     * Reads only the part that is kept: the file can be larger than the memory limit.
     */
    public static function rotate(string $file): bool
    {
        if (!is_file($file) || filesize($file) <= self::LOG_MAX_BYTES) {
            return false;
        }

        $fp = @fopen($file, 'r+');
        if ($fp === false) {
            return false;
        }

        // Writers append with LOCK_EX as well, so no line gets lost in between
        flock($fp, LOCK_EX);
        fseek($fp, -self::LOG_KEEP_BYTES, SEEK_END);
        fgets($fp); // the first line is most likely incomplete
        $kept = (string) stream_get_contents($fp);
        rewind($fp);
        ftruncate($fp, 0);
        fwrite($fp, $kept);
        fclose($fp);

        return true;
    }

    /**
     * Remove the per-IP counter files of BruteForceAnalyzer; they cover 5 minutes.
     */
    private function removeLoginCounters(): int
    {
        $removed = 0;
        foreach (glob(sys_get_temp_dir() . '/honeypot_brute_counters/*.count') ?: [] as $file) {
            if ((int) @filemtime($file) < time() - 3600 && @unlink($file)) {
                $removed++;
            }
        }

        return $removed;
    }
}
