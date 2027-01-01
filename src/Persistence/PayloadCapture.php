<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Persistence;

use ReportedIp\Honeypot\Core\Request;

/**
 * Threat-intel payload store.
 *
 * High-interaction traps (fake admin plugin/theme upload, webshell POST)
 * hand the raw payload here. Bodies are stored base64-encoded. Size per payload,
 * payloads per IP and total size are capped so nobody can fill the disk.
 */
final class PayloadCapture
{
    /** Hard cap on stored payload size (bytes of raw content before encoding). */
    private const MAX_BYTES = 262144; // 256 KiB

    /** Captures stored per IP within one hour. */
    private const MAX_PER_IP_AND_HOUR = 20;

    /** Nothing is stored beyond this size; cleanup() makes room by dropping the oldest. */
    private const MAX_TOTAL_BYTES = 104857600; // 100 MiB

    /** Approximate size of a stored row: base64 content plus metadata. */
    private const ROW_BYTES = '(MIN(size, ' . self::MAX_BYTES . ') * 4 / 3 + 1024)';

    public function __construct(private readonly Database $db) {}

    /**
     * Persist a captured payload, unless a cap is reached or the same content
     * is already stored.
     *
     * @param string $type     Logical source, e.g. 'plugin_upload', 'webshell_post'.
     * @param string $content  Raw payload bytes.
     * @param string $filename Original filename if known.
     */
    public function store(
        Request $request,
        string $type,
        string $content,
        string $filename = '',
        string $contentType = ''
    ): void {
        $size = strlen($content);
        $truncated = $size > self::MAX_BYTES ? substr($content, 0, self::MAX_BYTES) : $content;

        try {
            // One statement, so parallel requests cannot slip past the caps
            $this->db->query(
                "INSERT INTO honeypot_captures
                    (ip, capture_type, filename, content_type, size, content_b64, request_uri, user_agent)
                 SELECT :ip, :type, :filename, :content_type, :size, :content, :uri, :agent
                  WHERE (SELECT COUNT(*) FROM honeypot_captures
                          WHERE ip = :ip AND timestamp >= datetime('now', '-1 hour')) < " . self::MAX_PER_IP_AND_HOUR . '
                    AND (SELECT COALESCE(SUM(' . self::ROW_BYTES . '), 0) FROM honeypot_captures) < ' . self::MAX_TOTAL_BYTES . '
                    AND NOT EXISTS (SELECT 1 FROM honeypot_captures WHERE size = CAST(:size AS INTEGER) AND content_b64 = :content)',
                [
                    'ip'           => $request->getIp(),
                    'type'         => substr($type, 0, 64),
                    'filename'     => substr($filename, 0, 255),
                    'content_type' => substr($contentType, 0, 128),
                    'size'         => $size,
                    'content'      => base64_encode($truncated),
                    'uri'          => substr($request->getUri(), 0, 512),
                    'agent'        => substr($request->getUserAgent(), 0, 512),
                ]
            );
        } catch (\Throwable $e) {
            // Capture is best-effort; never break the trap response.
        }
    }

    /**
     * Delete captures older than the given number of days, and the oldest ones
     * while the table uses more than 80 percent of its size limit.
     *
     * @return int Number of deleted captures.
     */
    public function cleanup(int $days): int
    {
        $overflowId = (int) $this->db->query(
            'SELECT MAX(id) FROM (SELECT id, SUM(' . self::ROW_BYTES . ') OVER (ORDER BY id DESC) AS total FROM honeypot_captures)
              WHERE total > ' . (int) (self::MAX_TOTAL_BYTES * 0.8)
        )->fetchColumn();

        // Small steps: older versions stored without limit, and one huge DELETE
        // would block every other request for its whole duration.
        $deleted = 0;
        do {
            $count = $this->db->query(
                "DELETE FROM honeypot_captures WHERE id IN (
                    SELECT id FROM honeypot_captures WHERE id <= ? OR timestamp < datetime('now', ?) LIMIT 100)",
                [$overflowId, '-' . $days . ' days']
            )->rowCount();
            $deleted += $count;
        } while ($count === 100);

        return $deleted;
    }
}
