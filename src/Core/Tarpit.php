<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Core;

use ReportedIp\Honeypot\Detection\DetectionResult;

/**
 * Answers time-based SQL injection slowly, so the tool "confirms" a hole that
 * is not there and wastes its own time.
 *
 * Every delay occupies one PHP process. At most two run at the same time and
 * each address gets a few per minute, otherwise the tarpit itself would be a
 * way to take the honeypot down.
 */
final class Tarpit
{
    private const SLOTS = 2;
    private const DELAYS_PER_SLOT_AND_MINUTE = 2;

    /** @var resource|null Lock handle of the running delay. */
    private $slot = null;

    public function __construct(private readonly string $directory)
    {
    }

    /**
     * Whether the request was detected as SQL injection and asks the database to wait.
     *
     * @param DetectionResult[] $results
     */
    public static function applies(Request $request, array $results): bool
    {
        foreach ($results as $result) {
            if ($result->getAnalyzerName() === 'SqlInjection') {
                $haystack = rawurldecode($request->getUri()) . "\n" . $request->getBody()
                    . "\n" . implode("\n", $request->getFlatPost());

                return preg_match(
                    '/\b(?:sleep|pg_sleep|benchmark)\s*\(|waitfor\s+delay|dbms_pipe\.receive_message/i',
                    $haystack
                ) === 1;
            }
        }

        return false;
    }

    /**
     * Reserve a delay for this address. Returns false when it must be answered at once.
     */
    public function acquire(string $ip): bool
    {
        for ($i = 0; $i < self::SLOTS; $i++) {
            $handle = @fopen($this->directory . '/tarpit-' . $i . '.lock', 'c+');
            if ($handle === false) {
                return false;
            }
            if (!flock($handle, LOCK_EX | LOCK_NB)) {
                fclose($handle);
                continue;
            }

            // The lock file doubles as the list of delays of the last minute.
            $recent = json_decode((string) stream_get_contents($handle), true);
            $recent = array_filter(
                is_array($recent) ? $recent : [],
                static fn (mixed $entry): bool => is_array($entry) && ($entry[1] ?? 0) > time() - 60
            );
            $own = array_filter($recent, static fn (array $entry): bool => $entry[0] === $ip);
            if (count($own) >= self::DELAYS_PER_SLOT_AND_MINUTE) {
                fclose($handle);
                continue;
            }

            $recent[] = [$ip, time()];
            ftruncate($handle, 0);
            rewind($handle);
            fwrite($handle, (string) json_encode(array_values($recent)));
            fflush($handle);
            $this->slot = $handle;

            return true;
        }

        return false;
    }

    public function release(): void
    {
        if ($this->slot !== null) {
            fclose($this->slot);
            $this->slot = null;
        }
    }
}
