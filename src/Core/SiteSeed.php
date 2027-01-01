<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Core;

/**
 * One random value per installation, and everything that is derived from it.
 *
 * The source code is public. Whatever a decoy answers with a constant is the
 * same on every installation and nowhere else, so a single search would list
 * them all. Names, bait paths, hashes and icons are derived from this value
 * instead: different on each site, and the same again on the next request.
 */
final class SiteSeed
{
    private const FILENAME = '.site_seed';

    private static string $seed = '';

    /**
     * Read the value from the data directory, or create it on the first request.
     *
     * @param string $fallback Used when the directory cannot be written. Has to
     *                         be stable and unknown to visitors.
     */
    public static function load(string $dataDir, string $fallback): void
    {
        $file = $dataDir . '/' . self::FILENAME;
        self::$seed = self::valid(@file_get_contents($file)) ?? self::create($file) ?? hash('sha256', $fallback);
    }

    /**
     * Parallel first requests wait for the lock and then find the value of the
     * one that came first.
     */
    private static function create(string $file): ?string
    {
        $handle = is_dir(dirname($file)) ? @fopen($file, 'c+') : false;
        if ($handle === false) {
            return null;
        }

        $seed = null;
        if (flock($handle, LOCK_EX)) {
            $seed = self::valid(stream_get_contents($handle));
            if ($seed === null) {
                $seed = bin2hex(random_bytes(16));
                if (!ftruncate($handle, 0) || !rewind($handle) || @fwrite($handle, $seed) !== strlen($seed) || !fflush($handle)) {
                    $seed = null;
                }
            }
        }
        fclose($handle);

        return $seed;
    }

    private static function valid(string|false $value): ?string
    {
        return is_string($value) && preg_match('/^[0-9a-f]{32}$/', $value) === 1 ? $value : null;
    }

    /**
     * Hexadecimal digits that belong to this purpose, up to 64.
     */
    public static function hex(string $purpose, int $length = 64): string
    {
        return substr(hash_hmac('sha256', $purpose, self::$seed), 0, $length);
    }

    public static function int(string $purpose, int $min, int $max): int
    {
        return $min + (int) hexdec(self::hex($purpose, 7)) % ($max - $min + 1);
    }

    /**
     * @template T
     * @param non-empty-list<T> $options
     * @return T
     */
    public static function pick(string $purpose, array $options): mixed
    {
        return $options[self::int($purpose, 0, count($options) - 1)];
    }

    /**
     * The same items in the order of this installation.
     *
     * @param list<string> $items
     * @return list<string>
     */
    public static function shuffle(string $purpose, array $items): array
    {
        usort($items, static fn (string $a, string $b): int => self::hex($purpose . $a) <=> self::hex($purpose . $b));

        return $items;
    }

    /**
     * Random text from the given characters.
     */
    public static function text(string $purpose, int $length, string $characters): string
    {
        $text = '';
        for ($i = 0; $i < $length; $i++) {
            $text .= $characters[self::int($purpose . $i, 0, strlen($characters) - 1)];
        }

        return $text;
    }
}
