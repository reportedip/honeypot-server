<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Trap;

use ReportedIp\Honeypot\Core\SiteSeed;

/**
 * The icon of this site: a mirrored pattern in a colour of its own.
 *
 * Search engines for servers index icons by hash, so a shipped image would list
 * all installations at once. The logos of the real systems are trademarks.
 */
final class SiteIcon
{
    /** Cells per side and pixels per cell; the remaining pixel on each side is the margin. */
    private const CELLS = 5;
    private const CELL = 6;

    public static function svg(): string
    {
        $path = '';
        foreach (self::pattern() as $y => $row) {
            foreach (array_keys(array_filter($row)) as $x) {
                $path .= sprintf('M%1$d %2$dh%3$dv%3$dh-%3$dz', 1 + $x * self::CELL, 1 + $y * self::CELL, self::CELL);
            }
        }

        return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><path fill="#' . bin2hex(self::colour()) . '" d="' . $path . '"/></svg>';
    }

    /**
     * 32x32 pixels, one bit each, transparent background.
     */
    public static function png(): string
    {
        $pixels = '';
        $pattern = self::pattern();
        for ($y = 0; $y < 32; $y++) {
            $bits = '';
            for ($x = 0; $x < 32; $x++) {
                $bits .= ($pattern[intdiv($y + self::CELL - 1, self::CELL) - 1][intdiv($x + self::CELL - 1, self::CELL) - 1] ?? false) ? '1' : '0';
            }
            $pixels .= "\0" . pack('N', bindec($bits));
        }
        // A stored zlib block, because the zlib extension is not required
        $length = strlen($pixels);
        $data = "\x78\x01\x01" . pack('vv', $length, $length ^ 0xFFFF) . $pixels . hash('adler32', $pixels, true);

        $png = "\x89PNG\r\n\x1a\n";
        foreach ([
            'IHDR' => pack('NNCCCCC', 32, 32, 1, 3, 0, 0, 0),
            'PLTE' => "\xFF\xFF\xFF" . self::colour(),
            'tRNS' => "\0",
            'IDAT' => $data,
            'IEND' => '',
        ] as $type => $chunk) {
            $png .= pack('N', strlen($chunk)) . $type . $chunk . pack('N', crc32($type . $chunk));
        }

        return $png;
    }

    public static function ico(): string
    {
        $png = self::png();

        return pack('vvvCCCCvvVV', 0, 1, 1, 32, 32, 2, 0, 1, 1, strlen($png), 22) . $png;
    }

    /**
     * @return list<list<bool>>
     */
    private static function pattern(): array
    {
        $rows = [];
        for ($y = 0; $y < self::CELLS; $y++) {
            $half = [];
            for ($x = 0; $x < 3; $x++) {
                $half[] = SiteSeed::int("icon-{$y}-{$x}", 0, 1) === 1;
            }
            $rows[] = [$half[0], $half[1], $half[2], $half[1], $half[0]];
        }
        // Never an empty picture
        $rows[2][2] = true;

        return $rows;
    }

    /**
     * Three bytes, dark enough for a light browser tab.
     */
    private static function colour(): string
    {
        return chr(SiteSeed::int('icon-red', 0, 200)) . chr(SiteSeed::int('icon-green', 0, 150)) . chr(SiteSeed::int('icon-blue', 0, 200));
    }
}
