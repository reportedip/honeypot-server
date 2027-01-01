<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Admin;

use ReportedIp\Honeypot\Detection\CategoryRegistry;

/**
 * Output helpers of the panel templates.
 *
 * Everything in the log tables was sent by an attacker. Every helper returns
 * markup that is safe to echo; plain values go through e().
 */
final class Html
{
    /** Lucide icons (ISC licence), 24 px grid, stroke 2. */
    private const ICONS = [
        'dashboard' => '<rect width="7" height="9" x="3" y="3" rx="1"/><rect width="7" height="5" x="14" y="3" rx="1"/><rect width="7" height="9" x="14" y="12" rx="1"/><rect width="7" height="5" x="3" y="16" rx="1"/>',
        'logs'      => '<path d="M3 12h.01M3 18h.01M3 6h.01M8 12h13M8 18h13M8 6h13"/>',
        'catalogue' => '<path d="m8 2 1.88 1.88M14.12 3.88 16 2M9 7.13v-1a3 3 0 1 1 6 0v1"/><path d="M12 20c-3.3 0-6-2.7-6-6v-3a4 4 0 0 1 4-4h4a4 4 0 0 1 4 4v3c0 3.3-2.7 6-6 6M12 20v-9M6.53 9C4.6 8.8 3 7.1 3 5M6 13H2M3 21c0-2.1 1.7-3.9 3.8-4M20.97 5c0 2.1-1.6 3.8-3.5 4M22 13h-4M17.2 17c2.1.1 3.8 1.9 3.8 4"/>',
        'visitors'  => '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75"/>',
        'intel'     => '<path d="m15.5 7.5 2.3 2.3a1 1 0 0 0 1.4 0l2.1-2.1a1 1 0 0 0 0-1.4L19 4M21 2l-9.6 9.6"/><circle cx="7.5" cy="15.5" r="5.5"/>',
        'ok'        => '<circle cx="12" cy="12" r="10"/><path d="m9 12 2 2 4-4"/>',
        'webhooks'  => '<path d="M12 22v-5M9 8V2M15 8V2M18 8v5a4 4 0 0 1-4 4h-4a4 4 0 0 1-4-4V8Z"/>',
        'content'   => '<path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4M10 9H8M16 13H8M16 17H8"/>',
        'updates'   => '<path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8M21 3v5h-5M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16M8 16H3v5"/>',
        'logout'    => '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/>',
        'menu'      => '<path d="M4 12h16M4 6h16M4 18h16"/>',
        'warn'      => '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3M12 9v4M12 17h.01"/>',
        'error'     => '<circle cx="12" cy="12" r="10"/><path d="m15 9-6 6M9 9l6 6"/>',
        'info'      => '<circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/>',
        'clock'     => '<circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/>',
        'lock'      => '<rect width="18" height="11" x="3" y="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
        'flag'      => '<path d="M4 15s1-1 4-1 5 2 8 2 4-1 4-1V3s-1 1-4 1-5-2-8-2-4 1-4 1zM4 22v-7"/>',
    ];

    private const SEVERITY_BADGE = ['critical' => 'danger', 'high' => 'warn', 'medium' => 'info', 'low' => 'plain'];

    /** Values of honeypot_logs.sent => label and badge. */
    public const STATUS = [
        0 => ['Waiting', 'warn'],
        1 => ['Reported', 'ok'],
        2 => ['Not reported', 'plain'],
        3 => ['Private address', 'plain'],
        4 => ['Cross-site', 'plain'],
    ];

    /**
     * Escape a value for text and attributes. Invalid UTF-8 is replaced, not
     * dropped: a request must not become invisible because of one bad byte.
     */
    public static function e(mixed $value): string
    {
        return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    /** Hidden form field with the CSRF token. */
    public static function token(string $token): string
    {
        return '<input type="hidden" name="csrf_token" value="' . self::e($token) . '">';
    }

    public static function icon(string $name): string
    {
        return '<svg class="rip-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"'
            . ' stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' . self::ICONS[$name] . '</svg>';
    }

    public static function badge(string $label, string $kind = 'plain'): string
    {
        return sprintf('<span class="rip-badge rip-badge--%s">%s</span>', $kind, self::e($label));
    }

    public static function severity(int $severity, string $categories = ''): string
    {
        $score = Severity::score($severity, $categories);
        $class = Severity::classOf($score);

        return sprintf(
            '<span class="rip-badge rip-badge--dot rip-badge--%s">%s %d</span>',
            self::SEVERITY_BADGE[$class],
            ucfirst($class),
            $score
        );
    }

    public static function status(int $sent): string
    {
        return self::badge(...(self::STATUS[$sent] ?? self::STATUS[2]));
    }

    /** Category names of a stored ID list, linked to the filtered log. */
    public static function categories(string $csv, string $adminPath): string
    {
        $links = [];
        foreach (array_filter(explode(',', $csv), 'is_numeric') as $id) {
            $links[] = sprintf(
                '<a href="%s">%s</a>',
                self::e($adminPath . '/logs?category=' . (int) $id),
                self::e(CategoryRegistry::getName((int) $id))
            );
        }

        return implode(', ', $links);
    }

    /** CVE IDs of a stored list, linked to the filtered log. */
    public static function cves(string $csv, string $adminPath): string
    {
        $links = [];
        foreach (array_filter(array_map('trim', explode(',', $csv))) as $cve) {
            $links[] = sprintf(
                '<a class="rip-nowrap" href="%s">%s</a>',
                self::e($adminPath . '/logs?cve=' . rawurlencode($cve)),
                self::e($cve)
            );
        }

        return implode(', ', $links);
    }

    public static function ip(string $ip, string $adminPath, string $page = 'logs'): string
    {
        return sprintf(
            '<a class="rip-mono rip-nowrap" href="%s">%s</a>',
            self::e($adminPath . '/' . $page . '?ip=' . rawurlencode($ip)),
            self::e($ip)
        );
    }

    /** Link to an external page, opened without a referrer. */
    public static function external(string $url, string $label): string
    {
        return sprintf(
            '<a href="%s" target="_blank" rel="noopener noreferrer">%s<span class="rip-sr"> (opens in a new tab)</span></a>',
            self::e($url),
            self::e($label)
        );
    }

    /** A UTC timestamp from the database. */
    public static function time(?string $utc): string
    {
        $ts = $utc === null || $utc === '' ? false : strtotime($utc . ' UTC');
        if ($ts === false) {
            return 'never';
        }

        return sprintf('<time datetime="%s">%s</time>', gmdate('Y-m-d\TH:i:s\Z', $ts), gmdate('Y-m-d H:i:s', $ts));
    }

    /** "4 minutes ago" for a Unix timestamp. */
    public static function ago(int $timestamp): string
    {
        $seconds = max(0, time() - $timestamp);
        foreach (['day' => 86400, 'hour' => 3600, 'minute' => 60] as $unit => $length) {
            if ($seconds >= $length) {
                $n = intdiv($seconds, $length);

                return sprintf('%d %s%s ago', $n, $unit, $n === 1 ? '' : 's');
            }
        }

        return 'just now';
    }

    public static function bytes(int $bytes): string
    {
        foreach (['GB' => 1073741824, 'MB' => 1048576, 'KB' => 1024] as $unit => $size) {
            if ($bytes >= $size) {
                return sprintf('%.1f %s', $bytes / $size, $unit);
            }
        }

        return $bytes . ' B';
    }

    public static function empty(string $title, string $text, string $action = ''): string
    {
        return sprintf(
            '<div class="rip-empty"><strong>%s</strong>%s%s</div>',
            self::e($title),
            self::e($text),
            $action === '' ? '' : '<br>' . $action
        );
    }

    /**
     * Options of a select element.
     *
     * @param array<int|string, string> $options Value => label.
     */
    public static function options(array $options, string $selected): string
    {
        $html = '';
        foreach ($options as $value => $label) {
            $html .= sprintf(
                '<option value="%s"%s>%s</option>',
                self::e($value),
                (string) $value === $selected ? ' selected' : '',
                self::e($label)
            );
        }

        return $html;
    }

    /**
     * Pagination that keeps the active filters.
     *
     * @param array<string, string> $query
     */
    public static function pager(string $url, array $query, int $page, int $pages): string
    {
        if ($pages <= 1) {
            return '';
        }

        $query = array_filter($query, static fn (string $value): bool => $value !== '');
        $link = static fn (int $target, string $text, string $label): string => sprintf(
            '<a class="rip-pager__page" href="%s" aria-label="%s"%s>%s</a>',
            self::e($url . '?' . http_build_query([...$query, 'page' => $target])),
            $label,
            $target === $page ? ' aria-current="page"' : '',
            $text
        );

        $html = $page > 1 ? $link($page - 1, 'Previous', 'Previous page') : '';
        foreach (array_unique([1, ...range(max(1, $page - 2), min($pages, $page + 2)), $pages]) as $target) {
            $html .= $link($target, number_format($target), 'Page ' . $target);
        }
        $html .= $page < $pages ? $link($page + 1, 'Next', 'Next page') : '';

        return '<nav class="rip-pager" aria-label="Pages">' . $html . '</nav>';
    }
}
