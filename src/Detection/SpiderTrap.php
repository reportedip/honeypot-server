<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Detection;

use ReportedIp\Honeypot\Core\SiteSeed;

/**
 * Honeytoken paths for the spider trap.
 *
 * robots.txt disallows all of them. One is mentioned nowhere else, one is a
 * low-priority entry in the sitemap and one a hidden (display:none) link on the
 * home page. Humans never see them and crawlers that respect robots.txt stay
 * away, so a hit is a bot that ignores the rules or mines them for targets.
 * Every installation has its own paths.
 */
final class SpiderTrap
{
    /** First part of each bait path, keyed by how it is advertised. */
    private const WORDS = [
        'robots'  => ['backup', 'old-site', 'export', 'archive', 'staging', 'copy', 'migration', 'dump'],
        'sitemap' => ['internal/report', 'documents/draft', 'internal/minutes', 'files/minutes', 'reports/internal', 'docs/private', 'download/list'],
        'hidden'  => ['members', 'partner', 'extranet', 'customers', 'portal', 'team', 'intranet', 'clients'],
    ];

    /** Paths of earlier releases, the same everywhere. Crawlers still come back to them. */
    private const PUBLISHED = ['/wp-admin-backup-9f3a2c/', '/internal/private-report-x7k2d/', '/secure-vault-q4m8/'];

    /**
     * The path advertised as a Disallow entry in robots.txt.
     */
    public static function robotsPath(): string
    {
        return self::path('robots');
    }

    /**
     * The path seeded into the XML sitemap.
     */
    public static function sitemapPath(): string
    {
        return self::path('sitemap');
    }

    /**
     * The path embedded as a hidden link on the home page.
     */
    public static function hiddenPath(): string
    {
        return self::path('hidden');
    }

    private static function path(string $place): string
    {
        $suffix = SiteSeed::hex('bait-' . $place, SiteSeed::int('bait-length-' . $place, 4, 8));

        return '/' . SiteSeed::pick('bait-word-' . $place, self::WORDS[$place]) . '-' . $suffix . '/';
    }

    /**
     * All bait paths this site advertises.
     *
     * @return string[]
     */
    public static function all(): array
    {
        return array_map(self::path(...), array_keys(self::WORDS));
    }

    /**
     * Whether the given request path is one of the bait paths.
     */
    public static function matches(string $path): bool
    {
        $normalized = rtrim($path, '/') . '/';

        return in_array($normalized, [...self::all(), ...self::PUBLISHED], true);
    }
}
