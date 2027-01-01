<?php

/**
 * Shared values and helpers of the WordPress front pages.
 *
 * Templates are included inside a closure, so everything defined here is local
 * to the page that requires it.
 *
 * Variables in: $site_name, $site_url, $tagline, $language, $content_language, $site_content
 */

use ReportedIp\Honeypot\Core\SiteSeed;
use ReportedIp\Honeypot\Profile\CmsVersion;

$e = static fn ($value): string => htmlspecialchars((string) $value, ENT_QUOTES, 'UTF-8');

$base = rtrim((string) ($site_url ?? ''), '/');
$version = CmsVersion::WORDPRESS;
$isGerman = ($content_language ?? 'en') === 'de';
$t = static fn (string $en, string $de): string => $isGerman ? $de : $en;

$siteName = $e($site_name ?? '');
$siteTagline = $e($tagline ?? '');

// Cache-busting values that change with every release, like the real build hashes.
$hash = static fn (string $handle): string => SiteSeed::hex($handle . $version, 20);

// A field people do not see. FormSpamAnalyzer knows all three names.
$decoyField = '<div style="position:absolute;left:-9999px" aria-hidden="true"><label>' . $t('Leave this field empty', 'Dieses Feld leer lassen')
    . ' <input type="text" name="' . SiteSeed::pick('decoy-field', ['url_verify', 'fax_number', 'middle_name_2']) . '" value="" tabindex="-1" autocomplete="off" /></label></div>';

$date = static function (string $value) use ($isGerman): string {
    $time = strtotime($value) ?: 0;
    if (!$isGerman) {
        return date('F j, Y', $time);
    }
    $months = ['Januar', 'Februar', 'März', 'April', 'Mai', 'Juni', 'Juli', 'August', 'September', 'Oktober', 'November', 'Dezember'];

    return date('j. ', $time) . $months[(int) date('n', $time) - 1] . date(' Y', $time);
};

$url = static fn (array $entry): string => $base . $entry['url'];

// Stored content is trusted HTML. Blocks get the classes WordPress renders them with.
$blocks = static function (string $html) use ($base): string {
    $html = preg_replace('/<!--\s*\/?wp:.*?-->\s*/s', '', $html) ?? $html;

    return str_replace(
        ['<p>', '<h2>', '<h3>', '<ul>', '<ol>', 'https://example.com'],
        ['<p class="wp-block-paragraph">', '<h2 class="wp-block-heading">', '<h3 class="wp-block-heading">', '<ul class="wp-block-list">', '<ol class="wp-block-list">', $base],
        $html
    );
};

$entries = $site_content ?? [];
$posts = array_values(array_filter($entries, static fn (array $entry): bool => $entry['content_type'] === 'post'));
$pages = array_values(array_filter($entries, static fn (array $entry): bool => $entry['content_type'] === 'page'));
$menuPages = array_values(array_filter(
    $pages,
    static fn (array $entry): bool => !in_array($entry['slug'], ['privacy-policy', 'sample-page', 'contact'], true)
));
$privacyPage = array_values(array_filter($pages, static fn (array $entry): bool => $entry['slug'] === 'privacy-policy'))[0] ?? null;

$searchForm = static function (string $value = '') use ($base, $t): string {
    return '<form role="search" method="get" action="' . $base . '/" class="wp-block-search__button-outside wp-block-search__text-button wp-block-search">'
        . '<label class="wp-block-search__label screen-reader-text" for="wp-block-search__input-2">' . $t('Search', 'Suchen') . '</label>'
        . '<div class="wp-block-search__inside-wrapper"><input class="wp-block-search__input" id="wp-block-search__input-2" placeholder="' . $t('Type here...', 'Hier eingeben …') . '" value="' . $value . '" type="search" name="s" required />'
        . '<button aria-label="' . $t('Search', 'Suchen') . '" class="wp-block-search__button wp-element-button" type="submit">' . $t('Search', 'Suchen') . '</button></div></form>';
};
