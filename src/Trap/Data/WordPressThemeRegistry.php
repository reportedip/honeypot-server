<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Trap\Data;

use ReportedIp\Honeypot\Detection\VulnerabilityCatalog;
use ReportedIp\Honeypot\Profile\CmsVersion;

/**
 * Registry of emulated WordPress themes with style.css generation.
 *
 * Every theme of the vulnerability catalogue is "installed" in its last
 * vulnerable version, plus the default Twenty* themes and Avada.
 */
final class WordPressThemeRegistry
{
    /** @var array<string, array{name: string, version: string, description: string, author: string, author_uri: string, requires: string, requires_php: string, license: string, text_domain: string, tags: string[]}> */
    private const THEMES = [
        'twentytwentyfive' => [
            'name' => 'Twenty Twenty-Five',
            'version' => '1.5',
            'description' => 'Twenty Twenty-Five emphasizes simplicity and adaptability. It offers flexible design options, supported by a variety of patterns for different page types.',
            'author' => 'the WordPress team',
            'author_uri' => 'https://wordpress.org',
            'requires' => '6.7',
            'tested' => CmsVersion::WORDPRESS,
            'requires_php' => '7.2',
            'license' => 'GNU General Public License v2 or later',
            'text_domain' => 'twentytwentyfive',
            'tags' => ['one-column', 'custom-colors', 'custom-menu', 'custom-logo', 'editor-style', 'featured-images', 'full-site-editing', 'block-patterns', 'rtl-language-support', 'sticky-post', 'threaded-comments', 'translation-ready', 'wide-blocks', 'block-styles', 'style-variations', 'accessibility-ready', 'blog', 'portfolio', 'news'],
        ],
        'twentytwentyfour' => [
            'name' => 'Twenty Twenty-Four',
            'version' => '1.0',
            'description' => 'Twenty Twenty-Four is designed to be flexible, versatile and applicable to any website.',
            'author' => 'the WordPress team',
            'author_uri' => 'https://wordpress.org',
            'requires' => '6.4',
            'requires_php' => '7.0',
            'license' => 'GNU General Public License v2 or later',
            'text_domain' => 'twentytwentyfour',
            'tags' => ['one-column', 'custom-colors', 'custom-menu', 'custom-logo', 'editor-style', 'featured-images', 'full-site-editing', 'block-patterns', 'wide-blocks', 'accessibility-ready', 'blog', 'portfolio'],
        ],
        'twentytwentythree' => [
            'name' => 'Twenty Twenty-Three',
            'version' => '1.3',
            'description' => 'Twenty Twenty-Three is designed to take advantage of the new design tools introduced in WordPress 6.1.',
            'author' => 'the WordPress team',
            'author_uri' => 'https://wordpress.org',
            'requires' => '6.1',
            'requires_php' => '5.9',
            'license' => 'GNU General Public License v2 or later',
            'text_domain' => 'twentytwentythree',
            'tags' => ['one-column', 'custom-colors', 'custom-menu', 'custom-logo', 'editor-style', 'featured-images', 'full-site-editing', 'block-patterns', 'wide-blocks', 'accessibility-ready'],
        ],
        'Avada' => [
            'name' => 'Avada',
            'version' => '7.11.4',
            'description' => 'Avada is the #1 selling WordPress theme on the market. It is a versatile and multi-purpose theme, with a powerful options network.',
            'author' => 'ThemeFusion',
            'author_uri' => 'https://theme-fusion.com',
            'requires' => '5.8',
            'requires_php' => '7.0',
            'license' => 'ThemeForest Regular License',
            'text_domain' => 'Avada',
            'tags' => ['multipurpose', 'responsive', 'business', 'portfolio', 'woocommerce', 'one-page', 'agency'],
        ],
    ];

    /**
     * Subdirectories that return 403 Forbidden for premium themes.
     */
    private const PROTECTED_DIRS = ['includes', 'framework', 'lib', 'vendor', 'admin'];

    /** @var array<string, array{name: string, version: string, description: string, author: string, author_uri: string, requires: string, tested: string, requires_php: string, license: string, text_domain: string, tags: string[]}>|null */
    private static ?array $themes = null;

    /**
     * Get all registered themes.
     *
     * @return array<string, array{name: string, version: string, description: string, author: string, author_uri: string, requires: string, tested: string, requires_php: string, license: string, text_domain: string, tags: string[]}>
     */
    public static function getThemes(): array
    {
        if (self::$themes !== null) {
            return self::$themes;
        }

        $themes = self::THEMES;
        foreach (VulnerabilityCatalog::advertised('wp-theme') as $slug => $entry) {
            $themes[$slug] = ['version' => $entry['version']] + ($themes[$slug] ?? [
                'name'         => $entry['product'],
                'description'  => $entry['product'] . ' is a multi-purpose WordPress theme.',
                'author'       => $entry['author'],
                'author_uri'   => 'https://wordpress.org/themes/' . $slug . '/',
                'requires'     => '6.0',
                'requires_php' => '7.4',
                'license'      => 'GNU General Public License v2 or later',
                'text_domain'  => $slug,
                'tags'         => ['custom-menu', 'custom-logo', 'featured-images', 'translation-ready'],
            ]);
        }

        return self::$themes = array_map(
            static fn (array $theme): array => $theme + ['tested' => CmsVersion::WORDPRESS],
            $themes
        );
    }

    /**
     * Check if a theme slug is registered.
     */
    public static function hasTheme(string $slug): bool
    {
        return isset(self::getThemes()[$slug]);
    }

    /**
     * Get metadata for a specific theme.
     *
     * @return array{name: string, version: string, description: string, author: string, author_uri: string, requires: string, tested: string, requires_php: string, license: string, text_domain: string, tags: string[]}|null
     */
    public static function getTheme(string $slug): ?array
    {
        return self::getThemes()[$slug] ?? null;
    }

    /**
     * Generate a realistic WordPress theme style.css with standard header comment.
     */
    public static function generateStyleCss(string $slug): ?string
    {
        $theme = self::getTheme($slug);
        if ($theme === null) {
            return null;
        }

        $tags = implode(', ', $theme['tags']);

        return <<<CSS
/*
Theme Name: {$theme['name']}
Theme URI: {$theme['author_uri']}
Author: {$theme['author']}
Author URI: {$theme['author_uri']}
Description: {$theme['description']}
Requires at least: {$theme['requires']}
Tested up to: {$theme['tested']}
Requires PHP: {$theme['requires_php']}
Version: {$theme['version']}
License: {$theme['license']}
License URI: https://www.gnu.org/licenses/gpl-2.0.html
Text Domain: {$theme['text_domain']}
Tags: {$tags}
*/
CSS;
    }

    /**
     * Determine the appropriate response for a theme subdirectory request.
     *
     * @return array{status: int, content_type: string, body: string}|null Null if not a known theme.
     */
    public static function getThemeDirectoryResponse(string $slug, string $subpath): ?array
    {
        if (!self::hasTheme($slug)) {
            return null;
        }

        $subpath = trim($subpath, '/');

        // Root directory: "Silence is golden"
        if ($subpath === '') {
            return [
                'status' => 200,
                'content_type' => 'text/html; charset=UTF-8',
                'body' => '',
            ];
        }

        // Protected subdirectories: 403
        $firstSegment = explode('/', $subpath)[0];
        if (in_array($firstSegment, self::PROTECTED_DIRS, true)) {
            return [
                'status' => 403,
                'content_type' => 'text/html; charset=UTF-8',
                'body' => self::getForbiddenPage(),
            ];
        }

        // CSS/JS assets under assets/ directory
        if (str_starts_with($subpath, 'assets/') && preg_match('/\.(css|js)$/i', $subpath, $m)) {
            $ext = strtolower($m[1]);
            $theme = self::getThemes()[$slug];
            $contentType = $ext === 'css' ? 'text/css; charset=UTF-8' : 'application/javascript; charset=UTF-8';
            $body = "/*!\n * {$theme['name']} v{$theme['version']}\n * (c) {$theme['author']}\n */\n";

            return [
                'status' => 200,
                'content_type' => $contentType,
                'body' => $body,
            ];
        }

        // Other subdirectories: empty 200 (generic "Silence is golden")
        if (str_ends_with($subpath, '/') || !str_contains(basename($subpath), '.')) {
            return [
                'status' => 200,
                'content_type' => 'text/html; charset=UTF-8',
                'body' => '',
            ];
        }

        return null;
    }

    /**
     * Generate minimal CSS content for a theme asset.
     */
    public static function generateMinimalAssetCss(string $slug): ?string
    {
        $theme = self::getTheme($slug);
        if ($theme === null) {
            return null;
        }

        return "/*!\n * {$theme['name']} v{$theme['version']}\n * (c) {$theme['author']}\n */\n";
    }

    private static function getForbiddenPage(): string
    {
        return <<<'HTML'
<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">
<html><head>
<title>403 Forbidden</title>
</head><body>
<h1>Forbidden</h1>
<p>You don't have permission to access this resource.</p>
<hr>
<address>Apache/2.4.58 (Ubuntu) Server at localhost Port 80</address>
</body></html>
HTML;
    }
}
