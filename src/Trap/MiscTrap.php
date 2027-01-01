<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Trap;

use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Core\Response;
use ReportedIp\Honeypot\Detection\SpiderTrap;
use ReportedIp\Honeypot\Profile\CmsProfile;

/**
 * Miscellaneous static-file trap.
 *
 * Serves robots.txt, feeds, sitemaps, wp-cron.php, the site icon and the core
 * files that browsers, scanners and crawlers expect to find.
 */
class MiscTrap implements TrapInterface
{
    /** Own neutral icon (PNG, 32x32); the logos of the real systems are trademarks. */
    private const ICON = 'iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAYAAABzenr0AAAAX0lEQVR42mNgwAGs3EL+UxMzEAOobSlJjqGX5VgdQW/LMRwxsh0wUJbDHTHqgCHhgE9fvpGFRx0wfBwwmgtGHUCtBDfqgKHrgNFcMLwdMNoqHhQOGPCu2aDonA5U9xwAJlChIv//6k4AAAAASUVORK5CYII=';

    private const ICON_SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#3a4654"/>'
        . '<path fill="#f2f4f6" d="M9 10h14v4H9zM9 18h9v4H9z"/></svg>';

    /** Scripts and styles that the pages of a real installation load. */
    private const ASSETS = '#^(?:'
        . '/wp-includes/js/(?:dist/[\w/-]+|jquery/jquery(?:-migrate)?|wp-embed|wp-emoji-release|wp-util|comment-reply|admin-bar|underscore|backbone|hoverIntent)(?:\.min)?\.js'
        . '|/wp-includes/css/(?:dist/[\w/-]+|dashicons|buttons|admin-bar|editor)(?:-rtl)?(?:\.min)?\.css'
        . '|/wp-admin/css/(?:login|common|forms|admin-menu|dashboard|list-tables|edit|install|l10n|wp-admin)(?:-rtl)?(?:\.min)?\.css'
        . '|/wp-admin/js/(?:common|password-strength-meter|user-profile|password-toggle)(?:\.min)?\.js'
        . '|/wp-admin/load-(?:scripts|styles)\.php'
        . '|/core/misc/(?:drupal|drupal\.init|ajax|form|states)\.js|/core/assets/vendor/(?:jquery/jquery|once/once)\.min\.js'
        . '|/core/themes/olivero/css/base/base\.css'
        . '|/media/system/js/(?:core|messages|joomla-core-loader)(?:\.min)?\.js|/media/vendor/jquery/js/jquery(?:\.min)?\.js'
        . '|/media/templates/(?:site/cassiopeia|administrator/atum)/(?:css/template|js/template)(?:\.min)?\.(?:css|js)'
        . ')$#';

    public function getName(): string
    {
        return 'misc';
    }

    public function handle(Request $request, Response $response, CmsProfile $profile): Response
    {
        foreach ($profile->getDefaultHeaders() as $name => $value) {
            $response->setHeader($name, $value);
        }

        $path = $request->getPath();
        $isWordPress = $profile->getName() === 'wordpress';

        if ($path === '/robots.txt') {
            return $this->serveRobotsTxt($response, $profile);
        }

        if (preg_match('#/feed/?$|^/rss\.xml$#', $path) || $request->getQueryParam('format') === 'feed') {
            return match ($profile->getName()) {
                'drupal' => $this->serveDrupalFeed($response, $profile),
                'joomla' => $this->serveJoomlaFeed($request, $response, $profile),
                default  => $this->serveWordPressFeed($request, $response, $profile),
            };
        }

        if ($path === '/wp-cron.php') {
            return $response->setContentType('text/html; charset=UTF-8')->setBody('');
        }

        // A WordPress site without its own icon sends the browser to this file
        if ($isWordPress && $path === '/favicon.ico') {
            return $response->redirect('/wp-includes/images/w-logo-gray-white-bg.png');
        }
        if (preg_match('#^/(?:favicon\.ico|wp-includes/images/w-logo-[\w-]+\.png|core/(?:misc|themes/olivero)/favicon\.ico|media/system/images/favicon\.ico)$#', $path)) {
            return $response->setContentType($isWordPress ? 'image/png' : 'image/vnd.microsoft.icon')
                ->setBody((string) base64_decode(self::ICON));
        }
        if ($path === '/media/system/images/joomla-favicon.svg') {
            return $response->setContentType('image/svg+xml')->setBody(self::ICON_SVG);
        }

        if ($isWordPress && $path === '/sitemap.xml') {
            return $response->redirect('/wp-sitemap.xml', 301);
        }
        if (preg_match('#^/wp-sitemap(?:-index)?\.xsl$#', $path)) {
            return $this->serveSitemapStylesheet($response);
        }
        if (preg_match('#^/(?:wp-)?sitemap(?:-posts-(post|page)-1)?\.xml$#', $path, $match)) {
            return $this->serveSitemap($response, $profile, $match[1] ?? null);
        }

        if (preg_match(self::ASSETS, $path)) {
            return $this->serveMinimalAsset($response, $path);
        }

        // Plugin and theme files of the advertised plugins and themes
        if (preg_match('#^/wp-content/(plugins|themes)/#', $path)) {
            return (new FakeVulnTrap())->handle($request, $response, $profile);
        }

        return (new NotFoundTrap())->handle($request, $response, $profile);
    }

    /**
     * Serve an empty core file with the correct Content-Type.
     */
    private function serveMinimalAsset(Response $response, string $path): Response
    {
        $isStyle = str_ends_with($path, '.css') || str_ends_with($path, '/load-styles.php');
        $response->setContentType($isStyle ? 'text/css; charset=UTF-8' : 'application/javascript; charset=UTF-8');

        return $response->setBody(match (true) {
            str_starts_with($path, '/wp-') => "/*! This file is auto-generated */\n",
            $isStyle                       => "@charset \"UTF-8\";\n",
            default                        => "(function () { 'use strict'; })();\n",
        });
    }

    private function serveRobotsTxt(Response $response, CmsProfile $profile): Response
    {
        $name = $profile->getName();
        $lines = ['User-agent: *'];

        switch ($name) {
            case 'drupal':
                $lines[] = '# CSS, JS, Images';
                foreach (['core', 'profiles'] as $directory) {
                    foreach (['css$', 'css?', 'js$', 'js?', 'gif', 'jpg', 'jpeg', 'png', 'svg'] as $type) {
                        $lines[] = "Allow: /{$directory}/*.{$type}";
                    }
                }
                array_push($lines, '# Directories', 'Disallow: /core/', 'Disallow: /profiles/', '# Files', 'Disallow: /README.md');
                foreach (['' => 'clean URLs', '/index.php' => 'no clean URLs'] as $prefix => $label) {
                    $lines[] = "# Paths ({$label})";
                    foreach (['admin/', 'comment/reply/', 'filter/tips', 'node/add/', 'search/', 'user/register', 'user/password', 'user/login', 'user/logout'] as $path) {
                        $lines[] = "Disallow: {$prefix}/{$path}";
                    }
                }
                break;

            case 'joomla':
                foreach (['administrator', 'api', 'bin', 'cache', 'cli', 'components', 'includes', 'installation', 'language',
                    'layouts', 'libraries', 'logs', 'modules', 'plugins', 'tmp'] as $directory) {
                    $lines[] = "Disallow: /{$directory}/";
                }
                break;

            default:
                array_push($lines, 'Disallow: /wp-admin/', 'Allow: /wp-admin/admin-ajax.php');
        }

        // Spider-trap bait, flagged by SpiderTrapAnalyzer. All of it is disallowed,
        // also what the sitemap and the home page link to, so that crawlers that
        // follow the rules never get reported.
        foreach (SpiderTrap::all() as $bait) {
            $lines[] = "Disallow: {$bait}";
        }

        $sitemap = $profile->getSiteUrl() . ($name === 'wordpress' ? '/wp-sitemap.xml' : '/sitemap.xml');

        return $response->setContentType('text/plain; charset=utf-8')
            ->setBody(implode("\n", $lines) . "\n\nSitemap: {$sitemap}\n");
    }

    /**
     * The newest posts, with all values escaped for XML.
     *
     * @return list<array{id: int, url: string, title: string, author: string, category: string, excerpt: string, content: string, date: string}>
     */
    private function feedItems(CmsProfile $profile): array
    {
        $posts = array_filter($profile->getSiteContent(), static fn (array $entry): bool => $entry['content_type'] === 'post');

        return array_map(static fn (array $post): array => [
            'id'       => (int) $post['id'],
            'url'      => self::xml($profile->getSiteUrl() . $post['url']),
            'title'    => self::xml($post['title']),
            'author'   => self::xml($post['author'] ?: 'admin'),
            'category' => self::xml($post['category'] ?: 'Uncategorized'),
            'excerpt'  => self::xml($post['excerpt']),
            'content'  => str_replace(']]>', ']]&gt;', preg_replace('/<!-- .*? -->\s*/s', '', $post['content']) ?? ''),
            'date'     => gmdate('D, d M Y H:i:s', strtotime($post['published_date']) ?: 0) . ' +0000',
        ], array_slice(array_values($posts), 0, 10));
    }

    private static function xml(mixed $value): string
    {
        return htmlspecialchars((string) $value, ENT_XML1 | ENT_QUOTES, 'UTF-8');
    }

    private function serveWordPressFeed(Request $request, Response $response, CmsProfile $profile): Response
    {
        $data = $profile->getTemplateData();
        $site = self::xml($profile->getSiteUrl());
        $title = self::xml($data['site_name']);
        $tagline = self::xml($data['tagline']);
        $self = self::xml($profile->getSiteUrl() . $request->getPath());
        $posts = $this->feedItems($profile);
        $changed = $posts[0]['date'] ?? gmdate('D, d M Y H:i:s') . ' +0000';

        // Everything but the site, its categories and authors is a comment feed
        $items = '';
        $language = '';
        if (preg_match('#^/(?:(?:category|tag|author)/[^/]+/)?feed/?$#', $request->getPath()) === 1) {
            $language = "\n\t<language>{$data['language']}</language>";
            foreach ($posts as $post) {
                $items .= <<<XML

	<item>
		<title>{$post['title']}</title>
		<link>{$post['url']}</link>
					<comments>{$post['url']}#respond</comments>
		
		<dc:creator><![CDATA[{$post['author']}]]></dc:creator>
		<pubDate>{$post['date']}</pubDate>
				<category><![CDATA[{$post['category']}]]></category>
		<guid isPermaLink="false">{$site}/?p={$post['id']}</guid>

					<description><![CDATA[{$post['excerpt']}]]></description>
										<content:encoded><![CDATA[
{$post['content']}
]]></content:encoded>
					
					<wfw:commentRss>{$post['url']}feed/</wfw:commentRss>
			<slash:comments>0</slash:comments>
		
		
			</item>
XML;
            }
        } else {
            $title = ($data['content_language'] === 'de' ? 'Kommentare für ' : 'Comments for ') . $title;
        }

        return $response->setContentType('application/rss+xml; charset=UTF-8')->setBody(<<<XML
<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"
	xmlns:content="http://purl.org/rss/1.0/modules/content/"
	xmlns:wfw="http://wellformedweb.org/CommentAPI/"
	xmlns:dc="http://purl.org/dc/elements/1.1/"
	xmlns:atom="http://www.w3.org/2005/Atom"
	xmlns:sy="http://purl.org/rss/1.0/modules/syndication/"
	xmlns:slash="http://purl.org/rss/1.0/modules/slash/"
	>

<channel>
	<title>{$title}</title>
	<atom:link href="{$self}" rel="self" type="application/rss+xml" />
	<link>{$site}</link>
	<description>{$tagline}</description>
	<lastBuildDate>{$changed}</lastBuildDate>{$language}
	<sy:updatePeriod>
	hourly	</sy:updatePeriod>
	<sy:updateFrequency>
	1	</sy:updateFrequency>
	<generator>https://wordpress.org/?v={$profile->getVersion()}</generator>{$items}
	</channel>
</rss>

XML);
    }

    private function serveDrupalFeed(Response $response, CmsProfile $profile): Response
    {
        $data = $profile->getTemplateData();
        $site = self::xml($profile->getSiteUrl());
        $title = self::xml($data['site_name']);
        $items = '';
        foreach ($this->feedItems($profile) as $post) {
            $description = self::xml('<p>' . $post['excerpt'] . '</p>');
            $items .= <<<XML
    <item>
  <title>{$post['title']}</title>
  <link>{$post['url']}</link>
  <description>{$description}</description>
  <pubDate>{$post['date']}</pubDate>
    <dc:creator>{$post['author']}</dc:creator>
    <guid isPermaLink="false">{$post['id']} at {$site}</guid>
    </item>

XML;
        }

        return $response->setContentType('application/rss+xml; charset=utf-8')->setBody(<<<XML
<?xml version="1.0" encoding="utf-8"?>
<rss xmlns:dc="http://purl.org/dc/elements/1.1/" version="2.0" xml:base="{$site}/">
  <channel>
    <title>{$title}</title>
    <link>{$site}/</link>
    <description/>
    <language>{$data['language']}</language>
    
{$items}
  </channel>
</rss>

XML);
    }

    private function serveJoomlaFeed(Request $request, Response $response, CmsProfile $profile): Response
    {
        $data = $profile->getTemplateData();
        $site = self::xml($profile->getSiteUrl());
        $self = self::xml($profile->getSiteUrl() . $request->getUri());
        $title = self::xml($data['site_name']);
        $now = gmdate('D, d M Y H:i:s') . ' +0000';
        $language = strtolower($data['language']);
        $items = '';
        foreach ($this->feedItems($profile) as $post) {
            $items .= <<<XML

		<item>
			<title>{$post['title']}</title>
			<link>{$post['url']}</link>
			<guid isPermaLink="true">{$post['url']}</guid>
			<description><![CDATA[{$post['content']}]]></description>
			<category>{$post['category']}</category>
			<pubDate>{$post['date']}</pubDate>
		</item>
XML;
        }

        return $response->setContentType('application/rss+xml; charset=utf-8')->setBody(<<<XML
<?xml version="1.0" encoding="utf-8"?>
<!-- generator="Joomla! - Open Source Content Management" -->
<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">
	<channel>
		<title>{$title}</title>
		<description></description>
		<link>{$site}/</link>
		<lastBuildDate>{$now}</lastBuildDate>
		<generator>Joomla! - Open Source Content Management</generator>
		<atom:link rel="self" type="application/rss+xml" href="{$self}"/>
		<language>{$language}</language>{$items}
	</channel>
</rss>

XML);
    }

    /**
     * WordPress splits its sitemap: an index, one file for posts, one for pages.
     * The sitemaps of the other systems hold everything in one file.
     */
    private function serveSitemap(Response $response, CmsProfile $profile, ?string $type): Response
    {
        $site = $profile->getSiteUrl();
        $isWordPress = $profile->getName() === 'wordpress';
        $root = $isWordPress && $type === null ? 'sitemapindex' : 'urlset';
        $entries = '';

        if ($root === 'sitemapindex') {
            foreach (['post', 'page'] as $part) {
                $entries .= '<sitemap><loc>' . self::xml("{$site}/wp-sitemap-posts-{$part}-1.xml") . '</loc></sitemap>';
            }
        } else {
            $locations = $type === 'post' ? [] : [$site . '/' => null];
            foreach ($profile->getSiteContent() as $entry) {
                if ($type === null || $entry['content_type'] === $type) {
                    $locations[$site . $entry['url']] = gmdate('Y-m-d\TH:i:s+00:00', strtotime($entry['published_date']) ?: 0);
                }
            }
            if ($type !== 'post') {
                $locations[$site . SpiderTrap::sitemapPath()] = null;
            }
            foreach ($locations as $location => $changed) {
                $entries .= '<url><loc>' . self::xml($location) . '</loc>' . ($changed !== null ? "<lastmod>{$changed}</lastmod>" : '') . '</url>';
            }
        }

        $stylesheet = self::xml($site . '/wp-sitemap' . ($root === 'sitemapindex' ? '-index' : '') . '.xsl');

        return $response->setContentType('application/xml; charset=UTF-8')->setBody(
            '<?xml version="1.0" encoding="UTF-8"?>' . "\n"
            . ($isWordPress ? '<?xml-stylesheet type="text/xsl" href="' . $stylesheet . '" ?>' . "\n" : '')
            . '<' . $root . ' xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">' . $entries . '</' . $root . ">\n"
        );
    }

    private function serveSitemapStylesheet(Response $response): Response
    {
        return $response->setContentType('application/xml; charset=UTF-8')->setBody(<<<'XML'
<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:sitemap="http://www.sitemaps.org/schemas/sitemap/0.9" exclude-result-prefixes="sitemap">
	<xsl:output method="html" encoding="UTF-8" indent="yes" />
	<xsl:template match="/">
		<html>
			<head><title>XML Sitemap</title></head>
			<body>
				<h1>XML Sitemap</h1>
				<table>
					<tr><th>URL</th></tr>
					<xsl:for-each select="//sitemap:loc">
						<tr><td><a href="{.}"><xsl:value-of select="." /></a></td></tr>
					</xsl:for-each>
				</table>
			</body>
		</html>
	</xsl:template>
</xsl:stylesheet>
XML);
    }
}
