<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Profile;

use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Core\Response;
use ReportedIp\Honeypot\Core\SiteSeed;

/**
 * WordPress CMS profile.
 *
 * Emulates the WordPress URL structure, headers, and behaviour.
 */
class WordPressProfile extends CmsProfile
{
    private const TAGLINES = [
        'en' => ['Personal advice and solid work', 'Planned well, done properly', 'Your contact for projects of any size', 'From the first idea to the handover',
            'Small team, short distances', 'Reliable. Local. Personal.', 'We take care of it', 'Good work needs good questions'],
        'de' => ['Persönliche Beratung, solide Arbeit', 'Gut geplant, sauber umgesetzt', 'Ihr Ansprechpartner für Projekte jeder Größe', 'Von der ersten Idee bis zur Übergabe',
            'Kleines Team, kurze Wege', 'Zuverlässig. Regional. Persönlich.', 'Wir kümmern uns darum', 'Gute Arbeit beginnt mit guten Fragen'],
    ];

    public function getName(): string
    {
        return 'wordpress';
    }

    public function getLoginPath(): string
    {
        return '/wp-login.php';
    }

    /**
     * @return array<string, string>
     */
    public function getDefaultHeaders(): array
    {
        // nginx names itself and would contradict the header with its error pages
        return self::runsOnNginx() ? [] : ['Server' => 'Apache/2.4.58 (Ubuntu)'];
    }

    public function applyRouteHeaders(string $trap, Request $request, Response $response): void
    {
        parent::applyRouteHeaders($trap, $request, $response);

        $path = $request->getPath();
        $status = $response->getStatusCode();
        $isRedirect = isset($response->getHeaders()['Location']);
        $isNotFound = $status === 404 && $trap !== 'rest_api';

        if ($isRedirect && $trap !== 'db_admin') {
            $response->setHeader('X-Redirect-By', 'WordPress');
        }
        if ($isNotFound || in_array($trap, ['login', 'registration', 'admin', 'comment'], true)) {
            $response->setHeader('Expires', 'Wed, 11 Jan 1984 05:00:00 GMT');
            $response->setHeader('Cache-Control', 'no-cache, must-revalidate, max-age=0, no-store, private');
        }
        if (in_array($trap, ['login', 'registration'], true)) {
            $secure = str_starts_with($this->siteUrl, 'https:') ? ' secure;' : '';
            $response->addHeader('Set-Cookie', 'wordpress_test_cookie=WP%20Cookie%20check; path=/;' . $secure . ' HttpOnly');
        }
        if (in_array($trap, ['login', 'registration'], true) || ($trap === 'admin' && $status === 200)) {
            $response->setHeader('X-Frame-Options', 'SAMEORIGIN');
            $response->setHeader('Content-Security-Policy', "frame-ancestors 'self';");
            $response->setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
        }

        $isFrontPage = $isNotFound
            || in_array($trap, ['home', 'content', 'search', 'contact'], true)
            || preg_match('#^/(author/|robots\.txt$|(.+/)?feed/?$)#', $path) === 1;
        if ($trap === 'rest_api' || ($isFrontPage && !$isRedirect) || $path === '/favicon.ico') {
            $response->setHeader('Link', '<' . $this->siteUrl . '/wp-json/>; rel="https://api.w.org/"');
        }
        if ($trap === 'content' && $status < 400) {
            $this->applyEntryHeaders($path, $response);
        }
        if ($trap === 'rest_api') {
            $response->setHeader('X-Robots-Tag', 'noindex');
            $response->setHeader('X-Content-Type-Options', 'nosniff');
            $response->setHeader('Access-Control-Expose-Headers', 'X-WP-Total, X-WP-TotalPages, Link');
            $response->setHeader('Access-Control-Allow-Headers', 'Authorization, X-WP-Nonce, Content-Disposition, Content-MD5, Content-Type');
            $response->setHeader('Vary', 'Origin');
            if ($status !== 404) {
                $response->setHeader('Allow', 'GET');
            }
        }
        if (preg_match('#(?<![^/])feed/?$#', $path) === 1 && $status === 200) {
            $posts = array_filter($this->getSiteContent(), static fn (array $entry): bool => $entry['content_type'] === 'post');
            $changed = gmdate('D, d M Y H:i:s', strtotime((string) (reset($posts)['published_date'] ?? '')) ?: time()) . ' GMT';
            $response->setHeader('Last-Modified', $changed);
            $response->setHeader('ETag', '"' . md5($changed) . '"');
        }
    }

    /**
     * Headers that describe the shown post or page, or the one redirected to.
     */
    private function applyEntryHeaders(string $path, Response $response): void
    {
        $location = $response->getHeaders()['Location'] ?? null;
        foreach ($this->getSiteContent() as $entry) {
            if (rtrim($this->siteUrl . $entry['url'], '/') !== rtrim($location ?? $this->siteUrl . $path, '/')) {
                continue;
            }
            if ($entry['content_type'] === 'post') {
                $response->setHeader('X-Pingback', $this->siteUrl . '/xmlrpc.php');
            }
            if ($location !== null) {
                continue;
            }
            $response->addHeader('Link', '<' . $this->siteUrl . '/wp-json/wp/v2/' . $entry['content_type'] . 's/' . (int) $entry['id']
                . '>; rel="alternate"; title="JSON"; type="application/json"');
            $response->addHeader('Link', '<' . $this->siteUrl . '/?p=' . (int) $entry['id'] . '>; rel=shortlink');
        }
    }

    public function getVersion(): string
    {
        return CmsVersion::WORDPRESS;
    }

    /**
     * @return string[]
     */
    public function getVulnerabilityPaths(): array
    {
        return [
            '/wp-content/',
            '/wp-content/plugins/revslider/',
            ...self::configCopies(),
            '/readme.html',
            '/wp-content/debug.log',
            '/wp-json/wp/v2/users',
            '/?author=1',
            '/wp-content/uploads/',
            '/wp-includes/',
        ];
    }

    /**
     * Copies of wp-config.php left on this site. No site has all of them.
     *
     * @return list<string>
     */
    public static function configCopies(): array
    {
        $others = ['/wp-config.php.old', '/wp-config.php~', '/wp-config.php.save', '/wp-config.bak', '/wp-config.php.orig', '/wp-config.txt'];

        return ['/wp-config.php.bak', ...array_slice(SiteSeed::shuffle('config-copies', $others), 0, 2)];
    }

    public function getTemplatePath(): string
    {
        return 'wordpress';
    }

    public function matchRoute(string $path, string $method, array $queryParams = []): string
    {
        // Login / registration
        if ($path === '/wp-login.php' || str_starts_with($path, '/wp-login.php')) {
            return ($queryParams['action'] ?? '') === 'register' ? 'register' : 'login';
        }

        // XML-RPC
        if ($path === '/xmlrpc.php') {
            return 'xmlrpc';
        }

        // REST API (path-based and ?rest_route= fallback)
        if (str_starts_with($path, '/wp-json/') || $path === '/wp-json') {
            return 'api';
        }
        if (isset($queryParams['rest_route'])) {
            return 'api';
        }

        // Misc WordPress files (robots.txt, feed, wp-cron, sitemap, jquery, index.php)
        if ($path === '/robots.txt' || $path === '/favicon.ico' || preg_match('#^/(wp-)?sitemap(-posts-(post|page)-1|-index)?\.x[ms]l$#', $path)) {
            return 'misc';
        }
        if (preg_match('#(?<![^/])feed/?$#', $path)) {
            return 'misc';
        }
        if ($path === '/wp-cron.php') {
            return 'misc';
        }
        if (preg_match('#^/wp-(includes|admin)/(js|css|images)/.+\.(js|css|png)$|^/wp-admin/load-(styles|scripts)\.php$#', $path)) {
            return 'misc';
        }

        // Scripts and styles of plugins and themes show the version
        if (preg_match('#^/wp-content/(plugins|themes)/[\w-]+/(.+/)?[^/]+\.(css|js)$#i', $path)) {
            return 'vuln';
        }

        // Static assets in themes, plugins and uploads (CSS, JS, images, fonts)
        if (preg_match('#^/wp-content/.+\.(css|js|png|jpg|jpeg|gif|svg|woff2?|ttf|eot|ico|map)$#i', $path)) {
            return 'misc';
        }

        // Admin area
        if (str_starts_with($path, '/wp-admin')) {
            return 'admin';
        }

        // Comment posting
        if ($path === '/wp-comments-post.php') {
            return 'comment';
        }

        // Search (check query params, not the path)
        if ($method === 'GET' && isset($queryParams['s'])) {
            return 'search';
        }

        // Author enumeration (check query params for ?author=)
        if (isset($queryParams['author']) || preg_match('#^/author/.+#', $path)) {
            return 'vuln';
        }

        // WordPress core directories (also without trailing slash)
        if ($path === '/wp-content' || $path === '/wp-includes') {
            return 'vuln';
        }

        // Vulnerability paths
        foreach ($this->getVulnerabilityPaths() as $vulnPath) {
            if ($path === $vulnPath || str_starts_with($path, $vulnPath)) {
                return 'vuln';
            }
        }

        // Contact form
        if ($path === '/contact' || $path === '/contact-us' || $path === '/contact/') {
            return 'contact';
        }

        // Query-style permalinks: /?p=N (post) or /?page_id=N (page). Checked
        // before the home page, which has the same path.
        if (isset($queryParams['p']) && is_numeric($queryParams['p'])) {
            return 'content';
        }
        if (isset($queryParams['page_id']) && is_numeric($queryParams['page_id'])) {
            return 'content';
        }

        // Home page (also /index.php like real WP)
        if ($path === '/' || $path === '' || $path === '/index.php') {
            return 'home';
        }

        // Date-based post permalink: /YYYY/MM/slug/
        if (preg_match('#^/\d{4}/\d{2}/[\w-]+/?$#', $path)) {
            return 'content';
        }

        // Top-level page permalink: /slug/ (must be the LAST candidate so all
        // earlier specific routes win; ContentTrap falls through to NotFound
        // when the slug does not match a stored page).
        if (preg_match('#^/[a-z0-9][\w-]*/?$#i', $path)) {
            return 'content';
        }

        return 'not_found';
    }

    /**
     * @return array<string, mixed>
     */
    public function getTemplateData(): array
    {
        $lang = $this->config['content_language'] ?? 'en';
        $isGerman = ($lang === 'de');

        $tagline = !empty($this->config['site_tagline'])
            ? $this->config['site_tagline']
            : SiteSeed::pick('tagline', self::TAGLINES[$isGerman ? 'de' : 'en']);

        return [
            'site_name'        => $this->getSiteName(),
            'site_url'         => $this->getSiteUrl(),
            'wp_version'       => $this->getVersion(),
            'theme'            => 'twentytwentyfive',
            'tagline'          => $tagline,
            'admin_email'      => 'admin@example.com',
            'language'         => $isGerman ? 'de-DE' : 'en-US',
            'content_language' => $lang,
            'second_user'      => $this->getSecondUser(),
            'site_content'     => $this->getSiteContent(),
        ];
    }
}
