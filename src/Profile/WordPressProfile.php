<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Profile;

/**
 * WordPress CMS profile.
 *
 * Emulates the WordPress URL structure, headers, and behaviour.
 */
class WordPressProfile extends CmsProfile
{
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
        $base = $this->getSiteUrl();

        return [
            'X-Pingback'              => $base . '/xmlrpc.php',
            'Link'                     => '<' . $base . '/wp-json/>; rel="https://api.w.org/"',
            'Server'                   => 'Apache/2.4.58 (Ubuntu)',
        ];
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
            '/wp-config.php.bak',
            '/readme.html',
            '/wp-content/debug.log',
            '/wp-json/wp/v2/users',
            '/?author=1',
            '/wp-content/uploads/',
            '/wp-includes/',
        ];
    }

    public function getTemplatePath(): string
    {
        return 'wordpress';
    }

    public function matchRoute(string $path, string $method, array $queryParams = []): string
    {
        // Login / registration
        if ($path === '/wp-login.php' || str_starts_with($path, '/wp-login.php')) {
            if (str_contains($path, 'action=register')) {
                return 'register';
            }
            return 'login';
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
        if ($path === '/robots.txt' || $path === '/sitemap.xml' || $path === '/wp-sitemap.xml') {
            return 'misc';
        }
        if (preg_match('#(?:^|/)feed/?$#', $path)) {
            return 'misc';
        }
        if ($path === '/wp-cron.php') {
            return 'misc';
        }
        if (preg_match('#^/wp-includes/(js|css)/.+\.(js|css)$#', $path)) {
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

        $defaultName = $isGerman ? 'Meridian Digitalagentur' : 'Meridian Digital Solutions';
        $defaultTagline = $isGerman
            ? 'Webdesign & IT-L&ouml;sungen f&uuml;r wachsende Unternehmen'
            : 'Web Design & IT Solutions for Growing Businesses';

        $siteName = !empty($this->config['site_name'])
            ? $this->config['site_name']
            : $defaultName;
        $tagline = !empty($this->config['site_tagline'])
            ? $this->config['site_tagline']
            : $defaultTagline;

        return [
            'site_name'        => $siteName,
            'site_url'         => $this->getSiteUrl(),
            'wp_version'       => $this->getVersion(),
            'theme'            => 'twentytwentyfive',
            'tagline'          => $tagline,
            'admin_email'      => 'admin@example.com',
            'language'         => $isGerman ? 'de-DE' : 'en-US',
            'content_language' => $lang,
            'site_content'     => $this->getSiteContent(),
        ];
    }
}
