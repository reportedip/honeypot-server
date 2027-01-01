<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Profile;

/**
 * Joomla CMS profile.
 *
 * Emulates the Joomla URL structure, headers, and behaviour.
 */
class JoomlaProfile extends CmsProfile
{
    public function getName(): string
    {
        return 'joomla';
    }

    public function getLoginPath(): string
    {
        return '/administrator';
    }

    /**
     * @return array<string, string>
     */
    public function getDefaultHeaders(): array
    {
        return [
            'x-frame-options' => 'SAMEORIGIN',
            'referrer-policy' => 'strict-origin-when-cross-origin',
            'cross-origin-opener-policy' => 'same-origin',
            'Expires' => 'Wed, 17 Aug 2005 00:00:00 GMT',
            'Cache-Control' => 'no-store, no-cache, must-revalidate, post-check=0, pre-check=0',
            'Pragma' => 'no-cache',
            'X-Powered-By' => 'PHP/8.2.14',
        ];
    }

    public function getVersion(): string
    {
        return CmsVersion::JOOMLA;
    }

    /**
     * @return string[]
     */
    public function getVulnerabilityPaths(): array
    {
        return [
            '/configuration.php.bak',
            '/components/com_fabrik/',
            '/components/com_fields/',
            '/libraries/joomla/',
            '/plugins/',
        ];
    }

    public function getTemplatePath(): string
    {
        return 'joomla';
    }

    public function matchRoute(string $path, string $method, array $queryParams = []): string
    {
        // Version manifest, below /administrator/ but readable without login
        if ($path === '/administrator/manifests/files/joomla.xml') {
            return 'vuln';
        }

        // Administrator login / admin area
        if ($path === '/administrator' || str_starts_with($path, '/administrator/')) {
            // Joomla admin login is the admin area entry point
            if ($path === '/administrator' || $path === '/administrator/' || $path === '/administrator/index.php') {
                return in_array($queryParams['option'] ?? '', ['', 'com_login'], true) ? 'login' : 'admin';
            }
            return 'admin';
        }

        // API
        if (str_starts_with($path, '/api/') || $path === '/api') {
            return 'api';
        }

        // Components are addressed by ?option=com_x&view=y or by /component/x/y
        $option = is_string($queryParams['option'] ?? null) ? $queryParams['option'] : '';
        $view = is_string($queryParams['view'] ?? null) ? $queryParams['view'] : '';
        if (preg_match('#^(?:/index\.php)?/component/(\w+)(?:/(\w+))?/?$#', $path, $match)) {
            $option = 'com_' . $match[1];
            $view = $match[2] ?? '';
        }

        // Search
        if (str_starts_with($path, '/search') || $option === 'com_search' || $option === 'com_finder') {
            return 'search';
        }

        // Contact form
        if ($option === 'com_contact' || $path === '/contact' || $path === '/contact/') {
            return 'contact';
        }

        // User registration, login and password reset
        if ($option === 'com_users') {
            return $view === 'registration' ? 'register' : 'login';
        }

        // Feeds
        if (($queryParams['format'] ?? '') === 'feed') {
            return 'misc';
        }

        // Vulnerability paths
        foreach ($this->getVulnerabilityPaths() as $vulnPath) {
            if ($path === $vulnPath || str_starts_with($path, $vulnPath)) {
                return 'vuln';
            }
        }

        // Misc files
        if ($path === '/robots.txt' || $path === '/sitemap.xml') {
            return 'misc';
        }

        // Home page
        if ($path === '/' || $path === '' || $path === '/index.php') {
            return 'home';
        }

        // Featured content view
        if ($option === 'com_content' && $view === 'featured') {
            return 'home';
        }

        // AI-generated content: /blog/slug
        if (preg_match('#^/blog/[\w-]+/?$#', $path)) {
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

        return [
            'site_name'      => $this->getSiteName('Meridian Digital'),
            'site_url'       => $this->getSiteUrl(),
            'joomla_version' => $this->getVersion(),
            'template'       => 'cassiopeia',
            'language'       => $lang === 'de' ? 'de-DE' : 'en-GB',
            'content_language' => $lang,
            'admin_email'    => 'admin@example.com',
            'site_content'   => $this->getSiteContent(),
        ];
    }
}
