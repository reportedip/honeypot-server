<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Profile;

use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Core\Response;

/**
 * Drupal CMS profile.
 *
 * Emulates the Drupal URL structure, headers, and behaviour.
 */
class DrupalProfile extends CmsProfile
{
    public function getName(): string
    {
        return 'drupal';
    }

    public function getLoginPath(): string
    {
        return '/user/login';
    }

    /**
     * @return array<string, string>
     */
    public function getDefaultHeaders(): array
    {
        return ['X-Powered-By' => 'PHP/' . $this->getPhpVersion()];
    }

    public function applyRouteHeaders(string $trap, Request $request, Response $response): void
    {
        parent::applyRouteHeaders($trap, $request, $response);

        if (!$this->isRendered($trap, $request, $response)) {
            return;
        }

        $headers = [
            'X-Generator'            => 'Drupal ' . (int) CmsVersion::DRUPAL . ' (https://www.drupal.org)',
            'Content-language'       => ($this->config['content_language'] ?? '') === 'de' ? 'de' : 'en',
            'X-Content-Type-Options' => 'nosniff',
            'X-Frame-Options'        => 'SAMEORIGIN',
            'Cache-Control'          => 'must-revalidate, no-cache, private',
            'Expires'                => 'Sun, 19 Nov 1978 05:00:00 GMT',
        ];
        // The caches only take part in GET, and not for logged-in users.
        if (!$request->isPost()) {
            $isOk = $response->getStatusCode() === 200;
            $isAdmin = $isOk && $trap === 'admin';
            $headers['X-Drupal-Dynamic-Cache'] = $isAdmin ? 'UNCACHEABLE (poor cacheability)' : 'MISS';
            $headers['X-Drupal-Cache'] = $isAdmin ? 'UNCACHEABLE (request policy)' : ($isOk ? 'HIT' : 'MISS');
        }
        foreach ($headers as $name => $value) {
            $response->setHeader($name, $value);
        }
    }

    public function getVersion(): string
    {
        return CmsVersion::DRUPAL;
    }

    /**
     * @return string[]
     */
    public function getVulnerabilityPaths(): array
    {
        return [
            '/CHANGELOG.txt',
            '/core/CHANGELOG.txt',
            '/sites/default/settings.php',
            '/user/1',
            '/sites/all/modules/',
            '/update.php',
            '/install.php',
            '/core/install.php',
        ];
    }

    public function getTemplatePath(): string
    {
        return 'drupal';
    }

    public function matchRoute(string $path, string $method, array $queryParams = []): string
    {
        // Login
        if (in_array(rtrim($path, '/'), ['/user/login', '/user/password'], true)) {
            return 'login';
        }

        // Registration
        if ($path === '/user/register' || $path === '/user/register/') {
            return 'register';
        }

        // JSON API
        if (str_starts_with($path, '/jsonapi/') || $path === '/jsonapi') {
            return 'api';
        }

        // Admin area
        if (str_starts_with($path, '/admin/') || $path === '/admin') {
            return 'admin';
        }

        // Search
        if (str_starts_with($path, '/search/') || $path === '/search') {
            return 'search';
        }

        // Comment posting
        if (str_starts_with($path, '/comment/') && $method === 'POST') {
            return 'comment';
        }

        // Contact form
        if ($path === '/contact' || $path === '/contact/' || str_starts_with($path, '/contact/')) {
            return 'contact';
        }

        // User profile enumeration
        if (preg_match('#^/user/\d+$#', $path)) {
            return 'vuln';
        }

        // Vulnerability paths
        foreach ($this->getVulnerabilityPaths() as $vulnPath) {
            if ($path === $vulnPath || str_starts_with($path, $vulnPath)) {
                return 'vuln';
            }
        }

        // Misc files
        if ($path === '/robots.txt' || $path === '/sitemap.xml' || $path === '/favicon.ico') {
            return 'misc';
        }
        if (preg_match('#^/core/(misc|assets|themes)/.+\.(ico|css|js)$#', $path)) {
            return 'misc';
        }
        if ($path === '/rss.xml' || $path === '/feed') {
            return 'misc';
        }

        // Home page
        if ($path === '/' || $path === '' || $path === '/node') {
            return 'home';
        }

        // Stored content: /node/ID or /blog/slug
        if (preg_match('#^/node/\d+$#', $path)) {
            return 'content';
        }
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
            'site_name'    => $this->getSiteName(),
            'site_url'     => $this->getSiteUrl(),
            'drupal_version' => $this->getVersion(),
            'theme'        => 'olivero',
            'language'     => $lang === 'de' ? 'de' : 'en',
            'content_language' => $lang,
            'admin_email'  => 'admin@example.com',
            'second_user'  => $this->getSecondUser(),
            'site_content' => $this->getSiteContent(),
        ];
    }
}
