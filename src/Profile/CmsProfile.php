<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Profile;

use ReportedIp\Honeypot\Content\ContentRepository;
use ReportedIp\Honeypot\Content\ContentUrlGenerator;
use ReportedIp\Honeypot\Content\WordPressDefaults;
use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Core\Response;

/**
 * Abstract base class for CMS profiles.
 *
 * Each profile defines the URL patterns, headers, templates, and
 * vulnerability paths that make the honeypot behave like a specific CMS.
 */
abstract class CmsProfile
{
    protected string $siteUrl = '';

    /** @var array<string, mixed> */
    protected array $config = [];

    private ?ContentRepository $content = null;

    /**
     * Set the site URL derived from the current request.
     */
    public function setSiteUrl(string $url): void
    {
        $this->siteUrl = rtrim($url, '/');
    }

    /**
     * Set application config for use in template data and content generation.
     *
     * @param array<string, mixed> $config
     */
    public function setConfig(array $config): void
    {
        $this->config = $config;
    }

    /**
     * Set the content store the emulated site takes its pages and posts from.
     */
    public function setContentRepository(ContentRepository $content): void
    {
        $this->content = $content;
    }

    /**
     * Published pages and posts with their URL.
     *
     * Every page needs them, not only the home page: a menu, a search result or
     * a "recent posts" list may only link to content that exists.
     *
     * @return array<int, array<string, mixed>>
     */
    public function getSiteContent(): array
    {
        if ($this->content === null) {
            return [];
        }

        try {
            $pages = $this->content->getPublishedByType($this->getName(), 'page', 20);
            usort($pages, static fn (array $a, array $b): int => strcasecmp($a['title'], $b['title']));
            $entries = array_merge($pages, $this->content->getPublishedByType($this->getName(), 'post', 50));
        } catch (\Throwable) {
            return [];
        }

        foreach ($entries as &$entry) {
            $entry['url'] = ContentUrlGenerator::getPostUrl($entry);
            $entry['content'] = str_replace('https://example.com', $this->siteUrl, $entry['content']);
        }
        unset($entry);

        // Nobody keeps the default post next to real ones. It is left out
        // everywhere, so that home page, feed, sitemap and API list the same posts.
        $isOwnPost = static fn (array $entry): bool => $entry['content_type'] === 'post' && $entry['slug'] !== WordPressDefaults::POST_SLUG;
        if (array_filter($entries, $isOwnPost) !== []) {
            $entries = array_values(array_filter(
                $entries,
                static fn (array $entry): bool => $entry['content_type'] !== 'post' || $isOwnPost($entry)
            ));
        }

        return $entries;
    }

    /**
     * Site name from the configuration, or the given default.
     */
    protected function getSiteName(string $default): string
    {
        return (string) ($this->config['site_name'] ?? '') ?: $default;
    }

    /**
     * Get the site URL.
     */
    public function getSiteUrl(): string
    {
        return $this->siteUrl;
    }

    /**
     * Get the CMS identifier name (lowercase).
     */
    abstract public function getName(): string;

    /**
     * Turn a CMS profile identifier into its official, correctly cased name.
     *
     * `ucfirst()` on the identifier produces "Wordpress", which is a misspelling
     * of the WordPress trademark, so every user-facing label routes through here.
     */
    public static function displayName(string $name): string
    {
        return match (strtolower(trim($name))) {
            'wordpress' => 'WordPress',
            'drupal'    => 'Drupal',
            'joomla'    => 'Joomla',
            default     => ucfirst($name),
        };
    }

    /**
     * Get the primary login page path.
     */
    abstract public function getLoginPath(): string;

    /**
     * Get the HTTP headers of the server itself, sent with every response.
     *
     * @return array<string, string>
     */
    abstract public function getDefaultHeaders(): array;

    /**
     * Add the headers the real system sends with this kind of response.
     *
     * The only place that decides headers by route. App calls it once, after the
     * trap has built its response.
     *
     * @param string $trap Name of the trap that answered.
     */
    public function applyRouteHeaders(string $trap, Request $request, Response $response): void
    {
        // All three systems redirect to absolute addresses.
        $location = $response->getHeaders()['Location'] ?? '';
        if (str_starts_with($location, '/')) {
            $response->setHeader('Location', $this->siteUrl . $location);
        }
    }

    /**
     * Whether the real system renders this response. Files on disk and the
     * panels next to the CMS are sent by the web server, without CMS headers.
     */
    protected function isRendered(string $trap, Request $request, Response $response): bool
    {
        return $response->getStatusCode() === 404 || match ($trap) {
            'source_leak', 'db_admin', 'system_info', 'webshell' => false,
            'misc'      => preg_match('/\.(txt|ico|svg|css|js)$/', $request->getPath()) !== 1,
            'fake_vuln' => str_starts_with($request->getPath(), '/user/'),
            default     => true,
        };
    }

    /**
     * Get known vulnerability / enumeration paths.
     *
     * @return string[]
     */
    abstract public function getVulnerabilityPaths(): array;

    /**
     * Get the template subdirectory name for this CMS.
     */
    abstract public function getTemplatePath(): string;

    /**
     * Match a request path against this profile's known routes.
     *
     * @param array<string, string> $queryParams Query parameters from the request.
     * @return string Route type: 'login', 'admin', 'api', 'xmlrpc', 'vuln',
     *                'comment', 'search', 'register', 'contact', 'home', 'not_found', 'misc'
     */
    abstract public function matchRoute(string $path, string $method, array $queryParams = []): string;

    /**
     * Get a fake version string for this CMS.
     */
    abstract public function getVersion(): string;

    /**
     * Get CMS-specific fake data for templates.
     *
     * @return array<string, mixed>
     */
    abstract public function getTemplateData(): array;

    /**
     * Check whether a path starts with or equals any entry in a list.
     *
     * @param string   $path  The request path.
     * @param string[] $paths The list of known paths.
     */
    protected function pathMatchesAny(string $path, array $paths): bool
    {
        foreach ($paths as $known) {
            if ($path === $known || str_starts_with($path, $known)) {
                return true;
            }
        }

        return false;
    }
}
