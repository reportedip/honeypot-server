<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Profile;

use ReportedIp\Honeypot\Content\ContentRepository;
use ReportedIp\Honeypot\Content\ContentUrlGenerator;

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
    protected function getSiteContent(): array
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
     * Get default HTTP headers to include in every response.
     *
     * @return array<string, string>
     */
    abstract public function getDefaultHeaders(): array;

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
