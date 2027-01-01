<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Trap;

use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Core\Response;
use ReportedIp\Honeypot\Detection\Honeytoken;
use ReportedIp\Honeypot\Persistence\Database;
use ReportedIp\Honeypot\Profile\CmsProfile;
use ReportedIp\Honeypot\Trap\Data\WordPressPluginRegistry;

/**
 * REST API endpoint trap.
 *
 * Handles /wp-json/ (WordPress), /jsonapi/ (Drupal), and /api/ (Joomla)
 * with convincing JSON responses including fake user enumeration data.
 */
class RestApiTrap implements TrapInterface, DatabaseAwareInterface
{
    private ?Database $db = null;

    public function setDatabase(Database $db): void
    {
        $this->db = $db;
    }

    public function getName(): string
    {
        return 'rest_api';
    }

    public function handle(Request $request, Response $response, CmsProfile $profile): Response
    {
        foreach ($profile->getDefaultHeaders() as $name => $value) {
            $response->setHeader($name, $value);
        }

        $response->setContentType('application/json; charset=UTF-8');
        $response->setHeader('X-Robots-Tag', 'noindex');
        $response->setHeader('Access-Control-Allow-Headers',
            'Authorization, Content-Type');

        $path = $request->getPath();

        return match ($profile->getName()) {
            'wordpress' => $this->handleWordPress($path, $request, $response, $profile),
            'drupal'    => $this->handleDrupal($path, $request, $response, $profile),
            'joomla'    => $this->handleJoomla($path, $request, $response, $profile),
            default     => $this->handleWordPress($path, $request, $response, $profile),
        };
    }

    /**
     * Handle WordPress REST API routes.
     */
    private function handleWordPress(
        string $path,
        Request $request,
        Response $response,
        CmsProfile $profile
    ): Response {
        $data = $profile->getTemplateData();
        $siteUrl = $data['site_url'] ?: '';

        // /?rest_route=/wp/v2/users is the same as /wp-json/wp/v2/users
        $path = '/wp-json/' . ltrim($request->getQueryParam('rest_route') ?? substr($path, strlen('/wp-json')), '/');
        $namespaces = ['oembed/1.0', ...WordPressPluginRegistry::getRestNamespaces(), 'wp/v2', 'wp-site-health/v1'];

        // /wp-json/wp/v2/users - Fake user enumeration (the honeypot lure)
        if (str_starts_with($path, '/wp-json/wp/v2/users')) {
            $response->json([
                [
                    'id'          => 1,
                    'name'        => 'admin',
                    'url'         => $siteUrl,
                    'description' => '',
                    'link'        => $siteUrl . '/author/admin/',
                    'slug'        => 'admin',
                    'meta'  => [],
                    '_links' => [
                        'self'       => [['href' => $siteUrl . '/wp-json/wp/v2/users/1']],
                        'collection' => [['href' => $siteUrl . '/wp-json/wp/v2/users']],
                    ],
                ],
                [
                    'id'          => 2,
                    'name'        => 'editor',
                    'url'         => '',
                    'description' => '',
                    'link'        => $siteUrl . '/author/editor/',
                    'slug'        => 'editor',
                    'meta'  => [],
                    '_links' => [
                        'self'       => [['href' => $siteUrl . '/wp-json/wp/v2/users/2']],
                        'collection' => [['href' => $siteUrl . '/wp-json/wp/v2/users']],
                    ],
                ],
            ]);
            return $response;
        }

        // /wp-json/oembed/1.0/embed - Linked from the head of every post and page
        if (str_starts_with($path, '/wp-json/oembed/1.0/embed')) {
            return $this->serveOembed($request, $response, $data);
        }

        // /wp-json/wp/v2/posts and /pages - The same content the site shows
        if (preg_match('#^/wp-json/wp/v2/(post|page)s(?:/(\d+))?/?$#', $path, $match) === 1) {
            $jsonPosts = [];
            foreach ($data['site_content'] ?? [] as $entry) {
                if ($entry['content_type'] === $match[1]) {
                    $jsonPosts[(int) $entry['id']] = self::restPost($entry, $siteUrl);
                }
            }
            if (isset($match[2])) {
                $post = $jsonPosts[(int) $match[2]] ?? null;

                return $post !== null ? $response->json($post) : $response->json([
                    'code'    => 'rest_post_invalid_id',
                    'message' => 'Invalid post ID.',
                    'data'    => ['status' => 404],
                ], 404);
            }
            $jsonPosts = array_slice(array_values($jsonPosts), 0, 10);
            $response->json($jsonPosts);
            return $response;
        }

        if ($path !== '/wp-json/') {
            return $this->serveWordPressRoute($path, $namespaces, $response);
        }

        // /wp-json/ - API index
        $response->json([
            'name'            => $data['site_name'],
            'description'     => $data['tagline'] ?? '',
            'url'             => $siteUrl,
            'home'            => $siteUrl,
            'gmt_offset'      => '0',
            'timezone_string' => 'UTC',
            'namespaces'      => $namespaces,
            'authentication'  => [],
            'routes'          => [
                '/wp/v2'               => ['namespace' => 'wp/v2', 'methods' => ['GET']],
                '/wp/v2/posts'         => ['namespace' => 'wp/v2', 'methods' => ['GET', 'POST']],
                '/wp/v2/pages'         => ['namespace' => 'wp/v2', 'methods' => ['GET', 'POST']],
                '/wp/v2/media'         => ['namespace' => 'wp/v2', 'methods' => ['GET', 'POST']],
                '/wp/v2/types'         => ['namespace' => 'wp/v2', 'methods' => ['GET']],
                '/wp/v2/statuses'      => ['namespace' => 'wp/v2', 'methods' => ['GET']],
                '/wp/v2/taxonomies'    => ['namespace' => 'wp/v2', 'methods' => ['GET']],
                '/wp/v2/categories'    => ['namespace' => 'wp/v2', 'methods' => ['GET', 'POST']],
                '/wp/v2/tags'          => ['namespace' => 'wp/v2', 'methods' => ['GET', 'POST']],
                '/wp/v2/users'         => ['namespace' => 'wp/v2', 'methods' => ['GET', 'POST']],
                '/wp/v2/comments'      => ['namespace' => 'wp/v2', 'methods' => ['GET', 'POST']],
                '/wp/v2/search'        => ['namespace' => 'wp/v2', 'methods' => ['GET']],
                '/wp/v2/settings'      => ['namespace' => 'wp/v2', 'methods' => ['GET', 'POST']],
                '/wp/v2/themes'        => ['namespace' => 'wp/v2', 'methods' => ['GET']],
                '/wp/v2/plugins'       => ['namespace' => 'wp/v2', 'methods' => ['GET', 'POST']],
            ],
            '_links' => [
                'help' => [['href' => 'https://developer.wordpress.org/rest-api/']],
            ],
        ]);

        return $response;
    }

    /**
     * Routes without content of their own: an index for a namespace, a refusal
     * below it, and the WordPress 404 for everything that is not registered.
     *
     * @param list<string> $namespaces
     */
    private function serveWordPressRoute(string $path, array $namespaces, Response $response): Response
    {
        $route = trim(substr($path, strlen('/wp-json/')), '/');
        $namespace = implode('/', array_slice(explode('/', $route), 0, 2));

        if (!in_array($namespace, $namespaces, true)) {
            return $response->json([
                'code'    => 'rest_no_route',
                'message' => 'No route was found matching the URL and request method.',
                'data'    => ['status' => 404],
            ], 404);
        }
        if ($route === $namespace) {
            return $response->json([
                'namespace' => $namespace,
                'routes'    => ['/' . $namespace => ['namespace' => $namespace, 'methods' => ['GET']]],
            ]);
        }
        if (preg_match('#^wp/v2/(?:pages|media|types|statuses|taxonomies|categories|tags|comments|search)\b#', $route) === 1) {
            return $response->json([]);
        }

        return $response->json([
            'code'    => 'rest_forbidden',
            'message' => 'Sorry, you are not allowed to do that.',
            'data'    => ['status' => 401],
        ], 401);
    }

    /**
     * Handle Drupal JSON:API routes.
     */
    private function handleDrupal(
        string $path,
        Request $request,
        Response $response,
        CmsProfile $profile
    ): Response {
        $data = $profile->getTemplateData();
        $siteUrl = $data['site_url'] ?: '';

        // /jsonapi/user/user - User enumeration
        if (str_starts_with($path, '/jsonapi/user/user')) {
            $response->json([
                'jsonapi' => ['version' => '1.0', 'meta' => ['links' => ['self' => ['href' => 'http://jsonapi.org/format/1.0/']]]],
                'data'    => [
                    [
                        'type'       => 'user--user',
                        'id'         => 'a1b2c3d4-e5f6-7890-abcd-ef1234567890',
                        'attributes' => [
                            'display_name' => 'admin',
                            'drupal_internal__uid' => 1,
                            'name'    => 'admin',
                            'status'  => true,
                            'created' => '2024-01-15T10:30:00+00:00',
                            'changed' => '2024-06-20T14:22:00+00:00',
                        ],
                        'links' => ['self' => ['href' => $siteUrl . '/jsonapi/user/user/a1b2c3d4-e5f6-7890-abcd-ef1234567890']],
                    ],
                ],
                'links' => ['self' => ['href' => $siteUrl . '/jsonapi/user/user']],
            ]);
            return $response;
        }

        // /jsonapi/node/article - Fake articles
        if (str_starts_with($path, '/jsonapi/node/article')) {
            $response->json([
                'jsonapi' => ['version' => '1.0'],
                'data'    => [
                    [
                        'type'       => 'node--article',
                        'id'         => 'f1e2d3c4-b5a6-7890-fedc-ba0987654321',
                        'attributes' => [
                            'title'   => 'Welcome to our Drupal site',
                            'status'  => true,
                            'created' => '2024-01-15T10:30:00+00:00',
                            'body'    => ['value' => '<p>This is our first article.</p>', 'format' => 'basic_html'],
                        ],
                    ],
                ],
            ]);
            return $response;
        }

        // /jsonapi/ - API index
        $response->json([
            'jsonapi' => ['version' => '1.0', 'meta' => ['links' => ['self' => ['href' => 'http://jsonapi.org/format/1.0/']]]],
            'data'    => [],
            'meta'    => ['links' => ['me' => ['href' => $siteUrl . '/jsonapi/user/user']]],
            'links'   => [
                'self'                => ['href' => $siteUrl . '/jsonapi'],
                'node--article'       => ['href' => $siteUrl . '/jsonapi/node/article'],
                'node--page'          => ['href' => $siteUrl . '/jsonapi/node/page'],
                'user--user'          => ['href' => $siteUrl . '/jsonapi/user/user'],
                'taxonomy_term--tags' => ['href' => $siteUrl . '/jsonapi/taxonomy_term/tags'],
            ],
        ]);

        return $response;
    }

    /**
     * One post or page as the REST API returns it.
     *
     * @param array<string, mixed> $entry
     * @return array<string, mixed>
     */
    private static function restPost(array $entry, string $siteUrl): array
    {
        $id = (int) $entry['id'];
        $type = $entry['content_type'];
        $date = date('Y-m-d\TH:i:s', strtotime($entry['published_date']) ?: 0);
        $api = $siteUrl . '/wp-json/wp/v2/' . $type . 's';

        return [
            'id'             => $id,
            'date'           => $date,
            'date_gmt'       => $date,
            'guid'           => ['rendered' => $siteUrl . ($type === 'page' ? '/?page_id=' : '/?p=') . $id],
            'modified'       => $date,
            'modified_gmt'   => $date,
            'slug'           => $entry['slug'],
            'status'         => 'publish',
            'type'           => $type,
            'link'           => $siteUrl . $entry['url'],
            'title'          => ['rendered' => htmlspecialchars($entry['title'], ENT_QUOTES, 'UTF-8')],
            'content'        => ['rendered' => preg_replace('/<!-- .*? -->\s*/s', '', $entry['content']), 'protected' => false],
            'excerpt'        => ['rendered' => '<p>' . htmlspecialchars((string) $entry['excerpt'], ENT_QUOTES, 'UTF-8') . "</p>\n", 'protected' => false],
            'author'         => 1,
            'featured_media' => 0,
            'comment_status' => $type === 'page' ? 'closed' : 'open',
            'ping_status'    => $type === 'page' ? 'closed' : 'open',
            'template'       => '',
            'meta'           => ['footnotes' => ''],
            ...($type === 'page' ? ['parent' => 0, 'menu_order' => 0] : ['sticky' => false, 'format' => 'standard', 'categories' => [1], 'tags' => []]),
            '_links'         => [
                'self'       => [['href' => $api . '/' . $id]],
                'collection' => [['href' => $api]],
                'author'     => [['embeddable' => true, 'href' => $siteUrl . '/wp-json/wp/v2/users/1']],
            ],
        ];
    }

    /**
     * oEmbed description of a post or page of this site.
     *
     * @param array<string, mixed> $data
     */
    private function serveOembed(Request $request, Response $response, array $data): Response
    {
        $siteUrl = $data['site_url'] ?: '';
        $url = $request->getQueryParam('url');

        if ($url === null) {
            return $response->json([
                'code'    => 'rest_missing_callback_param',
                'message' => 'Missing parameter(s): url',
                'data'    => ['status' => 400, 'params' => ['url']],
            ], 400);
        }

        $entry = null;
        foreach ($data['site_content'] ?? [] as $candidate) {
            if (rtrim($siteUrl . $candidate['url'], '/') === rtrim($url, '/')) {
                $entry = $candidate;
            }
        }
        if ($entry === null) {
            return $response->json(['code' => 'oembed_invalid_url', 'message' => 'Not Found', 'data' => ['status' => 404]], 404);
        }

        $link = htmlspecialchars($siteUrl . $entry['url'], ENT_QUOTES, 'UTF-8');
        $title = htmlspecialchars($entry['title'], ENT_QUOTES, 'UTF-8');
        $embed = [
            'version'       => '1.0',
            'provider_name' => $data['site_name'],
            'provider_url'  => $siteUrl,
            'author_name'   => $entry['author'],
            'author_url'    => $siteUrl . '/author/admin/',
            'title'         => $entry['title'],
            'type'          => 'rich',
            'width'         => 600,
            'height'        => 338,
            'html'          => '<blockquote class="wp-embedded-content"><a href="' . $link . '">' . $title . '</a></blockquote>',
        ];
        if ($request->getQueryParam('format') !== 'xml') {
            return $response->json($embed);
        }

        $xml = '<?xml version="1.0"?>' . "\n<oembed>";
        foreach ($embed as $name => $value) {
            $xml .= "<{$name}>" . htmlspecialchars((string) $value, ENT_XML1 | ENT_QUOTES, 'UTF-8') . "</{$name}>";
        }
        $response->setContentType('text/xml; charset=UTF-8');

        return $response->setBody($xml . '</oembed>');
    }

    /**
     * Handle Joomla API routes.
     */
    private function handleJoomla(
        string $path,
        Request $request,
        Response $response,
        CmsProfile $profile
    ): Response {
        $data = $profile->getTemplateData();
        $siteUrl = $data['site_url'] ?: '';

        // The Joomla API is called as /api/index.php/v1/...
        $path = str_replace('/api/index.php/', '/api/', $path);

        // ?public=true once opened the configuration to everyone. The password is a honeytoken.
        if (str_starts_with($path, '/api/v1/config/application') && $request->getQueryParam('public') !== null) {
            $settings = [
                'dbtype'   => 'mysqli',
                'host'     => 'localhost',
                'user'     => 'joomla_prod',
                'password' => Honeytoken::issueOrRandom($this->db, 'db_password', $request->getIp(), $path),
                'db'       => 'joomla_production',
                'dbprefix' => 'jml_',
            ];
            return $response->json([
                'links' => ['self' => $siteUrl . '/api/index.php/v1/config/application?public=true'],
                'data'  => array_map(
                    static fn (string $name, string $value): array => [
                        'type'       => 'application',
                        'id'         => '224',
                        'attributes' => [$name => $value, 'id' => 224],
                    ],
                    array_keys($settings),
                    $settings
                ),
                'meta'  => ['total-pages' => 1],
            ]);
        }

        // /api/v1/users - User listing (requires auth in real Joomla)
        if (str_starts_with($path, '/api/v1/users') || str_starts_with($path, '/api/users')) {
            $response->setStatusCode(401);
            $response->json([
                'errors' => [
                    [
                        'title'  => 'Forbidden',
                        'code'   => 403,
                        'detail' => 'You are not authorised to access this resource.',
                    ],
                ],
            ], 401);
            return $response;
        }

        // /api/v1/content/articles
        if (str_starts_with($path, '/api/v1/content/articles') || str_starts_with($path, '/api/content/articles')) {
            $response->json([
                'links' => ['self' => $siteUrl . '/api/v1/content/articles'],
                'data'  => [
                    [
                        'type'       => 'articles',
                        'id'         => '1',
                        'attributes' => [
                            'title'     => 'Getting Started',
                            'alias'     => 'getting-started',
                            'introtext' => '<p>Welcome to our Joomla website.</p>',
                            'state'     => 1,
                            'created'   => '2024-01-15 10:30:00',
                        ],
                    ],
                ],
                'meta' => ['total-pages' => 1],
            ]);
            return $response;
        }

        // /api/ - API index
        $response->json([
            'links' => ['self' => $siteUrl . '/api/index.php/v1'],
            'data'  => [
                'type'       => 'application',
                'id'         => 'joomla',
                'attributes' => [
                    'title'   => $data['site_name'],
                    'version' => $data['joomla_version'],
                ],
            ],
        ]);

        return $response;
    }
}
