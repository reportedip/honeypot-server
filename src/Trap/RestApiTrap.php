<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Trap;

use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Core\Response;
use ReportedIp\Honeypot\Core\SiteSeed;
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
    /** Content-Type and json_encode() flags of each system. */
    private const FORMATS = [
        'wordpress' => ['application/json; charset=UTF-8', 0],
        'drupal'    => ['application/vnd.api+json', JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_AMP | JSON_HEX_QUOT],
        'joomla'    => ['application/vnd.api+json; charset=utf-8', 0],
    ];

    private ?Database $db = null;

    /** @var array{string, int} */
    private array $format = self::FORMATS['wordpress'];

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

        $this->format = self::FORMATS[$profile->getName()] ?? self::FORMATS['wordpress'];
        $path = $request->getPath();

        return match ($profile->getName()) {
            'wordpress' => $this->handleWordPress($path, $request, $response, $profile),
            'drupal'    => $this->handleDrupal($path, $request, $response, $profile),
            'joomla'    => $this->handleJoomla($path, $request, $response, $profile),
            default     => $this->handleWordPress($path, $request, $response, $profile),
        };
    }

    /**
     * @param array<mixed> $data
     */
    private function reply(Response $response, array $data, int $status = 200): Response
    {
        [$contentType, $flags] = $this->format;

        return $response->setStatusCode($status)->setContentType($contentType)
            ->setBody((string) json_encode($data, $flags | JSON_INVALID_UTF8_SUBSTITUTE));
    }

    /**
     * One page of a collection, with the totals WordPress sends along.
     *
     * @param list<array<string, mixed>> $items
     */
    private function replyCollection(Request $request, Response $response, array $items): Response
    {
        $perPage = min(100, max(1, (int) ($request->getQueryParam('per_page') ?? 10)));
        $page = max(1, (int) ($request->getQueryParam('page') ?? 1));
        $response->setHeader('X-WP-Total', (string) count($items));
        $response->setHeader('X-WP-TotalPages', (string) ceil(count($items) / $perPage));

        return $this->reply($response, array_slice($items, ($page - 1) * $perPage, $perPage));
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
        if (preg_match('#^/wp-json/wp/v2/users(?:/([^/]+))?/?$#', $path, $match) === 1) {
            $users = [];
            foreach ([1 => 'admin', 2 => $profile->getSecondUser()] as $id => $name) {
                $users[] = [
                    'id'          => $id,
                    'name'        => $name,
                    'url'         => $id === 1 ? $siteUrl : '',
                    'description' => '',
                    'link'        => $siteUrl . '/author/' . $name . '/',
                    'slug'        => $name,
                    'meta'        => [],
                    '_links'      => [
                        'self'       => [['href' => $siteUrl . '/wp-json/wp/v2/users/' . $id, 'targetHints' => ['allow' => ['GET']]]],
                        'collection' => [['href' => $siteUrl . '/wp-json/wp/v2/users']],
                    ],
                ];
            }
            if (!isset($match[1])) {
                return $this->replyCollection($request, $response, $users);
            }
            if ($match[1] === 'me') {
                return $this->reply($response, ['code' => 'rest_not_logged_in', 'message' => 'You are not currently logged in.', 'data' => ['status' => 401]], 401);
            }
            $user = ctype_digit($match[1]) ? ($users[(int) $match[1] - 1] ?? null) : null;

            return $user !== null
                ? $this->reply($response, $user)
                : $this->reply($response, ['code' => 'rest_user_invalid_id', 'message' => 'Invalid user ID.', 'data' => ['status' => 404]], 404);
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

                return $post !== null ? $this->reply($response, $post) : $this->reply($response, [
                    'code'    => 'rest_post_invalid_id',
                    'message' => 'Invalid post ID.',
                    'data'    => ['status' => 404],
                ], 404);
            }
            return $this->replyCollection($request, $response, array_values($jsonPosts));
        }

        if ($path !== '/wp-json/') {
            return $this->serveWordPressRoute($path, $namespaces, $response);
        }

        // /wp-json/ - API index
        $this->reply($response, [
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
            return $this->reply($response, [
                'code'    => 'rest_no_route',
                'message' => 'No route was found matching the URL and request method.',
                'data'    => ['status' => 404],
            ], 404);
        }
        if ($route === $namespace) {
            return $this->reply($response, [
                'namespace' => $namespace,
                'routes'    => ['/' . $namespace => ['namespace' => $namespace, 'methods' => ['GET']]],
            ]);
        }
        if (preg_match('#^wp/v2/(?:pages|media|types|statuses|taxonomies|categories|tags|comments|search)\b#', $route) === 1) {
            return $this->reply($response, []);
        }

        return $this->reply($response, [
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
        $siteUrl = $profile->getSiteUrl();
        $api = $siteUrl . '/jsonapi';
        $jsonApi = ['version' => '1.1', 'meta' => ['links' => ['self' => ['href' => 'http://jsonapi.org/format/1.1/']]]];
        $path = rtrim($path, '/');

        if ($path === '/jsonapi') {
            $links = [];
            foreach (['node--article', 'node--page', 'taxonomy_term--tags', 'user--user'] as $type) {
                $links[$type] = ['href' => $api . '/' . str_replace('--', '/', $type)];
            }

            return $this->reply($response, [
                'jsonapi' => $jsonApi,
                'data'    => [],
                'links'   => $links + ['self' => ['href' => $api]],
            ]);
        }

        if (preg_match('#^/jsonapi/(node/article|node/page|taxonomy_term/tags|user/user)(?:/([^/]+))?$#', $path, $match) !== 1) {
            return (new NotFoundTrap())->handle($request, $response, $profile);
        }

        $resources = match ($match[1]) {
            'node/article' => $this->drupalNodes($profile, 'post'),
            'node/page'    => $this->drupalNodes($profile, 'page'),
            // Without a login Drupal only tells the display names
            'user/user'    => array_map(
                fn (int $id, string $name): array => $this->drupalResource($siteUrl, 'user--user', $id, ['display_name' => $name]),
                [0, 1],
                ['Anonymous', 'admin']
            ),
            default        => [],
        };
        $self = ['self' => ['href' => $siteUrl . $request->getUri()]];

        if (!isset($match[2])) {
            return $this->reply($response, ['jsonapi' => $jsonApi, 'data' => $resources, 'links' => $self]);
        }
        foreach ($resources as $resource) {
            if ($resource['id'] === $match[2]) {
                return $this->reply($response, ['jsonapi' => $jsonApi, 'data' => $resource, 'links' => $self]);
            }
        }

        return $this->reply($response, [
            'jsonapi' => $jsonApi,
            'errors'  => [[
                'title'  => 'Not Found',
                'status' => '404',
                'detail' => 'The "entity" parameter was not converted for the path "/' . substr($path, 1, (int) strrpos($path, '/')) . '{entity}" (route name: "jsonapi.'
                    . str_replace('/', '--', $match[1]) . '.individual")',
                'links'  => ['via' => $self['self'], 'info' => ['href' => 'http://www.w3.org/Protocols/rfc2616/rfc2616-sec10.html#sec10.4.5']],
            ]],
        ], 404);
    }

    /**
     * The posts or pages of the site as JSON:API nodes.
     *
     * @return list<array<string, mixed>>
     */
    private function drupalNodes(CmsProfile $profile, string $contentType): array
    {
        $language = $profile->getTemplateData()['language'];
        $nodes = [];
        foreach ($profile->getSiteContent() as $entry) {
            if ($entry['content_type'] !== $contentType) {
                continue;
            }
            $id = (int) $entry['id'];
            $date = date('c', strtotime($entry['published_date']) ?: 0);
            $html = preg_replace('/<!-- .*? -->\s*/s', '', $entry['content']);
            $nodes[] = $this->drupalResource($profile->getSiteUrl(), $contentType === 'page' ? 'node--page' : 'node--article', $id, [
                'drupal_internal__nid'          => $id,
                'drupal_internal__vid'          => $id,
                'langcode'                      => $language,
                'revision_timestamp'            => $date,
                'status'                        => true,
                'title'                         => $entry['title'],
                'created'                       => $date,
                'changed'                       => $date,
                'promote'                       => $contentType === 'post',
                'sticky'                        => false,
                'default_langcode'              => true,
                'revision_translation_affected' => true,
                'path'                          => ['alias' => null, 'pid' => null, 'langcode' => $language],
                'body'                          => ['value' => $html, 'format' => 'basic_html', 'processed' => $html, 'summary' => (string) $entry['excerpt']],
            ]);
        }

        return $nodes;
    }

    /**
     * @param array<string, mixed> $attributes
     * @return array<string, mixed>
     */
    private function drupalResource(string $siteUrl, string $type, int $id, array $attributes): array
    {
        // A UUID that stays the same for the same resource of this site
        $hex = SiteSeed::hex('uuid-' . $type . $id, 32);
        $uuid = sprintf('%s-%s-4%s-a%s-%s', substr($hex, 0, 8), substr($hex, 8, 4), substr($hex, 13, 3), substr($hex, 17, 3), substr($hex, 20));

        return [
            'type'       => $type,
            'id'         => $uuid,
            'links'      => ['self' => ['href' => $siteUrl . '/jsonapi/' . str_replace('--', '/', $type) . '/' . $uuid]],
            'attributes' => $attributes,
        ];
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
            return $this->reply($response, [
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
            return $this->reply($response, ['code' => 'oembed_invalid_url', 'message' => 'Not Found', 'data' => ['status' => 404]], 404);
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
            return $this->reply($response, $embed);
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
                'user'     => $profile->getSystemName() . '_web',
                'password' => Honeytoken::issueOrRandom($this->db, 'db_password', $request->getIp(), $path),
                'db'       => $profile->getSystemName() . '_web',
                'dbprefix' => SiteSeed::text('table-prefix', 5, 'abcdefghijklmnopqrstuvwxyz0123456789') . '_',
            ];
            return $this->reply($response, [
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
        if (preg_match('#^/api/(?:v1/)?users\b#', $path) === 1) {
            return $this->reply($response, ['errors' => [['title' => 'Forbidden']]], 401);
        }

        // /api/v1/content/articles - The same content the site shows
        if (preg_match('#^/api/(?:v1/)?content/articles(?:/(\d+))?/?$#', $path, $match) === 1) {
            $articles = [];
            foreach ($data['site_content'] as $entry) {
                if ($entry['content_type'] === 'post') {
                    $articles[(int) $entry['id']] = self::joomlaArticle($entry, $siteUrl);
                }
            }
            $self = ['self' => $siteUrl . $request->getUri()];
            if (!isset($match[1])) {
                return $this->reply($response, ['links' => $self, 'data' => array_values($articles), 'meta' => ['total-pages' => 1]]);
            }
            if (isset($articles[(int) $match[1]])) {
                return $this->reply($response, ['links' => $self, 'data' => $articles[(int) $match[1]]]);
            }
        }

        // /api/ - API index
        if (preg_match('#^/api(?:/(?:index\.php|v1))?/?$#', $path) === 1) {
            return $this->reply($response, [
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
        }

        return $this->reply($response, ['errors' => [['title' => 'Resource not found', 'code' => 404]]], 404);
    }

    /**
     * @param array<string, mixed> $entry
     * @return array<string, mixed>
     */
    private static function joomlaArticle(array $entry, string $siteUrl): array
    {
        $id = (int) $entry['id'];

        return [
            'type'       => 'articles',
            'id'         => (string) $id,
            'attributes' => [
                'id'               => $id,
                'typeAlias'        => 'com_content.article',
                'asset_id'         => 90 + $id,
                'title'            => $entry['title'],
                'text'             => preg_replace('/<!-- .*? -->\s*/s', '', $entry['content']),
                'tags'             => [],
                'language'         => '*',
                'state'            => 1,
                'images'           => ['image_intro' => '', 'image_fulltext' => ''],
                'metakey'          => '',
                'metadesc'         => '',
                'metadata'         => ['robots' => '', 'author' => '', 'rights' => ''],
                'access'           => 1,
                'featured'         => 1,
                'alias'            => $entry['slug'],
                'note'             => '',
                'publish_up'       => $entry['published_date'],
                'publish_down'     => null,
                'created'          => $entry['published_date'],
                'created_by_alias' => '',
                'modified'         => $entry['published_date'],
                'hits'             => 100 + $id * 37 % 400,
                'version'          => 1,
            ],
            'links'      => ['self' => $siteUrl . '/api/index.php/v1/content/articles/' . $id],
        ];
    }
}
