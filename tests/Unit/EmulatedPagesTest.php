<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Tests\Unit;

use ReportedIp\Honeypot\Content\ContentRepository;
use ReportedIp\Honeypot\Content\StarterContent;
use ReportedIp\Honeypot\Core\App;
use ReportedIp\Honeypot\Core\Config;
use ReportedIp\Honeypot\Core\Response;
use ReportedIp\Honeypot\Core\Router;
use ReportedIp\Honeypot\Detection\SpiderTrap;
use ReportedIp\Honeypot\Persistence\Database;
use ReportedIp\Honeypot\Profile\CmsProfile;
use ReportedIp\Honeypot\Profile\CmsVersion;
use ReportedIp\Honeypot\Tests\TestCase;
use ReportedIp\Honeypot\Trap\Data\WordPressPluginRegistry;
use ReportedIp\Honeypot\Trap\Data\WordPressThemeRegistry;

/**
 * Renders the pages of all three systems through the real router and traps.
 *
 * A single dead link, a foreign host or the project name in the source is
 * enough to give the site away.
 */
final class EmulatedPagesTest extends TestCase
{
    private const HOST = 'http://www.example.test';

    private const ADMIN_COOKIES = [
        'wordpress' => 'wordpress_logged_in_x=1',
        'drupal'    => 'SESSx=1',
        'joomla'    => 'joomla_user_state=logged_in',
    ];

    private string $dir;
    private CmsProfile $profile;
    private Router $router;
    private Database $db;

    /** @var array<string, \ReportedIp\Honeypot\Trap\TrapInterface> */
    private array $traps;

    /** @var array<string, string> HTML of the crawled pages */
    private array $pages = [];

    public function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/hp-pages-' . bin2hex(random_bytes(4));
    }

    public function tearDown(): void
    {
        // Release the SQLite file before deleting it (Windows).
        unset($this->traps, $this->router, $this->profile, $this->db);
        gc_collect_cycles();
        foreach (array_merge(glob($this->dir . '/*') ?: [], glob($this->dir . '/.*') ?: []) as $file) {
            if (is_file($file)) {
                @unlink($file);
            }
        }
        @rmdir($this->dir);
    }

    public function testEveryLinkOnEveryPageAnswers(): void
    {
        foreach (array_keys(self::ADMIN_COOKIES) as $cms) {
            foreach (['en', 'de'] as $language) {
                $this->boot($cms, $language);
                $count = $this->crawl('', ['/', $this->profile->getLoginPath(), '/contact']);
                $this->t->assertGreaterThan(8, $count, "{$cms} front pages");
                $this->crawl(self::ADMIN_COOKIES[$cms], [$this->adminUrl($cms)]);
                $this->tearDown();
            }
        }
    }

    public function testPagesCarryTheAdvertisedVersion(): void
    {
        $this->boot('wordpress');
        $this->t->assertContains('content="WordPress ' . CmsVersion::WORDPRESS . '"', $this->get('/')->getBody());
        $this->t->assertContains(CmsVersion::WORDPRESS, $this->get('/wp-admin/', self::ADMIN_COOKIES['wordpress'])->getBody());

        $this->boot('drupal');
        $page = $this->get('/');
        $generator = $page->getHeaders()['X-Generator'] ?? '';
        $this->t->assertContains((string) (int) CmsVersion::DRUPAL, $generator);
        $this->t->assertContains('name="Generator" content="' . $generator . '"', $page->getBody());

        $this->boot('joomla');
        $this->t->assertContains(CmsVersion::JOOMLA, $this->get($this->adminUrl('joomla'), self::ADMIN_COOKIES['joomla'])->getBody());
    }

    /**
     * Every version on every page must come from CmsVersion or the registries,
     * and the files scanners compare must name the same one.
     */
    public function testNoPageShowsAnotherVersion(): void
    {
        $known = [CmsVersion::WORDPRESS, CmsVersion::DRUPAL, CmsVersion::JOOMLA];
        foreach ([...WordPressPluginRegistry::getPlugins(), ...WordPressThemeRegistry::getThemes()] as $product) {
            $known[] = $product['version'];
        }
        foreach (array_keys(self::ADMIN_COOKIES) as $cms) {
            $this->boot($cms);
            $this->pages = [];
            $this->crawl('', ['/', $this->profile->getLoginPath(), '/contact', '/?s=x']);
            $this->crawl(self::ADMIN_COOKIES[$cms], [$this->adminUrl($cms)]);
            foreach ($this->pages as $uri => $html) {
                $html = preg_replace(['/<style.*?<\/style>/s', '/\sd=([\'"]).*?\1/s'], '', $html) ?? '';
                preg_match_all('/(?<![\d.])\d+(?:\.\d+){2,}(?![\d.])/', $html, $matches);
                $this->t->assertEquals([], array_values(array_diff($matches[0], $known)), "{$cms} {$uri}");
            }
            $this->tearDown();
        }

        $this->boot('wordpress');
        foreach (array_keys(WordPressPluginRegistry::getPlugins()) as $slug) {
            $version = WordPressPluginRegistry::getPlugin($slug)['version'];
            $this->t->assertContains('Stable tag: ' . $version, $this->get("/wp-content/plugins/{$slug}/readme.txt")->getBody(), $slug);
            foreach ($this->pages as $uri => $html) {
                preg_match_all("#/plugins/{$slug}/[^'\"]*\?ver=([^'\"&]+)#", $html, $matches);
                $this->t->assertEquals([], array_values(array_diff($matches[1], [$version])), "{$slug} in {$uri}");
            }
        }
        foreach (array_keys(WordPressThemeRegistry::getThemes()) as $slug) {
            $this->t->assertContains('Version: ' . WordPressThemeRegistry::getTheme($slug)['version'], $this->get("/wp-content/themes/{$slug}/style.css")->getBody(), $slug);
        }
        $this->t->assertContains('<generator>https://wordpress.org/?v=' . CmsVersion::WORDPRESS . '</generator>', $this->get('/feed/')->getBody());
        $this->t->assertContains('name="generator" content="WordPress ' . CmsVersion::WORDPRESS, $this->get('/')->getBody());
        $this->t->assertContains('Version ' . CmsVersion::WORDPRESS, $this->get('/wp-admin/', self::ADMIN_COOKIES['wordpress'])->getBody());
    }

    public function testHeadersMatchTheRoute(): void
    {
        $this->boot('wordpress');
        $post = '/?p=' . json_decode($this->get('/wp-json/wp/v2/posts')->getBody(), true)[0]['id'];
        $moved = $this->get($post);
        $this->t->assertEquals(301, $moved->getStatusCode());
        $this->t->assertEquals('WordPress', $moved->getHeaders()['X-Redirect-By']);

        // The value is a part of the header, null means that it must be absent
        $single = str_replace(self::HOST, '', $moved->getHeaders()['Location']);
        foreach ([
            '/'                => ['X-Pingback' => null, 'Link' => 'rel="https://api.w.org/"', 'Cache-Control' => null, 'X-Frame-Options' => null],
            $single            => ['X-Pingback' => self::HOST . '/xmlrpc.php', 'Link' => 'rel=shortlink', 'X-Robots-Tag' => null],
            '/missing'         => ['X-Pingback' => null, 'Cache-Control' => 'no-store'],
            '/wp-login.php'    => ['Link' => null, 'X-Frame-Options' => 'SAMEORIGIN', 'Content-Security-Policy' => "frame-ancestors 'self'", 'Referrer-Policy' => 'strict-origin', 'Cache-Control' => 'no-store', 'Set-Cookie' => 'wordpress_test_cookie'],
            '/wp-admin/x.php'  => ['Location' => null],
            '/wp-admin/edit.php?a=b' => ['X-Redirect-By' => 'WordPress', 'Location' => self::HOST . '/wp-login.php?redirect_to=' . urlencode(self::HOST . '/wp-admin/edit.php?a=b') . '&reauth=1'],
            '/wp-json/wp/v2/posts' => ['X-WP-Total' => '', 'X-Robots-Tag' => 'noindex', 'Allow' => 'GET'],
            '/feed/'           => ['Last-Modified' => 'GMT', 'ETag' => '"'],
        ] as $uri => $expected) {
            $this->assertHeaders($expected, $this->get($uri), $uri);
        }
        $this->t->assertEquals(400, $this->get('/wp-admin/admin-ajax.php')->getStatusCode());
        $xmlRpc = $this->get('/xmlrpc.php');
        $this->t->assertEquals(405, $xmlRpc->getStatusCode());
        $this->t->assertEquals('XML-RPC server accepts POST requests only.', $xmlRpc->getBody());
        $this->assertHeaders(['Allow' => 'POST'], $xmlRpc, '/xmlrpc.php');

        $this->tearDown();
        $this->boot('drupal');
        $this->assertHeaders(['X-Drupal-Cache' => 'HIT', 'X-Generator' => 'Drupal'], $this->get('/'), '/');
        $this->assertHeaders(['X-Drupal-Cache' => null, 'X-Generator' => null], $this->get('/robots.txt'), '/robots.txt');
        $denied = $this->get('/admin', 'PHPSESSID=1');
        $this->t->assertEquals(403, $denied->getStatusCode());
        $this->t->assertContains('Access denied', $denied->getBody());

        $this->tearDown();
        $this->boot('joomla');
        $this->t->assertMatchesRegex('/^[0-9a-f]{32}=[0-9a-f]{32}; path=\/; HttpOnly$/', $this->get('/')->getHeaders()['Set-Cookie'] ?? '');
        $cookie = explode(';', $this->get('/')->getHeaders()['Set-Cookie'])[0];
        $this->assertHeaders(['Set-Cookie' => null], $this->get('/', $cookie), '/ with session');
    }

    public function testApisDescribeTheContentOfTheSite(): void
    {
        $titles = fn (string $type): array => array_values(array_map(
            static fn (array $entry): string => $entry['title'],
            array_filter($this->profile->getSiteContent(), static fn (array $entry): bool => $entry['content_type'] === $type)
        ));
        foreach (['drupal' => '/jsonapi/node/article', 'joomla' => '/api/index.php/v1/content/articles'] as $cms => $uri) {
            $this->boot($cms);
            $response = $this->get($uri);
            $this->t->assertContains('application/vnd.api+json', $response->getHeaders()['Content-Type']);
            $list = json_decode($response->getBody(), true)['data'];
            $this->t->assertEquals($titles('post'), array_map(static fn (array $item): string => $item['attributes']['title'], $list), $cms);
            $this->t->assertEquals($list[0], json_decode($this->get($uri . '/' . $list[0]['id'])->getBody(), true)['data']);
            $this->t->assertEquals(404, $this->get($uri . '/99999')->getStatusCode());
            $this->t->assertEquals(404, $this->get(dirname($uri) . '/xq7')->getStatusCode());
            $this->tearDown();
        }
    }

    public function testDefaultPostIsNowhereOnceThereAreOthers(): void
    {
        $this->boot('wordpress');
        $this->t->assertNotNull((new ContentRepository($this->db))->getBySlug('wordpress', 'hello-world'));
        foreach (['/', '/feed/', '/wp-json/wp/v2/posts?per_page=100', '/wp-sitemap-posts-post-1.xml', '/?s=Hello'] as $uri) {
            $this->t->assertNotContains('hello-world', $this->get($uri)->getBody(), $uri);
        }
    }

    public function testSitemapsAreCompleteAndAbsolute(): void
    {
        foreach (['wordpress' => '/wp-sitemap.xml', 'drupal' => '/sitemap.xml', 'joomla' => '/sitemap.xml'] as $cms => $uri) {
            $this->boot($cms);
            $this->t->assertContains('Sitemap: ' . self::HOST . $uri, $this->get('/robots.txt')->getBody());
            $queue = [$uri];
            $locations = [];
            while ($queue !== []) {
                preg_match_all('#<loc>(.*?)</loc>#', $this->get(array_shift($queue))->getBody(), $matches);
                foreach ($matches[1] as $location) {
                    $path = str_replace(self::HOST, '', $location);
                    $this->t->assertTrue(str_starts_with($location, self::HOST . '/'), $location);
                    str_ends_with($path, '.xml') ? $queue[] = $path : $locations[] = $path;
                }
            }
            foreach ($this->profile->getSiteContent() as $entry) {
                $this->t->assertTrue(in_array($entry['url'], $locations, true), $cms . ' ' . $entry['url']);
            }
            $this->t->assertTrue(in_array(SpiderTrap::sitemapPath(), $locations, true), $cms);
            $this->tearDown();
        }
    }

    public function testIconAndCoreFilesAnswer(): void
    {
        $files = [
            'wordpress' => ['/favicon.ico', '/wp-includes/js/jquery/jquery.min.js', '/wp-includes/css/dashicons.min.css', '/wp-admin/css/login.min.css'],
            'drupal'    => ['/favicon.ico', '/core/misc/drupal.js'],
            'joomla'    => ['/favicon.ico', '/media/system/js/core.min.js'],
        ];
        foreach ($files as $cms => $uris) {
            $this->boot($cms);
            foreach ($uris as $uri) {
                $response = $this->follow($uri);
                $this->t->assertEquals(200, $response->getStatusCode(), "{$cms} {$uri}");
                $this->t->assertNotContains('text/html', $response->getHeaders()['Content-Type'] ?? '', "{$cms} {$uri}");
            }
            $this->tearDown();
        }
        $this->boot('wordpress');
        $this->t->assertEquals(404, $this->get('/wp-includes/js/xq7-canary.js')->getStatusCode());
    }

    public function testGermanSiteHasAGermanLogin(): void
    {
        foreach (['wordpress' => 'log', 'drupal' => 'name', 'joomla' => 'username'] as $cms => $field) {
            $this->boot($cms, 'de');
            $login = $this->profile->getLoginPath();
            foreach ([$this->get($login), $this->request($login, 'POST', [$field => 'nobody'])] as $page) {
                $this->t->assertContains('<html lang="de', $page->getBody(), $cms);
                $this->t->assertContains('Passwort', $page->getBody(), $cms);
                $this->t->assertEquals(0, preg_match('/>\s*(?:Username|Password|Log in|Error:|Remember me)/i', $page->getBody()), $cms);
            }
            $this->tearDown();
        }
    }

    public function testFormsKeepTheFieldsTheTrapsRead(): void
    {
        $forms = [
            'wordpress' => [
                '/wp-login.php' => ['wp-login.php"', 'name="log"', 'name="pwd"', 'name="wp-submit"', 'name="testcookie"'],
                '/?p=1'         => ['wp-comments-post.php"', 'name="comment"', 'name="author"', 'name="email"', "name='comment_post_ID'"],
                '/?s=phone'     => ['name="s"'],
            ],
            'drupal' => [
                '/user/login'    => ['action="/user/login"', 'name="name"', 'name="pass"', 'name="form_build_id"', 'value="user_login_form"'],
                '/user/register' => ['action="/user/register"', 'name="mail"'],
                '/user/password' => ['action="/user/password"', 'value="user_pass"'],
                '/contact'       => ['action="/contact"', 'name="subject[0][value]"', 'name="message[0][value]"'],
                '/'              => ['name="keys"'],
            ],
            'joomla' => [
                '/administrator/' => ['action="/administrator/index.php"', 'name="username"', 'name="passwd"', 'value="com_login"'],
                '/'               => ['name="username"', 'name="password"', 'value="user.login"', 'name="q"'],
                '/contact'        => ['action="/contact"', 'name="jform[contact_name]"', 'name="jform[contact_message]"'],
                '/index.php?option=com_users&view=registration' => ['name="jform[email1]"', 'name="jform[password2]"'],
            ],
        ];

        foreach ($forms as $cms => $pages) {
            $this->boot($cms);
            foreach ($pages as $uri => $needles) {
                $html = $this->follow($uri)->getBody();
                foreach ($needles as $needle) {
                    $this->t->assertContains($needle, $html, "{$cms} {$uri}");
                }
            }
            $this->tearDown();
        }

        $this->boot('joomla');
        $this->t->assertMatchesRegex('/<input type="hidden" name="[0-9a-f]{32}" value="1">/', $this->get('/administrator/')->getBody());
    }

    public function testVisitorInputAndSiteNameAreEscaped(): void
    {
        $evil = '"><i id=x>\'';
        foreach (['wordpress' => '/?s=', 'drupal' => '/search/node?keys=', 'joomla' => '/search?q='] as $cms => $search) {
            $this->boot($cms, 'en', $evil);
            $pages = [
                $this->get($search . rawurlencode($evil)),
                $this->get('/missing/' . rawurlencode($evil)),
                $this->get('/'),
                $this->get($this->profile->getLoginPath()),
                $this->get($this->adminUrl($cms), self::ADMIN_COOKIES[$cms]),
                $this->request($this->profile->getLoginPath(), 'POST', ['log' => $evil, 'name' => $evil, 'username' => $evil]),
            ];
            foreach ($pages as $index => $page) {
                $this->t->assertNotContains('<i id=x', $page->getBody(), "{$cms} page {$index}");
            }
            $this->tearDown();
        }
    }

    public function testFailedLoginShowsTheErrorOfTheSystem(): void
    {
        $expected = [
            'wordpress' => 'id="login_error"',
            'drupal'    => 'Unrecognized username or password.',
            'joomla'    => 'Username and password do not match',
        ];
        foreach ($expected as $cms => $needle) {
            $this->boot($cms);
            $html = $this->request($this->profile->getLoginPath(), 'POST', ['log' => 'nobody', 'name' => 'nobody', 'username' => 'nobody'])->getBody();
            $this->t->assertContains($needle, $html, $cms);
            $this->tearDown();
        }

        $this->boot('wordpress');
        $html = $this->get('/wp-login.php?action=lostpassword')->getBody();
        $this->t->assertContains('name="user_login"', $html);
        $this->t->assertNotContains('name="pwd"', $html);
    }

    public function testJoomlaShowsTheLoginUntilTheVisitorIsLoggedIn(): void
    {
        $this->boot('joomla');
        $uri = '/administrator/index.php?option=com_installer';
        $this->t->assertContains('id="form-login"', $this->get($uri)->getBody());
        $this->t->assertContains('name="install_package"', $this->get($uri, self::ADMIN_COOKIES['joomla'])->getBody());
    }

    public function testFailedUploadIsShownInsideTheAdminArea(): void
    {
        $uploads = [
            'wordpress' => ['/wp-admin/update.php?action=upload-plugin', 'id="adminmenu"'],
            'joomla'    => ['/administrator/index.php?option=com_installer&view=install', 'error uploading this file'],
        ];
        foreach ($uploads as $cms => [$uri, $needle]) {
            $this->boot($cms);
            $page = $this->request($uri, 'POST', ['x' => '1'], self::ADMIN_COOKIES[$cms]);
            $this->t->assertEquals(200, $page->getStatusCode());
            $this->t->assertContains($needle, $page->getBody(), $cms);
            $this->tearDown();
        }
    }

    public function testFeedsListThePostsWithAbsoluteLinks(): void
    {
        foreach (['wordpress' => '/feed/', 'drupal' => '/rss.xml', 'joomla' => '/index.php?format=feed&type=rss'] as $cms => $uri) {
            $this->boot($cms);
            $xml = simplexml_load_string($this->get($uri)->getBody());
            $this->t->assertTrue($xml !== false && count($xml->channel->item) >= 5, "{$cms} feed");
            foreach ($xml->channel->item as $item) {
                $this->t->assertContains(self::HOST . '/', (string) $item->link);
            }
            $this->tearDown();
        }
    }

    public function testWordPressApiDescribesTheSameContentAsTheSite(): void
    {
        $this->boot('wordpress');
        $posts = json_decode($this->get('/wp-json/wp/v2/posts')->getBody(), true);
        $this->t->assertGreaterThanOrEqual(5, count($posts));

        $post = json_decode($this->get('/wp-json/wp/v2/posts/' . $posts[0]['id'])->getBody(), true);
        $this->t->assertEquals($posts[0], $post);
        $this->t->assertEquals(404, $this->get('/wp-json/wp/v2/posts/99999')->getStatusCode());
        $this->t->assertContains($posts[0]['title']['rendered'], $this->follow('/?p=' . $post['id'])->getBody());

        $embed = json_decode($this->get('/wp-json/oembed/1.0/embed?url=' . rawurlencode($post['link']))->getBody(), true);
        $this->t->assertEquals($post['title']['rendered'], $embed['title']);
        $this->t->assertEquals(404, $this->get('/wp-json/oembed/1.0/embed?url=http%3A%2F%2Felsewhere.test%2F')->getStatusCode());

        $rsd = simplexml_load_string($this->get('/xmlrpc.php?rsd')->getBody());
        $this->t->assertEquals('WordPress', (string) $rsd->service->engineName);
    }

    public function testStarterContentIsSeededOnceAndNeverBesideOwnContent(): void
    {
        $this->boot('drupal');
        $repo = new ContentRepository($this->db);
        $count = count($repo->getPublished('drupal', 100));
        // Two pages and five to seven news
        $this->t->assertTrue($count >= 7 && $count <= 9, "{$count} entries");
        StarterContent::seedIfNeeded($repo, $this->dir, 'drupal');
        $this->t->assertEquals($count, count($repo->getPublished('drupal', 100)));

        $repo->insert([
            'cms_profile' => 'joomla', 'title' => 'Own', 'slug' => 'own', 'content' => '<p>x</p>', 'excerpt' => '', 'author' => 'admin',
            'category' => '', 'status' => 'published', 'content_type' => 'post', 'published_date' => '2026-01-01 10:00:00',
        ]);
        StarterContent::seedIfNeeded($repo, $this->dir, 'joomla');
        $this->t->assertEquals(1, count($repo->getPublished('joomla', 100)));
    }

    public function testNoSentenceOfThePagesIsOnEveryInstallation(): void
    {
        $this->boot('wordpress');
        $repo = new ContentRepository($this->db);
        foreach (['en', 'de'] as $language) {
            $common = null;
            for ($i = 0; $i < 25; $i++) {
                StarterContent::seed($repo, "{$language}{$i}", $language);
                $text = strip_tags(str_replace('<', "\n<", implode("\n", array_column($repo->getPublished("{$language}{$i}", 100), 'content'))));
                $sentences = array_filter(preg_split('/(?<=[.!?])\s+|\n/', $text) ?: [], static fn (string $s): bool => strlen($s) > 40);
                $common = $common === null ? $sentences : array_intersect($common, $sentences);
            }
            $this->t->assertEquals([], array_values($common), $language);
        }
    }

    private function adminUrl(string $cms): string
    {
        return ['wordpress' => '/wp-admin/', 'drupal' => '/admin', 'joomla' => '/administrator/index.php?option=com_cpanel'][$cms];
    }

    private function boot(string $cms, string $language = 'en', string $siteName = ''): void
    {
        @mkdir($this->dir);
        $config = new Config([
            'cms_profile'      => $cms,
            'content_language' => $language,
            'site_name'        => $siteName,
            'db_path'          => $this->dir . '/' . $cms . '.sqlite',
        ]);
        $app = new App($config);
        [$this->profile, $this->traps, $this->db] = (fn (): array => [$this->profile, $this->traps, $this->db])->call($app);
        $this->profile->setSiteUrl(self::HOST);
        $this->router = new Router($this->profile, $config);
    }

    private function get(string $uri, string $cookie = ''): Response
    {
        return $this->request($uri, 'GET', [], $cookie);
    }

    /** @param array<string, string> $post */
    private function request(string $uri, string $method, array $post = [], string $cookie = ''): Response
    {
        $request = $this->createRequest([
            'uri'      => $uri,
            'method'   => $method,
            'postData' => $post,
            'headers'  => ['Host' => 'www.example.test'] + ($cookie === '' ? [] : ['Cookie' => $cookie]),
        ]);

        $trap = $this->router->route($request)['trap'];
        $response = $this->traps[$trap]->handle($request, new Response(), $this->profile);
        $this->profile->applyRouteHeaders($trap, $request, $response);

        return $response;
    }

    /** @param array<string, ?string> $expected */
    private function assertHeaders(array $expected, Response $response, string $label): void
    {
        $headers = $response->getHeaders();
        foreach ($expected as $name => $value) {
            if ($value === null) {
                $this->t->assertFalse(isset($headers[$name]), "{$label} must not send {$name}");
            } else {
                $this->t->assertTrue(isset($headers[$name]) && ($value === '' || str_contains($headers[$name], $value)), "{$label} {$name}: " . ($headers[$name] ?? 'missing'));
            }
        }
    }

    private function follow(string $uri): Response
    {
        $response = $this->get($uri);
        $location = $response->getHeaders()['Location'] ?? null;

        return $location === null ? $response : $this->get(str_replace(self::HOST, '', $location));
    }

    /**
     * Follow every internal link and check each page on the way.
     *
     * @param list<string> $queue
     */
    private function crawl(string $cookie, array $queue): int
    {
        $seen = [];
        $pages = 0;
        $bait = SpiderTrap::all();
        while ($queue !== []) {
            $uri = array_shift($queue);
            $uri = explode('#', $uri)[0];
            if (isset($seen[$uri]) || $uri === '' || in_array(rtrim(explode('?', $uri)[0], '/'), array_map(static fn (string $path): string => rtrim($path, '/'), $bait), true)) {
                continue;
            }
            $seen[$uri] = true;
            $response = $this->get($uri, $cookie);
            $label = $this->profile->getName() . ' ' . $uri;
            // Screens of the fake administration that are not built answer 403, like wp_die()
            $this->t->assertTrue($response->getStatusCode() < 400 || ($cookie !== '' && $response->getStatusCode() === 403), "{$label} answers {$response->getStatusCode()}");

            $html = $response->getBody();
            if (!str_contains($html, '<body')) {
                continue;
            }
            $pages++;
            $this->pages[$uri] = $html;
            $this->t->assertContains('</body>', $html, $label);
            $this->t->assertEquals(0, preg_match('/honeypot|reportedip/i', $html . implode(' ', $response->getHeaders())), "{$label} gives itself away");
            $this->t->assertEquals(0, preg_match('#s\.w\.org|gravatar|googleapis|gstatic#i', $html), "{$label} names a foreign host");
            $this->t->assertEquals(0, preg_match('#(?:<(?:script|img|iframe)\b[^>]*\bsrc|<link\b[^>]*rel=.(?:stylesheet|icon|preload)[^>]*\bhref)=.(?:https?:)?//(?!www\.example\.test)#i', $html), "{$label} loads from a foreign host");

            preg_match_all('/<(?:a|link)\b[^>]*?\shref=["\']([^"\']+)["\']/i', $html, $matches);
            foreach ($matches[1] as $href) {
                $href = html_entity_decode($href, ENT_QUOTES, 'UTF-8');
                $href = str_starts_with($href, self::HOST) ? (substr($href, strlen(self::HOST)) ?: '/') : $href;
                if (str_starts_with($href, '/') && !str_starts_with($href, '//')) {
                    $queue[] = $href;
                }
            }
        }

        return $pages;
    }
}
