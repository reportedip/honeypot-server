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

    public function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/hp-pages-' . bin2hex(random_bytes(4));
    }

    public function tearDown(): void
    {
        // Release the SQLite file before deleting it (Windows).
        unset($this->traps, $this->router, $this->profile, $this->db);
        gc_collect_cycles();
        foreach (glob($this->dir . '/{,.}*', GLOB_BRACE) ?: [] as $file) {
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
        foreach (['wordpress' => '/comments/feed/', 'drupal' => '/rss.xml', 'joomla' => '/index.php?format=feed&type=rss'] as $cms => $uri) {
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
        $this->t->assertEquals(7, $count);
        StarterContent::seedIfNeeded($repo, $this->dir, 'drupal');
        $this->t->assertEquals($count, count($repo->getPublished('drupal', 100)));

        $repo->insert([
            'cms_profile' => 'joomla', 'title' => 'Own', 'slug' => 'own', 'content' => '<p>x</p>', 'excerpt' => '', 'author' => 'admin',
            'category' => '', 'status' => 'published', 'content_type' => 'post', 'published_date' => '2026-01-01 10:00:00',
        ]);
        StarterContent::seedIfNeeded($repo, $this->dir, 'joomla');
        $this->t->assertEquals(1, count($repo->getPublished('joomla', 100)));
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

        return $this->traps[$this->router->route($request)['trap']]->handle($request, new Response(), $this->profile);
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
            $this->t->assertTrue($response->getStatusCode() < 400, "{$label} answers {$response->getStatusCode()}");

            $html = $response->getBody();
            if (!str_contains($html, '<body')) {
                continue;
            }
            $pages++;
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
