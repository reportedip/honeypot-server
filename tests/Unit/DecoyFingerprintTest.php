<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Tests\Unit;

use ReportedIp\Honeypot\Core\App;
use ReportedIp\Honeypot\Core\Config;
use ReportedIp\Honeypot\Core\Response;
use ReportedIp\Honeypot\Core\Router;
use ReportedIp\Honeypot\Core\SiteSeed;
use ReportedIp\Honeypot\Detection\Analyzers\WebshellAccessAnalyzer;
use ReportedIp\Honeypot\Detection\Honeytoken;
use ReportedIp\Honeypot\Detection\SpiderTrap;
use ReportedIp\Honeypot\Persistence\Database;
use ReportedIp\Honeypot\Profile\CmsProfile;
use ReportedIp\Honeypot\Tests\TestCase;
use ReportedIp\Honeypot\Trap\ExploitTrap;
use ReportedIp\Honeypot\Trap\FakeDatabase;
use ReportedIp\Honeypot\Trap\SiteIcon;

/**
 * The source is public: what every installation answers alike lists them all.
 */
final class DecoyFingerprintTest extends TestCase
{
    private const SYSTEMS = ['wordpress', 'drupal', 'joomla'];

    private string $dir;

    public function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/hp-decoys-' . bin2hex(random_bytes(4));
        mkdir($this->dir);
    }

    public function tearDown(): void
    {
        unset($_SERVER['SERVER_SOFTWARE']);
        (new \ReflectionProperty(SiteSeed::class, 'seed'))->setValue(null, '');
        gc_collect_cycles();
        foreach (array_merge(glob($this->dir . '/*/*') ?: [], glob($this->dir . '/*/.*') ?: [], glob($this->dir . '/.*') ?: []) as $file) {
            if (is_file($file)) {
                @unlink($file);
            }
        }
        array_map(rmdir(...), glob($this->dir . '/*') ?: []);
        @rmdir($this->dir);
    }

    public function testSeedIsCreatedOnceAndReadAgain(): void
    {
        SiteSeed::load($this->dir, 'x');
        $first = SiteSeed::hex('a');
        SiteSeed::load($this->dir, 'y');
        $this->t->assertEquals($first, SiteSeed::hex('a'));
        $this->t->assertNotEquals($first, SiteSeed::hex('b'));

        // An interrupted write is repaired instead of being used
        file_put_contents($this->dir . '/.site_seed', 'abc');
        SiteSeed::load($this->dir, 'x');
        $this->t->assertEquals(32, strlen((string) file_get_contents($this->dir . '/.site_seed')));
    }

    public function testSeedWithoutWritableDirectoryComesFromTheFallback(): void
    {
        $values = [];
        foreach (['one', 'one', 'two'] as $fallback) {
            SiteSeed::load($this->dir . '/missing', $fallback);
            $values[] = SiteSeed::hex('a');
        }
        $this->t->assertEquals($values[0], $values[1]);
        $this->t->assertNotEquals($values[0], $values[2]);
        $this->t->assertFalse(is_dir($this->dir . '/missing'));
    }

    public function testTwoInstallationsAnswerDifferently(): void
    {
        $paths = [
            'wordpress' => ['/', '/robots.txt', '/wp-sitemap-posts-page-1.xml', '/wp-includes/images/w-logo-blue-white-bg.png', '/.git/logs/HEAD', '/.git/index', '/.git/config', '/.env', '/docker-compose.yml', '/.svn/wc.db', '/wp-config.php.bak', '/wp-content/debug.log', '/wp-content/uploads/', '/server-status', '/wp-json/'],
            'drupal'    => ['/', '/robots.txt', '/favicon.ico', '/.git/logs/HEAD', '/jsonapi/node/article'],
            'joomla'    => ['/', '/robots.txt', '/favicon.ico', '/configuration.php.bak', '/components/com_fabrik/'],
        ];
        foreach ($paths as $cms => $list) {
            $answers = [];
            foreach (['a', 'b'] as $site) {
                [$app, $profile] = $this->boot($cms, $site);
                foreach ($list as $path) {
                    $answers[$site][$path] = $this->get($app, $profile, $path)->getBody();
                    $this->t->assertNotEmpty($answers[$site][$path], $path);
                }
            }
            foreach ($list as $path) {
                $this->t->assertNotEquals($answers['a'][$path], $answers['b'][$path], "{$cms} {$path}");
            }
        }
    }

    public function testDumpsShareNoUnusualLine(): void
    {
        $lines = [];
        foreach (['a', 'b'] as $site) {
            [, $profile] = $this->boot('wordpress', $site);
            $dump = (new FakeDatabase(null, $profile, '192.0.2.1', '/backup.sql', $profile->getSystemName() . '_wp'))->dump();
            preg_match_all("/^.*(?:'private'|mailserver_|nickname|'admin'|@).*$/m", $dump, $match);
            $lines[$site] = array_values(array_filter($match[0], static fn (string $line): bool => str_starts_with($line, '(') && !str_contains($line, "'nickname','admin'")));
            $this->t->assertTrue(count($lines[$site]) >= 6);
        }
        $this->t->assertEquals(["(18,'mailserver_port','110','on'),"], array_values(array_filter(
            array_intersect($lines['a'], $lines['b']),
            static fn (string $line): bool => !str_contains($line, 'admin_email') && !str_contains($line, 'mailserver_url') && !str_contains($line, 'mailserver_login')
        )));
    }

    public function testBaitPathsDoNotNameAnotherSystem(): void
    {
        SiteSeed::load($this->dir, 'x');
        $this->t->assertEquals(3, count(array_unique(SpiderTrap::all())));
        foreach ([...SpiderTrap::all(), '/wp-admin-backup-9f3a2c/', '/internal/private-report-x7k2d', '/secure-vault-q4m8/'] as $path) {
            $this->t->assertTrue(SpiderTrap::matches($path), $path);
        }
        $this->t->assertFalse(SpiderTrap::matches('/members/'));
        $this->t->assertNotContains('wp-', implode(' ', SpiderTrap::all()));
    }

    public function testIconIsAValidPicture(): void
    {
        SiteSeed::load($this->dir, 'x');
        $png = SiteIcon::png();
        $this->t->assertEquals([32, 32, IMAGETYPE_PNG], array_slice((array) getimagesizefromstring($png), 0, 3));
        $this->t->assertEquals($png, substr(SiteIcon::ico(), 22));
        $this->t->assertMatchesRegex('/^<svg [^>]+><path fill="#[0-9a-f]{6}" d="(M\d+ \d+h6v6h-6z)+"\/><\/svg>$/', SiteIcon::svg());
    }

    public function testGitIndexHasAValidChecksum(): void
    {
        [$app, $profile] = $this->boot('wordpress', 'a');
        $index = $this->get($app, $profile, '/.git/index')->getBody();
        $this->t->assertEquals('DIRC', substr($index, 0, 4));
        $this->t->assertEquals(sha1(substr($index, 0, -20), true), substr($index, -20));
    }

    public function testTokensOfEarlierReleasesAreStillRecognised(): void
    {
        $db = new Database($this->dir . '/.tokens.sqlite');
        $db->initialize();
        SiteSeed::load($this->dir, 'x');
        $old = 'HPt' . '0123456789abcdef';
        $db->query("INSERT INTO honeypot_honeytokens (token, token_type, issued_to_ip, source_path) VALUES (?, 'aws_key', '192.0.2.1', '/.env')", [$old]);
        foreach ([$old, 'Basic ' . base64_encode('deploy:' . $old), Honeytoken::asAwsKeyId($old)] as $value) {
            $this->t->assertNotNull((new Honeytoken($db))->detectReuse($value, '192.0.2.2'), $value);
        }
        $this->t->assertNotContains('HPt', (new Honeytoken($db))->issue('db_password', '192.0.2.1', '/.env'));
    }

    public function testServerNamesAgree(): void
    {
        foreach (['nginx/1.24.0' => 'nginx', 'Apache/2.4.58' => 'Apache'] as $software => $name) {
            $_SERVER['SERVER_SOFTWARE'] = $software;
            foreach (self::SYSTEMS as $cms) {
                [$app, $profile] = $this->boot($cms, $name);
                $other = $name === 'nginx' ? 'Apache' : 'nginx';
                foreach (['/', '/wp-includes/', '/wp-content/uploads/', '/components/com_fabrik/', '/sites/default/settings.php'] as $path) {
                    $response = $this->get($app, $profile, $path);
                    $this->t->assertNotContains($other, ($response->getHeaders()['Server'] ?? '') . $response->getBody(), "{$cms} {$path}");
                }
            }
        }
    }

    public function testUploadsLandInAFolderOfTheSystem(): void
    {
        $folders = ['wordpress' => '/wp-content/uploads/', 'drupal' => '/sites/default/files/', 'joomla' => '/images/'];
        foreach ($folders as $cms => $folder) {
            [, $profile] = $this->boot($cms, 'a');
            $file = (new \ReflectionMethod(ExploitTrap::class, 'uploadedFile'))->invoke(new ExploitTrap(), $this->createRequest(['uri' => '/']), $profile);
            $this->t->assertContains($folder, $file['url']);
        }
    }

    public function testDrupalInstallerIsAPageAndNoApi(): void
    {
        [$app, $profile] = $this->boot('drupal', 'a');
        $request = $this->createRequest(['uri' => '/core/install.php']);
        $this->t->assertFalse(ExploitTrap::applies($request, $profile));
        $response = $this->get($app, $profile, '/core/install.php');
        $this->t->assertContains('text/html', $response->getHeaders()['Content-Type']);
        $this->t->assertContains('<title>Drupal already installed', $response->getBody());
    }

    public function testFilesOfTheSystemAreNoWebshells(): void
    {
        $shell = '/wp-content/' . 'up' . 'load.php';
        foreach (['/wp-admin/upload.php' => false, '/wp-includes/Text/Diff/Engine/shell.php' => false, $shell => true] as $path => $expected) {
            $request = $this->createRequest(['uri' => $path]);
            $this->t->assertEquals($expected, (new WebshellAccessAnalyzer())->analyze($request) !== null, $path);
        }
        [$app, $profile] = $this->boot('wordpress', 'a');
        $this->t->assertEquals(302, $this->get($app, $profile, '/wp-admin/upload.php')->getStatusCode());
        $this->t->assertContains('type="password"', $this->get($app, $profile, $shell)->getBody());
    }

    public function testMissingFilesBelowWpContentAreNotFound(): void
    {
        [$app, $profile] = $this->boot('wordpress', 'a');
        foreach (['/wp-content/uploads/x.txt', '/wp-content/plugins/akismet/x.txt', '/wp-content/themes/twentytwentyfive/x.txt', '/wp-content/uploads/1999/', '/author/nobody/'] as $path) {
            $this->t->assertEquals(404, $this->get($app, $profile, $path)->getStatusCode(), $path);
        }
        foreach (['/wp-content/', '/wp-content/uploads/' . gmdate('Y/m') . '/', '/author/admin/'] as $path) {
            $this->t->assertEquals(200, $this->get($app, $profile, $path)->getStatusCode(), $path);
        }
    }

    public function testAdminAreasSpeakTheLanguageOfTheSite(): void
    {
        $pages = [
            'wordpress' => ['wordpress_logged_in_x=1', '/wp-admin/edit.php', 'Beiträge', 'Posts'],
            'drupal'    => ['SESSx=1', '/admin/content', 'Inhalt', 'Content'],
            'joomla'    => ['joomla_user_state=logged_in', '/administrator/index.php?option=com_users', 'Benutzer', 'Users'],
        ];
        foreach ($pages as $cms => [$cookie, $path, $german, $english]) {
            foreach (['de' => $german, 'en' => $english] as $language => $title) {
                [$app, $profile] = $this->boot($cms, $language, $language);
                $body = $this->get($app, $profile, $path, $cookie)->getBody();
                $this->t->assertMatchesRegex('/<html[^>]*\slang="' . $language . '/', $body);
                $this->t->assertMatchesRegex("/<title>{$title}/", $body, "{$cms} {$language}");
                $this->t->assertMatchesRegex("#<h1[^>]*>(<[^>]+>|\\s)*{$title}#", $body, "{$cms} {$language}");
            }
        }
    }

    /**
     * @return array{App, CmsProfile}
     */
    private function boot(string $cms, string $site, string $language = 'en'): array
    {
        @mkdir($this->dir . '/' . $site);
        $app = new App(new Config([
            'cms_profile'      => $cms,
            'content_language' => $language,
            'db_path'          => "{$this->dir}/{$site}/{$cms}.sqlite",
        ]));
        $profile = (fn () => $this->profile)->call($app);
        $profile->setSiteUrl('http://www.example.test');

        return [$app, $profile];
    }

    private function get(App $app, CmsProfile $profile, string $uri, string $cookie = ''): Response
    {
        $request = $this->createRequest([
            'uri'     => $uri,
            'headers' => ['Host' => 'www.example.test'] + ($cookie === '' ? [] : ['Cookie' => $cookie]),
        ]);
        $trap = (new Router($profile, new Config([])))->route($request)['trap'];
        $traps = (fn () => $this->traps)->call($app);

        return $traps[$trap]->handle($request, new Response(), $profile);
    }
}
