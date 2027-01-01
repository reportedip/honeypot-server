<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Tests\Unit;

use ReportedIp\Honeypot\Core\Response;
use ReportedIp\Honeypot\Detection\Honeytoken;
use ReportedIp\Honeypot\Detection\VulnerabilityCatalog;
use ReportedIp\Honeypot\Profile\CmsProfile;
use ReportedIp\Honeypot\Profile\CmsVersion;
use ReportedIp\Honeypot\Profile\DrupalProfile;
use ReportedIp\Honeypot\Profile\JoomlaProfile;
use ReportedIp\Honeypot\Profile\WordPressProfile;
use ReportedIp\Honeypot\Tests\TestCase;
use ReportedIp\Honeypot\Trap\Data\WordPressPluginRegistry;
use ReportedIp\Honeypot\Trap\Data\WordPressThemeRegistry;
use ReportedIp\Honeypot\Trap\FakeVulnTrap;
use ReportedIp\Honeypot\Trap\MiscTrap;
use ReportedIp\Honeypot\Trap\RestApiTrap;

/**
 * A scanner that compares several sources must find the same version everywhere.
 */
final class AdvertisedVersionTest extends TestCase
{
    public function tearDown(): void
    {
        $this->useCatalogue(null);
    }

    public function testCoreVersionIsTheSameEverywhere(): void
    {
        foreach ([
            [CmsVersion::WORDPRESS, '/readme.html', new WordPressProfile(), new FakeVulnTrap()],
            [CmsVersion::WORDPRESS, '/feed/', new WordPressProfile(), new MiscTrap()],
            [CmsVersion::DRUPAL, '/CHANGELOG.txt', new DrupalProfile(), new FakeVulnTrap()],
            [CmsVersion::DRUPAL, '/core/CHANGELOG.txt', new DrupalProfile(), new FakeVulnTrap()],
            [CmsVersion::JOOMLA, '/administrator/manifests/files/joomla.xml', new JoomlaProfile(), new FakeVulnTrap()],
            [CmsVersion::JOOMLA, '/api/index.php/v1', new JoomlaProfile(), new RestApiTrap()],
        ] as [$version, $uri, $profile, $trap]) {
            $response = $trap->handle($this->createRequest(['uri' => $uri]), new Response(), $profile);
            $this->t->assertEquals(200, $response->getStatusCode(), $uri);
            $this->t->assertContains($version, $response->getBody(), $uri);
            $this->t->assertEquals($version, $profile->getVersion());
        }
        $this->t->assertEquals('vuln', (new DrupalProfile())->matchRoute('/core/CHANGELOG.txt', 'GET'));
        $this->t->assertEquals('vuln', (new JoomlaProfile())->matchRoute('/administrator/manifests/files/joomla.xml', 'GET'));
    }

    public function testLowestVulnerableVersionIsAdvertisedEverywhere(): void
    {
        $this->useCatalogue([
            self::entry('wp-plugin', 'example-forms', '2.10.1', '/wp-json/example/v2/import\b'),
            self::entry('wp-plugin', 'example-forms', '2.9.4', '/upload\.php'),
            self::entry('wp-plugin', 'woocommerce', '0.0.7', '/x'),
            self::entry('wp-theme', 'example-theme', '4.5.6', '/y'),
        ]);

        foreach ([
            '/wp-content/plugins/example-forms/readme.txt'         => 'Stable tag: 2.9.4',
            '/wp-content/plugins/example-forms/changelog.txt'      => '= 2.9.4 =',
            '/wp-content/plugins/example-forms/example-forms.php'  => 'Version: 2.9.4',
            '/wp-content/plugins/example-forms/assets/js/app.js'   => 'v2.9.4',
            '/wp-content/plugins/example-forms/assets/css/app.css' => 'v2.9.4',
            '/wp-content/plugins/woocommerce/readme.txt'           => 'Stable tag: 0.0.7',
            '/wp-content/themes/example-theme/style.css'           => 'Version: 4.5.6',
        ] as $uri => $expected) {
            $response = $this->vuln($uri);
            $this->t->assertEquals(200, $response->getStatusCode(), $uri);
            $this->t->assertContains($expected, $response->getBody(), $uri);
            $this->t->assertEquals('vuln', (new WordPressProfile())->matchRoute($uri, 'GET'), $uri);
        }
        $this->t->assertEquals('WooCommerce', WordPressPluginRegistry::getPlugin('woocommerce')['name'] ?? '');

        $index = $this->rest('/wp-json/');
        $this->t->assertTrue(in_array('example/v2', json_decode($index->getBody(), true)['namespaces'], true));
        $this->t->assertEquals(200, $this->rest('/wp-json/example/v2')->getStatusCode());
        $this->t->assertEquals(401, $this->rest('/wp-json/example/v2/other')->getStatusCode());
    }

    public function testUnknownSlugsAndRoutesAreNotFound(): void
    {
        foreach ([
            '/wp-content/plugins/xq7-canary/', '/wp-content/plugins/xq7-canary', '/wp-content/plugins/xq7-canary/readme.txt',
            '/wp-content/plugins/xq7-canary/xq7-canary.php', '/wp-content/plugins/xq7-canary/a/b.js',
            '/wp-content/themes/xq7-canary/', '/wp-content/themes/xq7-canary/style.css', '/wp-content/themes/xq7-canary/a.js',
        ] as $uri) {
            $this->t->assertEquals(404, $this->vuln($uri)->getStatusCode(), $uri);
        }
        $this->t->assertEquals(404, $this->rest('/wp-json/xq7-canary/v1/test')->getStatusCode());
        $this->t->assertEquals(404, $this->rest('/?rest_route=/xq7-canary/v1/test')->getStatusCode());
    }

    public function testEveryRegisteredPluginAndThemeIsComplete(): void
    {
        foreach (array_keys(WordPressPluginRegistry::getPlugins()) as $slug) {
            $this->t->assertContains('Tested up to: ' . CmsVersion::WORDPRESS, (string) WordPressPluginRegistry::generateReadmeTxt($slug));
        }
        foreach (array_keys(WordPressThemeRegistry::getThemes()) as $slug) {
            $this->t->assertContains('Tested up to: ' . CmsVersion::WORDPRESS, (string) WordPressThemeRegistry::generateStyleCss($slug));
            $this->t->assertContains('Stable tag: ' . WordPressThemeRegistry::getTheme($slug)['version'], $this->vuln("/wp-content/themes/{$slug}/readme.txt")->getBody());
        }
    }

    public function testRestUsersWorkInBothFormsWithoutForeignHosts(): void
    {
        foreach (['/wp-json/wp/v2/users', '/?rest_route=/wp/v2/users'] as $uri) {
            $body = $this->rest($uri)->getBody();
            $this->t->assertContains('"slug":"admin"', $body);
            $this->t->assertFalse(str_contains($body, 'gravatar'), $uri);
        }
    }

    public function testJoomlaConfigurationLeak(): void
    {
        $trap = new RestApiTrap();
        $uri = '/api/index.php/v1/config/application?public=true';
        $response = $trap->handle($this->createRequest(['uri' => $uri]), new Response(), new JoomlaProfile());
        $this->t->assertEquals(200, $response->getStatusCode());
        $this->t->assertEquals(1, preg_match('/"password":"' . Honeytoken::marker() . '[0-9a-f]{16}"/', $response->getBody()));
    }

    private function vuln(string $uri): Response
    {
        return (new FakeVulnTrap())->handle($this->createRequest(['uri' => $uri]), new Response(), new WordPressProfile());
    }

    private function rest(string $uri): Response
    {
        return (new RestApiTrap())->handle($this->createRequest(['uri' => $uri]), new Response(), new WordPressProfile());
    }

    /**
     * @return array<string, mixed>
     */
    public static function entry(string $type, string $slug, string $version, string $uri, string $impact = 'rce'): array
    {
        return [
            'cve' => 'CVE-2099-' . crc32($slug . $version), 'type' => $type, 'product' => ucwords(strtr($slug, '-', ' ')),
            'slug' => $slug, 'author' => 'Example', 'version' => $version, 'fixed' => '99', 'title' => 'test flaw',
            'impact' => $impact, 'score' => 90, 'exploited' => false, 'signals' => [['uri' => $uri]],
        ];
    }

    /**
     * @param list<array<string, mixed>>|null $entries null for the shipped catalogue
     */
    private function useCatalogue(?array $entries): void
    {
        (new \ReflectionProperty(VulnerabilityCatalog::class, 'entries'))->setValue(null, $entries);
        (new \ReflectionProperty(WordPressPluginRegistry::class, 'plugins'))->setValue(null, null);
        (new \ReflectionProperty(WordPressThemeRegistry::class, 'themes'))->setValue(null, null);
    }
}
