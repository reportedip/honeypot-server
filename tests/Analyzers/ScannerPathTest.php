<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Tests\Analyzers;

use ReportedIp\Honeypot\Detection\DetectionPipeline;
use ReportedIp\Honeypot\Tests\TestCase;

/**
 * Scanner requests seen in the field that once counted as human visits.
 */
final class ScannerPathTest extends TestCase
{
    public function testKnownScannerPathsAreDetected(): void
    {
        $pipeline = DetectionPipeline::createDefault();
        foreach ([
            '/?phpinfo=1', '/?phpinfo=-1', '/phpinfo', '/_phpinf.php', '/_profiler/phpinfo', '/app_dev.php/_profiler/phpinfo',
            '/debug/default/view', '/debug/default/view?panel=config', '/web/debug/default/view',
            '/frontend/web/debug/default/view', '/sapi/debug/default/view', '/frontend_dev.php/$',
            '/env', '/env.json', '/aws.json', '/smtp.json', '/sendgrid.json', '/conf.json', '/config/default.json',
            '/config.production.json', '/service-account.json', '/terraform.tfstate', '/cloudbuild.yaml',
            '/mcp', '/mcp/', '/api/mcp', '/sse', '/graphql', '/index.php?p=admin/dashboard',
            '/api/index.php/v1/config/application?public=true', '/__debug__/render_panel/?panel_id=SettingsPanel',
            '/_info-backoffice.php', '/geoserver/web/', '/evox/about', '/Bin/ScreenConnect.ClientSetup.msi?e=Access&y=Guest',
            '/global-protect/login.esp', '/sslmgr', '/WebInterface/', '/webfig/', '/stalker_portal/', '/swagger.json',
            '/v1/models', '/json/version', '/artisan', '/manage.py', '/sitecore/shell/sitecore.version.xml',
            '/jasperserver-pro/login.html', '/server-status', '/@vite/client', '/whm', '/.well-known/index.php',
            '//wp-includes/wlwmanifest.xml', '//.env', '/%2eenv', '/wp-content/plugins/some-plugin/', '/manager/html',
            "/wp-login.php?action='", '/wp-login.php?log=admin&pwd=secret',
            '/.aws/credentials', '/.git-credentials', '/.npmrc', '/.pgpass', '/.my.cnf', '/.s3cfg', '/.dev.vars', '/.aws/config', '/.kube/config', '/.vite/manifest.json', '/docker-compose.yml', '/.ssh/id_rsa', '/id_ed25519.pub', '/telescope/requests',
            '/HNAP1/', '/_layouts/15/ToolPane.aspx', '/_layouts/ToolPane.aspx', '/wp-content/plugins/hellopress/wp_filemanager.php',
        ] as $uri) {
            $this->t->assertNotEmpty($pipeline->analyze($this->createRequest(['uri' => $uri])), $uri);
        }
    }

    public function testAuthorArchiveIsNoEnumeration(): void
    {
        $names = static fn (array $results): array => array_map(static fn ($r): string => $r->getAnalyzerName(), $results);
        $pipeline = DetectionPipeline::createDefault();
        $this->t->assertEquals([], $pipeline->analyze($this->createRequest(['uri' => '/author/admin/'])));
        foreach (['/?author=1', '/wp-json/wp/v2/users', '/?rest_route=/wp/v2/users'] as $uri) {
            $found = $names($pipeline->analyze($this->createRequest(['uri' => $uri])));
            $this->t->assertTrue(in_array('UserEnumeration', $found, true), $uri);
        }
    }

    public function testReadingAReadmeIsNoExploit(): void
    {
        $pipeline = DetectionPipeline::createDefault();
        foreach (['plugins/some-plugin', 'themes/some-theme'] as $directory) {
            $results = $pipeline->analyze($this->createRequest(['uri' => "/wp-content/{$directory}/readme.txt"]));
            $this->t->assertNotEmpty($results);
            foreach ($results as $result) {
                $this->t->assertFalse(stripos($result->getComment(), 'exploit') !== false, $result->getComment());
                $this->t->assertEquals([], array_intersect([15, 21, 35, 36], $result->getCategories()), $result->getAnalyzerName());
            }
        }
    }
}
