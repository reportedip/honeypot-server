<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Tests\Analyzers;

use ReportedIp\Honeypot\Detection\Analyzers\PathScanningAnalyzer;
use ReportedIp\Honeypot\Tests\TestCase;

final class PathScanningAnalyzerTest extends TestCase
{
    private PathScanningAnalyzer $analyzer;

    public function setUp(): void
    {
        $this->analyzer = new PathScanningAnalyzer();
    }

    public function testGetName(): void
    {
        $this->t->assertEquals('PathScanning', $this->analyzer->getName());
    }

    // --- Positive tests ---

    public function testDetectsEnvFile(): void
    {
        $request = $this->createRequest(['uri' => '/.env']);
        $result = $this->analyzer->analyze($request);
        $this->t->assertNotNull($result);
        $this->t->assertGreaterThanOrEqual(60, $result->getScore());
    }

    public function testDetectsGitDirectory(): void
    {
        $request = $this->createRequest(['uri' => '/.git/HEAD']);
        $result = $this->analyzer->analyze($request);
        $this->t->assertNotNull($result);
    }

    public function testDetectsPhpinfo(): void
    {
        $request = $this->createRequest(['uri' => '/phpinfo.php']);
        $result = $this->analyzer->analyze($request);
        $this->t->assertNotNull($result);
    }

    public function testDetectsBackupFile(): void
    {
        $request = $this->createRequest(['uri' => '/index.php.bak']);
        $result = $this->analyzer->analyze($request);
        $this->t->assertNotNull($result);
    }

    public function testDetectsSqlDump(): void
    {
        $request = $this->createRequest(['uri' => '/database.sql']);
        $result = $this->analyzer->analyze($request);
        $this->t->assertNotNull($result);
    }

    public function testDetectsPhpMyAdmin(): void
    {
        $request = $this->createRequest(['uri' => '/phpmyadmin/']);
        $result = $this->analyzer->analyze($request);
        $this->t->assertNotNull($result);
    }

    public function testDetectsLogFile(): void
    {
        $request = $this->createRequest(['uri' => '/error.log']);
        $result = $this->analyzer->analyze($request);
        $this->t->assertNotNull($result);
    }

    public function testDetectsComposerJson(): void
    {
        $request = $this->createRequest(['uri' => '/composer.json']);
        $result = $this->analyzer->analyze($request);
        $this->t->assertNotNull($result);
    }

    // --- Negative tests ---

    public function testIgnoresRootPath(): void
    {
        $request = $this->createRequest(['uri' => '/']);
        $result = $this->analyzer->analyze($request);
        $this->t->assertNull($result);
    }

    public function testIgnoresNormalPages(): void
    {
        $request = $this->createRequest(['uri' => '/about-us']);
        $result = $this->analyzer->analyze($request);
        $this->t->assertNull($result);
    }

    public function testIgnoresNormalImages(): void
    {
        $request = $this->createRequest(['uri' => '/images/photo.jpg']);
        $result = $this->analyzer->analyze($request);
        $this->t->assertNull($result);
    }

    public function testIgnoresRobotsTxtAndSitemaps(): void
    {
        $this->t->assertNull($this->analyzer->analyze($this->createRequest(['uri' => '/robots.txt'])));
        $this->t->assertNull($this->analyzer->analyze($this->createRequest(['uri' => '/sitemap.xml'])));
        $this->t->assertNull($this->analyzer->analyze($this->createRequest(['uri' => '/wp-sitemap.xml'])));
    }

    public function testCategories(): void
    {
        // Nothing on a web server sees a port scan (14).
        foreach (['/.env' => [62, 15, 21], '/.git/config' => [62, 15, 21], '/phpmyadmin/' => [15, 21]] as $uri => $categories) {
            $this->t->assertEquals($categories, $this->analyzer->analyze($this->createRequest(['uri' => $uri]))?->getCategories(), $uri);
        }
    }

    public function testLookingForTheLoginIsNoScan(): void
    {
        foreach (['/login', '/login/', '/wp-admin/', '/wp-admin'] as $uri) {
            $this->t->assertNull($this->analyzer->analyze($this->createRequest(['uri' => $uri])), $uri);
            $this->t->assertNotNull($this->analyzer->analyze($this->createRequest(['uri' => $uri, 'method' => 'POST'])), $uri);
        }
        foreach (['/app/login', '/signin', '/wp-admin/install.php', '/wp-includes/'] as $uri) {
            $this->t->assertNotNull($this->analyzer->analyze($this->createRequest(['uri' => $uri])), $uri);
        }
    }
}
