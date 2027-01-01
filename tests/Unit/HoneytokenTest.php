<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Tests\Unit;

use ReportedIp\Honeypot\Core\Config;
use ReportedIp\Honeypot\Core\Response;
use ReportedIp\Honeypot\Core\Router;
use ReportedIp\Honeypot\Detection\Honeytoken;
use ReportedIp\Honeypot\Persistence\Database;
use ReportedIp\Honeypot\Profile\WordPressProfile;
use ReportedIp\Honeypot\Tests\TestCase;
use ReportedIp\Honeypot\Trap\SourceLeakTrap;

final class HoneytokenTest extends TestCase
{
    private string $dbPath;
    private Database $db;
    private Honeytoken $honeytoken;

    public function setUp(): void
    {
        $this->dbPath = sys_get_temp_dir() . '/honeypot_token_test_' . uniqid() . '.sqlite';
        $this->db = new Database($this->dbPath);
        $this->db->initialize();
        $this->honeytoken = new Honeytoken($this->db);
    }

    public function tearDown(): void
    {
        @unlink($this->dbPath);
    }

    public function testIssuedTokenCarriesMarker(): void
    {
        $token = $this->honeytoken->issue('db_password', '9.9.9.9', '/.env');
        $this->t->assertStringContains(Honeytoken::marker(), $token);
    }

    public function testIssueIsStablePerIpAndType(): void
    {
        $a = $this->honeytoken->issue('db_password', '9.9.9.9', '/.env');
        $b = $this->honeytoken->issue('db_password', '9.9.9.9', '/.env');
        $this->t->assertEquals($a, $b);
    }

    public function testDifferentTypesGetDifferentTokens(): void
    {
        $a = $this->honeytoken->issue('db_password', '9.9.9.9', '/.env');
        $b = $this->honeytoken->issue('aws_secret', '9.9.9.9', '/.env');
        $this->t->assertNotEquals($a, $b);
    }

    public function testDetectReuseFlagsReplayedToken(): void
    {
        $token = $this->honeytoken->issue('db_password', '10.0.0.1', '/.env');
        $haystack = 'log=admin&pwd=' . $token;
        $result = $this->honeytoken->detectReuse($haystack, '10.0.0.2');
        $this->t->assertNotNull($result);
        $this->t->assertEquals(100, $result->getScore());
        $this->t->assertTrue(in_array(59, $result->getCategories(), true));
    }

    public function testReplayedInBasicAuthAndAsAwsKey(): void
    {
        $token = $this->honeytoken->issue('db_password', '10.0.0.1', '/.env');
        foreach ([$token, 'x' . $token, 'deploy:' . $token] as $credentials) {
            $this->t->assertNotNull($this->honeytoken->detectReuse('Basic ' . base64_encode($credentials), '10.0.0.2'), $credentials);
        }

        $aws = $this->honeytoken->issue('aws_key', '10.0.0.1', '/.env');
        $key = Honeytoken::asAwsKeyId($aws);
        $this->t->assertMatchesRegex('/^AKIA[A-Z2-7]{16}$/', $key);
        // Keys leaked before this release kept their digits.
        foreach ([$key, 'AKIA' . strtoupper(substr($aws, 3))] as $leaked) {
            $header = 'AWS4-HMAC-SHA256 Credential=' . $leaked . '/20270101/eu-central-1/s3/aws4_request, SignedHeaders=host';
            $this->t->assertNotNull($this->honeytoken->detectReuse($header, '10.0.0.2'), $leaked);
        }
        $this->t->assertNull($this->honeytoken->detectReuse('Basic ' . base64_encode('admin:secret') . ' AKIAIOSFODNN7EXAMPLE', '10.0.0.2'));
    }

    public function testEveryDecoyFileLeaksATraceableCredential(): void
    {
        $router = new Router(new WordPressProfile(), new Config([]));
        $trap = new SourceLeakTrap();
        $trap->setDatabase($this->db);
        foreach (['/.env', '/.git/config', '/.aws/credentials', '/.git-credentials', '/.npmrc', '/docker-compose.yml', '/app/docker-compose.yaml'] as $uri) {
            $request = $this->createRequest(['uri' => $uri, 'ip' => '10.0.0.1']);
            $this->t->assertEquals('source_leak', $router->route($request)['trap'], $uri);
            $body = $trap->handle($request, new Response(), new WordPressProfile())->getBody();
            $this->t->assertNotNull($this->honeytoken->detectReuse($body, '10.0.0.2'), $uri);
        }
    }

    public function testDetectReuseIgnoresCleanRequest(): void
    {
        $this->honeytoken->issue('db_password', '10.0.0.1', '/.env');
        $result = $this->honeytoken->detectReuse('log=admin&pwd=hunter2', '10.0.0.2');
        $this->t->assertNull($result);
    }

    public function testDetectReuseIgnoresUnknownMarkerValue(): void
    {
        // A value that looks shaped like a token but was never issued.
        $fake = Honeytoken::marker() . str_repeat('a', 16);
        $result = $this->honeytoken->detectReuse('pwd=' . $fake, '10.0.0.2');
        $this->t->assertNull($result);
    }

    public function testThousandsOfMadeUpTokensStayCheap(): void
    {
        $haystack = $this->honeytoken->issue('api_key', '9.9.9.9', '/.env');
        for ($i = 0; $i < 200_000; $i++) {
            $haystack .= sprintf(' HPt%016x', $i);
        }
        $start = microtime(true);
        $this->t->assertNotNull($this->honeytoken->detectReuse($haystack, '10.0.0.2'));
        $this->t->assertNull($this->honeytoken->detectReuse(substr($haystack, 20), '10.0.0.2'));
        $this->t->assertTrue(microtime(true) - $start < 1, (microtime(true) - $start) . ' s');
    }
}
