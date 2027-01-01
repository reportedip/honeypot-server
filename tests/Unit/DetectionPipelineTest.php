<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Tests\Unit;

use ReportedIp\Honeypot\Detection\DetectionPipeline;
use ReportedIp\Honeypot\Tests\TestCase;

final class DetectionPipelineTest extends TestCase
{
    public function testCreateDefaultLoads41Analyzers(): void
    {
        $pipeline = DetectionPipeline::createDefault();
        $this->t->assertEquals(41, $pipeline->getAnalyzerCount());
    }

    public function testEmptyPipelineReturnsNoResults(): void
    {
        $pipeline = new DetectionPipeline();
        $request = $this->createRequest(['uri' => '/', 'method' => 'GET']);
        $results = $pipeline->analyze($request);
        $this->t->assertEmpty($results);
    }

    public function testAnalyzeDetectsAttack(): void
    {
        $pipeline = DetectionPipeline::createDefault();
        $request = $this->createRequest([
            'uri' => "/page?id=1' UNION SELECT username,password FROM users--",
        ]);
        $results = $pipeline->analyze($request);
        $this->t->assertNotEmpty($results);
    }

    public function testAnalyzeReturnsDetectionResults(): void
    {
        $pipeline = DetectionPipeline::createDefault();
        $request = $this->createRequest([
            'uri'     => '/wp-login.php',
            'method'  => 'POST',
            'headers' => ['User-Agent' => 'sqlmap/1.5'],
            'postData' => ['log' => 'admin', 'pwd' => 'password'],
        ]);
        $results = $pipeline->analyze($request);
        $this->t->assertNotEmpty($results);

        foreach ($results as $result) {
            $this->t->assertInstanceOf(\ReportedIp\Honeypot\Detection\DetectionResult::class, $result);
            $this->t->assertNotEmpty($result->getCategories());
            $this->t->assertNotEquals('', $result->getComment());
            $this->t->assertGreaterThan(0, $result->getScore());
        }
    }

    public function testCleanRequestProducesMinimalResults(): void
    {
        $pipeline = DetectionPipeline::createDefault();
        $request = $this->createRequest([
            'uri'     => '/about',
            'method'  => 'GET',
            'headers' => [
                'User-Agent' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0',
                'Accept'     => 'text/html',
                'Host'       => 'example.com',
            ],
        ]);
        $results = $pipeline->analyze($request);
        // A clean request to /about should produce very few or no detections
        // PathScanning might flag it as not_found, but shouldn't produce high-confidence results
        $highScore = 0;
        foreach ($results as $r) {
            if ($r->getScore() > $highScore) {
                $highScore = $r->getScore();
            }
        }
        // We don't expect high-confidence detections on clean traffic
        $this->t->assertLessThanOrEqual(50, $highScore);
    }

    public function testAddAnalyzerIncreasesCount(): void
    {
        $pipeline = new DetectionPipeline();
        $this->t->assertEquals(0, $pipeline->getAnalyzerCount());

        $pipeline->addAnalyzer(new \ReportedIp\Honeypot\Detection\Analyzers\SqlInjectionAnalyzer());
        $this->t->assertEquals(1, $pipeline->getAnalyzerCount());
    }

    public function testFailingAnalyzerIsLogged(): void
    {
        $pipeline = new DetectionPipeline();
        $pipeline->addAnalyzer(new class implements \ReportedIp\Honeypot\Detection\AnalyzerInterface {
            public function getName(): string
            {
                return 'Broken';
            }

            public function analyze(\ReportedIp\Honeypot\Core\Request $request): ?\ReportedIp\Honeypot\Detection\DetectionResult
            {
                throw new \LogicException('no luck');
            }
        });
        $pipeline->addAnalyzer(new \ReportedIp\Honeypot\Detection\Analyzers\SqlInjectionAnalyzer());

        $log = (string) tempnam(sys_get_temp_dir(), 'hp');
        $previous = ini_set('error_log', $log);
        array_map(unlink(...), glob(sys_get_temp_dir() . '/hp-analyzer-*') ?: []);
        $request = $this->createRequest(['uri' => '/?id=1 UNION SELECT 1']);
        $results = $pipeline->analyze($request);
        $pipeline->analyze($request);
        ini_set('error_log', (string) $previous);
        $message = (string) file_get_contents($log);
        unlink($log);

        $this->t->assertEquals(1, count($results));
        $this->t->assertContains('analyzer Broken failed: LogicException', $message);
        $this->t->assertEquals(1, substr_count($message, 'no luck'), 'logged once, not on every request');
    }

    /**
     * Inputs made to keep a regex or loop busy. Without limits each of these
     * took between 3 seconds and several minutes.
     */
    public function testHostileRequestsStayFast(): void
    {
        $pipeline = DetectionPipeline::createDefault();
        $form = static fn (string $part, int $fields, int $bytes): array => array_fill(0, $fields, substr(str_repeat($part, intdiv($bytes, strlen($part)) + 1), 0, $bytes));
        foreach ([
            'author'         => ['uri' => '/wp-comments-post.php', 'postData' => ['author' => str_repeat('a', 1_000_000), 'comment' => 'x']],
            'event handlers' => ['postData' => $form('ona=', 100, 32000)],
            'quotes'         => ['postData' => $form("'or", 900, 8000)],
            'image tags'     => ['postData' => $form('<img ', 8, 1_000_000)],
            'templates'      => ['postData' => $form('{{config', 8, 1_000_000)],
            'strings'        => ['uri' => '/xmlrpc.php', 'body' => str_repeat('<string> http://a', 400_000)],
            'admin-ajax'     => ['uri' => str_repeat('/wp-admin/admin-ajax.php?a&', 300)],
            'json'           => ['uri' => '/wp-json/batch/v1', 'body' => str_repeat('"requests":[', 600_000), 'headers' => ['Content-Type' => 'application/json']],
        ] as $case => $options) {
            $request = $this->createRequest($options + ['method' => 'POST', 'uri' => '/']);
            $start = microtime(true);
            $pipeline->analyze($request);
            $seconds = microtime(true) - $start;
            $this->t->assertTrue($seconds < 2, sprintf('%s: %.1f s', $case, $seconds));
        }
    }

    public function testAutodiscoverOfOutlookIsNoAttack(): void
    {
        $request = $this->createRequest([
            'uri' => '/autodiscover/autodiscover.xml', 'method' => 'POST',
            'headers' => ['User-Agent' => 'Microsoft Office/16.0 (Windows NT 10.0; Microsoft Outlook 16.0.17928; Pro)', 'Content-Type' => 'text/xml'],
            'body' => '<?xml version="1.0" encoding="utf-8"?><Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006"><Request><EMailAddress>a@example.com</EMailAddress></Request></Autodiscover>',
        ]);
        $this->t->assertEquals([], DetectionPipeline::createDefault()->analyze($request));
        foreach (['?Email=erika%40shop.example.net&Protocol=ActiveSync&RedirectCount=1', '/v1.0/erika@shop.example.net?Protocol=Autodiscoverv1'] as $question) {
            $request = $this->createRequest(['uri' => '/autodiscover/autodiscover.json' . $question]);
            $this->t->assertEquals([], DetectionPipeline::createDefault()->analyze($request), $question);
        }
        foreach (['?@evil.example.net/mapi/nspi', '', '?@evil.example.net/owa/&Email=autodiscover/autodiscover.json%3F@evil.example.net', '?a=b@evil.example.net/powershell/'] as $attack) {
            $request = $this->createRequest(['uri' => '/autodiscover/autodiscover.json' . $attack]);
            $this->t->assertTrue(DetectionPipeline::createDefault()->analyze($request) !== [], $attack);
        }
    }
}
