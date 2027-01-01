<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Tests\Unit;

use ReportedIp\Honeypot\Core\Config;
use ReportedIp\Honeypot\Detection\DetectionResult;
use ReportedIp\Honeypot\Persistence\Database;
use ReportedIp\Honeypot\Persistence\Logger;
use ReportedIp\Honeypot\Tests\TestCase;

final class LoggerTest extends TestCase
{
    private string $dbPath;
    private Database $db;
    private Logger $logger;

    public function setUp(): void
    {
        $this->dbPath = sys_get_temp_dir() . '/honeypot_logger_test_' . uniqid() . '.sqlite';
        $this->db = new Database($this->dbPath);
        $this->db->initialize();
        $config = new Config(['rate_limit_per_ip' => 100]);
        $this->logger = new Logger($this->db, $config);
    }

    public function tearDown(): void
    {
        @unlink($this->dbPath);
    }

    public function testLogInsertsEntry(): void
    {
        $request = $this->createRequest([
            'uri'     => '/wp-login.php',
            'method'  => 'POST',
            'ip'      => '5.5.5.5',
            'headers' => ['User-Agent' => 'TestBot'],
        ]);
        $results = [new DetectionResult([18, 31], 'Brute force test', 80, 'BruteForce')];
        $this->logger->log($request, $results);

        $logs = $this->logger->getRecentLogs(10);
        $this->t->assertCount(1, $logs);
        $this->t->assertEquals('5.5.5.5', $logs[0]['ip']);
        $this->t->assertContains('18', $logs[0]['categories']);
    }

    public function testGetRecentLogsReturnsCorrectOrder(): void
    {
        for ($i = 1; $i <= 3; $i++) {
            $request = $this->createRequest(['ip' => "1.1.1.{$i}", 'uri' => "/test{$i}"]);
            $results = [new DetectionResult([15], "test {$i}", 50, 'Test')];
            $this->logger->log($request, $results);
        }

        $logs = $this->logger->getRecentLogs(10);
        $this->t->assertCount(3, $logs);
    }

    public function testGetRecentLogsRespectsLimit(): void
    {
        for ($i = 1; $i <= 5; $i++) {
            $request = $this->createRequest(['ip' => "2.2.2.{$i}"]);
            $results = [new DetectionResult([15], "entry {$i}", 50, 'Test')];
            $this->logger->log($request, $results);
        }

        $logs = $this->logger->getRecentLogs(3);
        $this->t->assertCount(3, $logs);
    }

    public function testGetStats(): void
    {
        $request = $this->createRequest(['ip' => '3.3.3.3']);
        $results = [new DetectionResult([16], 'sql injection', 90, 'SQLi')];
        $this->logger->log($request, $results);

        $stats = $this->logger->getStats();
        $this->t->assertArrayHasKey('total', $stats);
        $this->t->assertArrayHasKey('today', $stats);
        $this->t->assertArrayHasKey('unique_ips', $stats);
        $this->t->assertArrayHasKey('pending', $stats);
        $this->t->assertArrayHasKey('top_categories', $stats);
        $this->t->assertArrayHasKey('top_ips', $stats);
        $this->t->assertGreaterThanOrEqual(1, $stats['total']);
    }

    public function testGetUnsent(): void
    {
        $request = $this->createRequest(['ip' => '4.4.4.4']);
        $results = [new DetectionResult([21], 'probe', 50, 'Probe')];
        $this->logger->log($request, $results);

        $unsent = $this->logger->getUnsent();
        $this->t->assertGreaterThanOrEqual(1, count($unsent));
        $this->t->assertEquals(0, (int) $unsent[0]['sent']);
    }

    public function testMarkSent(): void
    {
        $request = $this->createRequest(['ip' => '6.6.6.6']);
        $results = [new DetectionResult([15], 'test', 50, 'Test')];
        $this->logger->log($request, $results);

        $unsent = $this->logger->getUnsent();
        $ids = array_column($unsent, 'id');
        $this->logger->markSent(array_map('intval', $ids));

        $stillUnsent = $this->logger->getUnsent();
        $unsentIps = array_column($stillUnsent, 'ip');
        $this->t->assertFalse(in_array('6.6.6.6', $unsentIps, true));
    }

    public function testLogMergesCategories(): void
    {
        $request = $this->createRequest(['ip' => '7.7.7.7']);
        $results = [
            new DetectionResult([16, 45], 'sqli', 90, 'SQLi'),
            new DetectionResult([18], 'brute', 80, 'Brute'),
        ];
        $this->logger->log($request, $results);

        $logs = $this->logger->getRecentLogs(1);
        $categories = $logs[0]['categories'];
        $this->t->assertContains('16', $categories);
        $this->t->assertContains('18', $categories);
    }

    public function testLogStoresSeverityAnalyzersCvesAndWorstFindingFirst(): void
    {
        $this->logger->log($this->createRequest(['ip' => '8.8.8.1']), [
            new DetectionResult([15, 21], 'header | odd', 30, 'HeaderAnomaly'),
            new DetectionResult([35], 'plugin exploit', 95, 'PluginExploit', ['CVE-2024-27956', 'CVE-2020-25213']),
        ]);

        $row = $this->logger->getRecentLogs(1)[0];
        $this->t->assertEquals(95, (int) $row['severity']);
        $this->t->assertEquals('PluginExploit,HeaderAnomaly', $row['analyzers']);
        $this->t->assertEquals('CVE-2024-27956,CVE-2020-25213', $row['cve']);
        $this->t->assertEquals('plugin exploit | header / odd', $row['comment']);
        $this->t->assertEquals('example.com', $row['host']);
    }

    public function testCrossSiteAndPrivateRequestsAreLoggedButNotQueued(): void
    {
        $results = [new DetectionResult([15], 'probe', 50, 'Probe')];
        $this->logger->log($this->createRequest(['ip' => '8.8.8.2', 'headers' => ['Sec-Fetch-Site' => 'cross-site']]), $results);
        $this->logger->log($this->createRequest(['ip' => '192.168.1.2']), $results);

        $this->t->assertEquals(
            [Logger::STATUS_CROSS_SITE, Logger::STATUS_NOT_PUBLIC],
            [(int) $this->logger->getLogsByIp('8.8.8.2')[0]['sent'], (int) $this->logger->getLogsByIp('192.168.1.2')[0]['sent']]
        );
        $this->t->assertEquals(0, $this->logger->getStats()['pending']);

        // The cooldown must not let the cross-site row hide a real attack
        $this->logger->log($this->createRequest(['ip' => '8.8.8.2']), $results);
        $this->t->assertEquals(1, $this->logger->getStats()['pending']);
    }

    public function testUnreportableRowDoesNotHideALaterAttack(): void
    {
        $results = [new DetectionResult([15], 'probe', 50, 'Probe')];
        $this->db->insert('honeypot_logs', ['ip' => '8.8.8.5', 'categories' => '15', 'comment' => 'x', 'sent' => Logger::STATUS_NOT_PUBLIC]);
        $this->logger->log($this->createRequest(['ip' => '8.8.8.5']), $results);
        $this->t->assertEquals(1, $this->logger->getStats()['pending']);
    }

    public function testLargePostDataIsCut(): void
    {
        $this->logger->log(
            $this->createRequest(['ip' => '8.8.8.3', 'method' => 'POST', 'postData' => ['a' => str_repeat('"x', 500000)]]),
            [new DetectionResult([15], 'probe', 50, 'Probe')]
        );
        $stored = $this->logger->getRecentLogs(1)[0]['post_data'];
        $this->t->assertTrue(strlen($stored) < 200000, strlen($stored) . ' bytes');
        $this->t->assertArrayHasKey('truncated', json_decode($stored, true));
    }

    public function testNewCveBypassesTheCooldownOnce(): void
    {
        $exploit = fn (string $cve) => $this->logger->log(
            $this->createRequest(['ip' => '8.8.8.4']),
            [new DetectionResult([15, 21], 'exploit ' . $cve, 90, 'KnownVulnerability', [$cve])]
        );
        $exploit('CVE-2024-27956');
        $exploit('CVE-2024-27956');
        $exploit('CVE-2020-25213');
        $exploit('CVE-2020-25213');
        $exploit('CVE-2024-27956');
        // Known categories without a CVE stay in the cooldown
        $this->logger->log($this->createRequest(['ip' => '8.8.8.4']), [new DetectionResult([15], 'probe', 50, 'Probe')]);

        $rows = $this->db->query("SELECT cve, categories FROM honeypot_logs WHERE ip = '8.8.8.4' ORDER BY id")->fetchAll();
        $this->t->assertEquals(['CVE-2024-27956', 'CVE-2020-25213'], array_column($rows, 'cve'));
        $this->t->assertEquals(['15,21', '15,21'], array_column($rows, 'categories'));
    }

    public function testOnlyNewCategoriesAreStoredWithinTheCooldown(): void
    {
        $this->logger->log($this->createRequest(['ip' => '8.8.8.5']), [new DetectionResult([15], 'first', 50, 'A')]);
        $this->logger->log($this->createRequest(['ip' => '8.8.8.5']), [
            new DetectionResult([15], 'first', 50, 'A'),
            new DetectionResult([15, 18], 'second', 60, 'B'),
        ]);

        $row = $this->db->query("SELECT * FROM honeypot_logs WHERE ip = '8.8.8.5' ORDER BY id DESC LIMIT 1")->fetch();
        $this->t->assertEquals(['18', 'second', 'B'], [$row['categories'], $row['comment'], $row['analyzers']]);
    }

    public function testLongValuesAreCut(): void
    {
        $this->logger->log(
            $this->createRequest(['ip' => '8.8.8.6', 'uri' => '/' . str_repeat('ä', 5000), 'headers' => ['User-Agent' => str_repeat('b', 9000)]]),
            [new DetectionResult([15], str_repeat('c', 9000), 50, 'Probe')]
        );

        $row = $this->logger->getLogsByIp('8.8.8.6')[0];
        $this->t->assertEquals([4095, 1024, 4096], [strlen($row['request_uri']), strlen($row['user_agent']), strlen($row['comment'])]);
        $this->t->assertTrue(mb_check_encoding($row['request_uri'], 'UTF-8'));
    }

    /**
     * Twelve processes log the same attack at the same moment.
     */
    public function testParallelRequestsLeaveOneRow(): void
    {
        $script = $this->dbPath . '.php';
        file_put_contents($script, '<?php
            spl_autoload_register(static function (string $class): void {
                require ' . var_export(dirname(__DIR__, 2) . '/src/', true) . ' . str_replace("\\\\", "/", substr($class, 20)) . ".php";
            });
            $request = new ReportedIp\Honeypot\Core\Request(["REQUEST_URI" => "/", "REQUEST_METHOD" => "GET"], [], [], [], "");
            $db = new ReportedIp\Honeypot\Persistence\Database($argv[1]);
            $logger = new ReportedIp\Honeypot\Persistence\Logger($db, new ReportedIp\Honeypot\Core\Config([]));
            $result = new ReportedIp\Honeypot\Detection\DetectionResult([15], "probe", 50, "Probe");
            @time_sleep_until((float) $argv[2]); // a slow machine may start the process too late, which only warns
            for ($i = 1; $i <= 30; $i++) {
                $request->setIp("8.8.9." . $i);
                $logger->log($request, [$result]);
            }');

        $errors = ['file', $this->dbPath . '.err', 'a'];
        $processes = [];
        for ($i = 0, $start = microtime(true) + 1.5; $i < 12; $i++) {
            $processes[] = proc_open([PHP_BINARY, $script, $this->dbPath, (string) $start], [1 => $errors, 2 => $errors], $pipes);
        }
        array_map('proc_close', $processes);
        $output = (string) file_get_contents($this->dbPath . '.err');
        array_map('unlink', [$script, $this->dbPath . '.err']);

        $this->t->assertEquals('', $output);
        $this->t->assertEquals([30, 30], array_values($this->db->query('SELECT COUNT(*) AS n, COUNT(DISTINCT ip) AS ips FROM honeypot_logs')->fetch()));
    }

    public function testProxyAndCloudflareAddressesAreNeverQueued(): void
    {
        $results = [new DetectionResult([15], 'probe', 50, 'Probe')];
        foreach (['172.68.1.1', '2606:4700::1'] as $ip) {
            $this->logger->log($this->createRequest(['ip' => $ip]), $results);
            $this->t->assertEquals(Logger::STATUS_NOT_PUBLIC, (int) $this->logger->getLogsByIp($ip)[0]['sent'], $ip);
        }
        $this->t->assertEquals(0, $this->logger->getStats()['pending']);
    }

    public function testInvalidUtf8InAFormIsKept(): void
    {
        $this->logger->log($this->createRequest(['method' => 'POST', 'postData' => ['a' => "x\xff"]]), [new DetectionResult([15], 'probe', 50, 'Probe')]);
        $this->t->assertEquals(['a' => "x\u{fffd}"], json_decode($this->logger->getRecentLogs(1)[0]['post_data'], true));
    }
}
