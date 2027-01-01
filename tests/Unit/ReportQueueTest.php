<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Tests\Unit;

use ReportedIp\Honeypot\Api\QueueRunner;
use ReportedIp\Honeypot\Api\ReportClient;
use ReportedIp\Honeypot\Core\Config;
use ReportedIp\Honeypot\Persistence\Database;
use ReportedIp\Honeypot\Persistence\Logger;
use ReportedIp\Honeypot\Persistence\Whitelist;
use ReportedIp\Honeypot\Tests\TestCase;

/**
 * Runs the queue against a local fake API that answers as the test wishes.
 *
 * Parallel processes are covered by tests/e2e-queue-concurrency.php.
 */
final class ReportQueueTest extends TestCase
{
    private string $dir;
    private Database $db;
    /** @var resource */
    private $server;
    private int $port;

    public function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/honeypot_queue_' . uniqid();
        mkdir($this->dir);
        $this->db = new Database($this->dir . '/honeypot.sqlite');
        $this->db->initialize();

        file_put_contents($this->dir . '/api.php', <<<'PHP'
            <?php
            file_put_contents(__DIR__ . '/requests.log', json_encode($_POST) . "\n", FILE_APPEND);
            [$code, $body] = json_decode(file_get_contents(__DIR__ . '/answer.json'), true);
            http_response_code($code);
            echo $body;
            PHP);
        $this->answer(201);

        // Ask the system: Windows reserves whole port ranges
        $probe = stream_socket_server('tcp://127.0.0.1:0');
        $this->port = (int) substr(strrchr((string) stream_socket_get_name($probe, false), ':'), 1);
        fclose($probe);
        $null = ['file', PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null', 'w'];
        $this->server = proc_open(
            [PHP_BINARY, '-S', '127.0.0.1:' . $this->port, $this->dir . '/api.php'],
            [1 => $null, 2 => $null],
            $pipes
        );
        for ($i = 0; $i < 100 && !($fp = @fsockopen('127.0.0.1', $this->port)); $i++) {
            usleep(50000);
        }
        if ($fp) {
            fclose($fp);
        }
    }

    public function tearDown(): void
    {
        proc_terminate($this->server);
        proc_close($this->server);
        unset($this->db);
        array_map('unlink', glob($this->dir . '/*') ?: []);
        @rmdir($this->dir);
    }

    public function testAllRowsOfAnIpBecomeOneReport(): void
    {
        $this->queue('45.134.26.1', '18,31', 'Brute force: a');
        $this->queue('45.134.26.2', '15', '[Old] Old format');
        $this->queue('45.134.26.1', '16,18', 'SQL injection: b', 90);

        $result = $this->run('cron');

        $this->t->assertEquals(2, $result['sent']);
        $this->t->assertEquals(0, $result['remaining']);
        $this->t->assertEquals([0, 3], [$this->count(Logger::STATUS_PENDING), $this->count(Logger::STATUS_SENT)]);

        $requests = $this->requests();
        $this->t->assertCount(2, $requests);
        $this->t->assertEquals('16,18,31', $requests[0]['categories']);
        $this->t->assertEquals('SQL injection: b. Brute force: a. 2 requests: POST /wp-login.php.', $requests[0]['comment']);
        $this->t->assertEquals('Old format. Request: POST /wp-login.php.', $requests[1]['comment']);
    }

    public function testQueueLargerThanOneBatchIsDrained(): void
    {
        for ($i = 1; $i <= 25; $i++) {
            $this->queue('45.134.27.' . $i);
        }

        $this->t->assertEquals(25, $this->run('cron')['sent']);
        $this->t->assertEquals(0, $this->count(Logger::STATUS_PENDING));
    }

    public function testServerErrorKeepsTheBundleAndStopsTheRun(): void
    {
        $this->answer(503);
        $this->queue('45.134.26.1');
        $this->queue('45.134.26.1');
        $this->queue('45.134.26.2');

        $result = $this->run('cron');
        $this->t->assertEquals([0, 1], [$result['sent'], $result['failed']]);
        $this->t->assertEquals(3, $this->count(Logger::STATUS_PENDING));
        $this->t->assertEquals('1,1,0', $this->db->query('SELECT GROUP_CONCAT(failed_attempts) FROM (SELECT * FROM honeypot_logs ORDER BY id)')->fetchColumn());

        // The backoff survives on disk: the next process sends nothing
        $this->t->assertEquals(0, $this->run('cron')['failed']);
        $this->t->assertCount(1, $this->requests());
    }

    public function testUnexpectedAnswerIsNotRetriedInTheSameRun(): void
    {
        $this->answer(302);
        $this->queue('45.134.26.1');

        $this->t->assertEquals(1, $this->run('cron')['failed']);
        $this->t->assertEquals(1, $this->count(Logger::STATUS_PENDING));
        $this->t->assertCount(1, $this->requests());
    }

    public function testWhitelistVerdictClosesTheBundleAndIsMirrored(): void
    {
        $this->answer(400, '{"code":"ip_whitelisted","message":"IP is whitelisted"}');
        $this->queue('66.249.65.1');
        $this->queue('66.249.65.1');

        $result = $this->run('cron');
        $this->t->assertEquals([0, 2, 1], [$result['failed'], $result['skipped'], $result['whitelisted']]);
        $this->t->assertEquals(2, $this->count(Logger::STATUS_WHITELISTED));
        $this->t->assertTrue((new Whitelist($this->db))->isWhitelisted('66.249.65.1'));
    }

    public function testAnInvalidIpIsFinalButNotWhitelisted(): void
    {
        $this->answer(400, '{"code":"rest_invalid_param","message":"Invalid parameter(s): ip","data":{"params":{"ip":"x"}}}');
        $this->queue('45.134.26.1');

        $this->t->assertEquals([0, 1, 0], array_slice(array_values($this->run('cron')), 1, 3));
        $this->t->assertEquals(1, $this->count(Logger::STATUS_REJECTED));
        $this->t->assertFalse((new Whitelist($this->db))->isWhitelisted('45.134.26.1'));
    }

    /**
     * One hour, minute by minute: the API refuses the key, then accepts it.
     */
    public function testRefusedKeyLosesNothingAndSendsNothingTwice(): void
    {
        $this->answer(403, '{"code":"rest_forbidden","message":"Your <b>account</b> is suspended"}');
        $this->t->assertNull(ReportClient::getKeyProblem($this->config()));

        $pauses = [];
        for ($minute = 1; $minute <= 60; $minute++) {
            $this->queue('45.134.26.' . $minute);
            $this->queue('45.134.26.' . $minute, '15');
            if ($this->run('web')['failed'] > 0) {
                $pauses[] = $this->backoff()['current_backoff'];
            }
            $this->letTimePass(60);
        }

        $this->t->assertEquals([60, 120, 240, 480, 960, 1920], $pauses);
        $this->t->assertEquals(120, $this->count(Logger::STATUS_PENDING));
        $problem = ReportClient::getKeyProblem($this->config());
        $this->t->assertEquals([403, 'Your account is suspended'], [$problem['http_code'], $problem['message']]);
        $this->t->assertTrue(abs($problem['since'] - time()) < 60);

        $this->answer(201);
        $this->letTimePass(3600);
        @unlink($this->dir . '/requests.log');
        $this->t->assertEquals(60, $this->run('web')['sent']);
        $this->run('web');

        $ips = array_column($this->requests(), 'ip');
        $this->t->assertEquals([60, 60], [count($ips), count(array_unique($ips))]);
        $this->t->assertEquals([0, 120], [$this->count(Logger::STATUS_PENDING), $this->count(Logger::STATUS_SENT)]);
        $this->t->assertNull(ReportClient::getKeyProblem($this->config()));
        $this->t->assertEquals(0, $this->backoff()['current_backoff']);
    }

    public function testKeyBackoffStopsAtAnHourAndEndsWithANewKey(): void
    {
        $this->answer(401);
        $this->queue('45.134.26.1');
        file_put_contents($this->dir . '/report_backoff.json', '{"backoff_until":0,"current_backoff":3000}'); // old format
        $this->run('cron');
        $this->t->assertEquals(3600, $this->backoff()['current_backoff']);
        $this->t->assertEquals('HTTP 401', ReportClient::getKeyProblem($this->config())['message']);

        $this->answer(201);
        $newKey = $this->config(['api_key' => str_repeat('b', 64)]);
        $this->t->assertNull(ReportClient::getKeyProblem($newKey));
        $this->t->assertEquals(1, (new QueueRunner($this->db, $newKey))->run('cron', 30)['sent']);
    }

    public function testOtherTemporaryAnswersKeepTheRowsAndBlameNoKey(): void
    {
        $this->queue('45.134.26.1');
        foreach ([404, 301, 418, 400] as $code) {
            $this->answer($code);
            $this->t->assertEquals(1, $this->run('cron')['failed'], (string) $code);
            $this->t->assertTrue($this->backoff()['backoff_until'] > time(), (string) $code);
            $this->letTimePass(300);
        }
        $this->t->assertEquals(1, $this->count(Logger::STATUS_PENDING));
        $this->t->assertNull(ReportClient::getKeyProblem($this->config()));
    }

    public function testFailingIpsDoNotBlockFreshOnes(): void
    {
        for ($i = 1; $i <= 12; $i++) {
            $this->queue('45.134.27.' . $i);
        }
        $this->db->query('UPDATE honeypot_logs SET failed_attempts = id');
        $this->queue('45.134.28.1');

        $this->run('cron');
        $this->t->assertEquals(['45.134.28.1', '45.134.27.1'], array_slice(array_column($this->requests(), 'ip'), 0, 2));
    }

    public function testWorstAttacksFirstButOldOnesGetTheirTurn(): void
    {
        $this->queue('45.134.26.1', severity: 40);
        $this->queue('45.134.26.2', severity: 100);
        $this->queue('45.134.26.3', severity: 30);
        $this->db->query("UPDATE honeypot_logs SET timestamp = datetime('now', '-40 hours') WHERE ip = '45.134.26.3'");

        $this->run('cron');
        $this->t->assertEquals(['45.134.26.3', '45.134.26.2', '45.134.26.1'], array_column($this->requests(), 'ip'));
    }

    public function testOneIpv6NetworkCannotFillARun(): void
    {
        for ($i = 1; $i <= 40; $i++) {
            $this->queue(sprintf('2a01:4f8:1:2::%x', $i), severity: 100);
        }
        $this->queue('2a01:4f8:1:3::1', severity: 10);
        $this->queue('45.134.26.1', severity: 10);

        $this->t->assertEquals(7, $this->run('cron')['sent']);
        $this->t->assertEquals(35, $this->count(Logger::STATUS_PENDING));
        $this->t->assertEquals(5, $this->run('cron')['sent'], 'the next run goes on');
    }

    public function testQueuedProxyAddressesAreDroppedAndTheOwnHostStaysHidden(): void
    {
        $this->queue('172.68.1.1');
        foreach (['45.134.26.1', '45.134.26.2', '45.134.26.3'] as $ip) {
            $this->queue($ip);
        }
        $this->db->query("UPDATE honeypot_logs SET host = 'honeypot-site.test'");
        $this->queue('45.134.26.4', comment: 'Probe: /honeypot-site.test/');
        $this->db->query("UPDATE honeypot_logs SET host = 'forged.example' WHERE ip = '45.134.26.4'");

        $this->run('cron');
        $this->t->assertEquals([4, 1], [$this->count(Logger::STATUS_SENT), $this->count(Logger::STATUS_NOT_PUBLIC)]);
        $this->t->assertNotContains('honeypot-site', implode(' ', array_column($this->requests(), 'comment')));
    }

    public function testOldRowsExpireInsteadOfBeingSent(): void
    {
        $this->queue('45.134.26.1');
        $this->queue('45.134.26.2');
        $this->db->query("UPDATE honeypot_logs SET timestamp = datetime('now', '-49 hours')");
        $this->queue('45.134.26.2', '15');

        $result = $this->run('cron');
        $this->t->assertEquals([1, 2], [$result['sent'], $result['skipped']]);
        $this->t->assertEquals(2, $this->count(Logger::STATUS_EXPIRED));
        $this->t->assertEquals('15', $this->requests()[0]['categories']);
    }

    public function testASlowApiGetsItsTimeUnlessAVisitorWaits(): void
    {
        file_put_contents($this->dir . '/api.php', '<?php sleep(9); http_response_code(201);');
        $this->queue('45.134.26.1');

        $start = microtime(true);
        $this->t->assertEquals(1, $this->run('web', true)['failed']);
        $seconds = microtime(true) - $start;
        $this->t->assertTrue($seconds > 7 && $seconds < 11, $seconds . ' s');
        $this->t->assertEquals(1, $this->count(Logger::STATUS_PENDING));

        $this->letTimePass(600);
        $this->t->assertEquals(1, $this->run('web')['sent']);
    }

    public function testQueuedPrivateAddressesAreDroppedLocally(): void
    {
        foreach (['10.0.0.5', '127.0.0.1', '169.254.1.1', '192.0.2.7', '::1', 'fd00::1', '0.0.0.0'] as $ip) {
            $this->queue($ip);
        }
        $this->queue('::ffff:45.134.26.9');

        $result = $this->run('cron');
        $this->t->assertEquals([1, 7], [$result['sent'], $result['skipped']]);
        $this->t->assertEquals(7, $this->count(Logger::STATUS_NOT_PUBLIC));
        $this->t->assertEquals('45.134.26.9', $this->requests()[0]['ip']);
    }

    public function testRunDoesNothingWhileAnotherProcessHoldsTheLock(): void
    {
        $this->queue('45.134.26.1');
        $lock = fopen($this->dir . '/queue.lock', 'c');
        flock($lock, LOCK_EX);
        $this->t->assertNull($this->run('web'));
        $this->t->assertCount(0, $this->requests());

        fclose($lock);
        $this->t->assertEquals(1, $this->run('web')['sent']);
    }

    public function testStatusIsSavedWithAnEmptyQueueAndTotalsAddUp(): void
    {
        file_put_contents($this->dir . '/cron_status.json', '{"total_sent":5,"history":[{"time":"x","sent":5,"failed":0}]}');
        $this->run('cron');
        $this->queue('45.134.26.1');
        $this->run('cron');

        $status = json_decode((string) file_get_contents($this->dir . '/cron_status.json'), true);
        $this->t->assertEquals([6, 2, 3], [$status['total_sent'], $status['runs_count'], count($status['history'])]);
        $this->t->assertEquals('cron', $status['queue_mode']);
    }

    private function run(string $mode, bool $visitorWaits = false): ?array
    {
        return (new QueueRunner($this->db, $this->config()))->run($mode, 30, $visitorWaits);
    }

    /**
     * @param array<string, mixed> $overrides
     */
    private function config(array $overrides = []): Config
    {
        return new Config($overrides + [
            'api_key' => str_repeat('a', 64),
            'api_url' => 'http://127.0.0.1:' . $this->port . '/report',
            'db_path' => $this->dir . '/honeypot.sqlite',
            'report_rate_limit' => 1000,
        ]);
    }

    /**
     * @return array<string, mixed>
     */
    private function backoff(): array
    {
        return json_decode((string) file_get_contents($this->dir . '/report_backoff.json'), true);
    }

    private function letTimePass(int $seconds): void
    {
        $state = $this->backoff();
        $state['backoff_until'] -= $seconds;
        file_put_contents($this->dir . '/report_backoff.json', json_encode($state));
    }

    private function answer(int $code, string $body = '{}'): void
    {
        file_put_contents($this->dir . '/answer.json', json_encode([$code, $body]));
    }

    /**
     * @return array<int, array<string, string>>
     */
    private function requests(): array
    {
        $lines = @file($this->dir . '/requests.log') ?: [];

        return array_map(static fn (string $line): array => json_decode($line, true), $lines);
    }

    private function queue(string $ip, string $categories = '18,31', string $comment = 'queued', int $severity = 0): void
    {
        $this->db->insert('honeypot_logs', [
            'ip'             => $ip,
            'categories'     => $categories,
            'comment'        => $comment,
            'severity'       => $severity,
            'request_uri'    => '/wp-login.php?x=1',
            'request_method' => 'POST',
        ]);
    }

    private function count(int $status): int
    {
        return (int) $this->db->query('SELECT COUNT(*) FROM honeypot_logs WHERE sent = ?', [$status])->fetchColumn();
    }
}
