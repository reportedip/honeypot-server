<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Tests\Unit;

use ReportedIp\Honeypot\Api\QueueRunner;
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

        $this->port = random_int(20000, 60000);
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
        $this->t->assertEquals(2, $this->count(Logger::STATUS_REJECTED));
        $this->t->assertTrue((new Whitelist($this->db))->isWhitelisted('66.249.65.1'));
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

    private function run(string $mode): ?array
    {
        return (new QueueRunner($this->db, new Config([
            'api_key' => str_repeat('a', 64),
            'api_url' => 'http://127.0.0.1:' . $this->port . '/report',
            'db_path' => $this->dir . '/honeypot.sqlite',
        ])))->run($mode, 30);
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
