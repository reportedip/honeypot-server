<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Tests\Unit;

use ReportedIp\Honeypot\Core\Config;
use ReportedIp\Honeypot\Persistence\Cleanup;
use ReportedIp\Honeypot\Persistence\Database;
use ReportedIp\Honeypot\Persistence\PayloadCapture;
use ReportedIp\Honeypot\Tests\TestCase;

final class CleanupTest extends TestCase
{
    private string $dir;
    private Database $db;

    public function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/honeypot_cleanup_' . uniqid();
        mkdir($this->dir);
        $this->db = new Database($this->dir . '/honeypot.sqlite');
        $this->db->initialize();
    }

    public function tearDown(): void
    {
        unset($this->db);
        array_map('unlink', glob($this->dir . '/*') ?: []);
        @rmdir($this->dir);
    }

    public function testRetentionCoversCapturesAndHoneytokens(): void
    {
        foreach (['-100 days', '-1 day'] as $i => $age) {
            $this->db->query("INSERT INTO honeypot_captures (ip, capture_type, content_b64, timestamp) VALUES ('1.1.1.1', 'x', ?, datetime('now', ?))", [$i, $age]);
            $this->db->query("INSERT INTO honeypot_honeytokens (token, token_type, issued_to_ip, source_path, issued_at) VALUES (?, ?, '1.1.1.1', '/', datetime('now', ?))", [$i, $i, $age]);
        }
        // Issued long ago but used recently: still evidence
        $this->db->query("INSERT INTO honeypot_honeytokens (token, token_type, issued_to_ip, source_path, issued_at, triggered_at) VALUES ('t', 't', '1.1.1.1', '/', datetime('now', '-100 days'), datetime('now', '-1 day'))");

        $removed = $this->cleanup()->run(90);

        $this->t->assertEquals([1, 1], [$removed['captured payloads'], $removed['honeytokens']]);
        $this->t->assertEquals([1, 2], [$this->count('captures'), $this->count('honeytokens')]);

        // A honeytoken that is still in use does not keep the addresses of earlier users
        $id = (int) $this->db->query('SELECT MIN(id) FROM honeypot_honeytokens')->fetchColumn();
        $this->db->query("INSERT INTO honeypot_honeytoken_uses (token_id, ip, last_at) VALUES (?, '192.0.2.1', datetime('now', '-400 days')), (?, '192.0.2.2', datetime('now'))", [$id, $id]);
        (new Cleanup($this->db, new Config([])))->run(90);
        $this->t->assertEquals('192.0.2.2', $this->db->query('SELECT GROUP_CONCAT(ip) FROM honeypot_honeytoken_uses')->fetchColumn());
    }

    public function testReportsWaitingTooLongExpireWithoutAnApiKey(): void
    {
        $this->db->query("INSERT INTO honeypot_logs (ip, categories, comment, sent, timestamp) VALUES
            ('1.1.1.1', '16', 'a', 0, datetime('now', '-49 hours')),
            ('1.1.1.1', '16', 'b', 0, datetime('now', '-47 hours')),
            ('1.1.1.1', '16', 'c', 1, datetime('now', '-49 hours'))");

        $this->t->assertEquals(1, $this->cleanup()->run(90)['reports too old to send']);
        $this->t->assertEquals('6,0,1', $this->db->query('SELECT GROUP_CONCAT(sent) FROM (SELECT sent FROM honeypot_logs ORDER BY id)')->fetchColumn());
    }

    public function testApiErrorLogIsTrimmedToItsLastLines(): void
    {
        $file = $this->dir . '/api_errors.log';
        file_put_contents($file, str_repeat(str_repeat('a', 99) . "\n", 30000) . "last line\n");

        $this->t->assertEquals(1, $this->cleanup()->run(90)['log files trimmed']);
        $content = (string) file_get_contents($file);
        $this->t->assertTrue(strlen($content) <= 262144 && str_ends_with($content, "\nlast line\n"));
        $this->t->assertEquals(100, strpos($content, "\n") + 1, 'starts with a complete line');
    }

    public function testCaptureIsStoredOncePerContent(): void
    {
        $this->capture('1.1.1.1', 'same');
        $this->capture('1.1.1.1', 'same');
        $this->capture('2.2.2.2', 'same');
        $this->capture('2.2.2.2', 'other');

        $this->t->assertEquals(2, $this->count('captures'));
        $row = $this->db->query('SELECT * FROM honeypot_captures ORDER BY id LIMIT 1')->fetch();
        $this->t->assertEquals(['1.1.1.1', 4, 'same', 'x.bin'], [$row['ip'], (int) $row['size'], base64_decode($row['content_b64']), $row['filename']]);
    }

    public function testCapturesPerIpAndHourAreCapped(): void
    {
        for ($i = 0; $i < 30; $i++) {
            $this->capture('1.1.1.1', 'payload ' . $i);
        }
        $this->capture('2.2.2.2', 'payload of somebody else');
        $this->t->assertEquals(21, $this->count('captures'));

        $this->db->query("UPDATE honeypot_captures SET timestamp = datetime('now', '-2 hours')");
        $this->capture('1.1.1.1', 'an hour later');
        $this->t->assertEquals(22, $this->count('captures'));
    }

    public function testTotalSizeIsCappedAndCleanupDropsTheOldest(): void
    {
        // 350 rows of 256 KiB (only the size column counts) exceed 100 MiB
        for ($i = 0; $i < 350; $i++) {
            $this->db->insert('honeypot_captures', ['ip' => '3.3.3.' . $i % 250, 'capture_type' => 'x', 'size' => 262144]);
        }
        $this->capture('1.1.1.1', 'no room');
        $this->t->assertEquals(350, $this->count('captures'));

        $this->cleanup()->run(90);
        $left = $this->count('captures');
        $this->t->assertTrue($left > 200 && $left < 250, $left . ' left');
        $this->t->assertEquals(350, (int) $this->db->query('SELECT MAX(id) FROM honeypot_captures')->fetchColumn());

        $this->capture('1.1.1.1', 'room again');
        $this->t->assertEquals($left + 1, $this->count('captures'));
    }

    private function cleanup(): Cleanup
    {
        return new Cleanup($this->db, new Config(['db_path' => $this->dir . '/honeypot.sqlite']));
    }

    private function capture(string $ip, string $content): void
    {
        (new PayloadCapture($this->db))->store($this->createRequest(['ip' => $ip]), 'test', $content, 'x.bin');
    }

    private function count(string $table): int
    {
        return (int) $this->db->query('SELECT COUNT(*) FROM honeypot_' . $table)->fetchColumn();
    }
}
