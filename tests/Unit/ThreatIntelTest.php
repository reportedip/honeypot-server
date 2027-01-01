<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Tests\Unit;

use ReportedIp\Honeypot\Admin\ThreatIntel;
use ReportedIp\Honeypot\Detection\Honeytoken;
use ReportedIp\Honeypot\Persistence\Database;
use ReportedIp\Honeypot\Persistence\Whitelist;
use ReportedIp\Honeypot\Tests\TestCase;

final class ThreatIntelTest extends TestCase
{
    private string $dbPath;
    private Database $db;
    private ThreatIntel $intel;

    public function setUp(): void
    {
        $this->dbPath = sys_get_temp_dir() . '/honeypot_intel_test_' . uniqid() . '.sqlite';
        $this->db = new Database($this->dbPath);
        $this->db->initialize();
        $this->intel = new ThreatIntel($this->db);
    }

    public function tearDown(): void
    {
        @unlink($this->dbPath);
    }

    public function testSummaryCounts(): void
    {
        $this->db->insert('honeypot_honeytokens', [
            'token' => 'HPt1111111111111111', 'token_type' => 'db_password',
            'issued_to_ip' => '1.1.1.1', 'source_path' => '/.env',
        ]);
        $this->db->insert('honeypot_honeytokens', [
            'token' => 'HPt2222222222222222', 'token_type' => 'aws_secret',
            'issued_to_ip' => '1.1.1.1', 'source_path' => '/.env', 'triggered' => 1,
        ]);
        $this->db->insert('honeypot_captures', [
            'ip' => '2.2.2.2', 'capture_type' => 'webshell_post',
            'content_b64' => base64_encode('id;uname -a'), 'size' => 11,
        ]);

        $summary = $this->intel->getSummary();
        $this->t->assertEquals(2, $summary['tokens_issued']);
        $this->t->assertEquals(1, $summary['tokens_triggered']);
        $this->t->assertEquals(1, $summary['captures']);
        $this->t->assertEquals(11, $summary['capture_bytes']);
    }

    public function testHoneytokensTriggeredFirst(): void
    {
        $this->db->insert('honeypot_honeytokens', [
            'token' => 'HPtaaaaaaaaaaaaaaaa', 'token_type' => 'db_password',
            'issued_to_ip' => '1.1.1.1', 'source_path' => '/.env',
        ]);
        $this->db->insert('honeypot_honeytokens', [
            'token' => 'HPtbbbbbbbbbbbbbbbb', 'token_type' => 'aws_secret',
            'issued_to_ip' => '1.1.1.1', 'source_path' => '/.env',
            'triggered' => 1, 'triggered_by_ip' => '9.9.9.9',
        ]);

        $result = $this->intel->getHoneytokens(1);
        $this->t->assertEquals(2, $result['total']);
        $this->t->assertEquals(1, (int) $result['rows'][0]['triggered']);
    }

    public function testAddressesWithACommonHoneytokenFormOneGroup(): void
    {
        $tokens = new Honeytoken($this->db);
        $first = $tokens->issue('db_password', '192.0.2.1', '/.env');
        $second = $tokens->issue('site_login', '192.0.2.2', '/adminer.php');
        $tokens->detectReuse($first, '192.0.2.2');
        $tokens->detectReuse($first, '192.0.2.3');
        $tokens->detectReuse($first, '192.0.2.3');
        $tokens->detectReuse($second, '192.0.2.4');
        // Somebody who tries the password himself is no group
        $tokens->detectReuse($tokens->issue('db_password', '198.51.100.1', '/.env'), '198.51.100.1');
        // Used before the list of uses existed
        $this->db->insert('honeypot_honeytokens', [
            'token' => 'HPtbbbbbbbbbbbbbbbb', 'token_type' => 'db_password', 'issued_to_ip' => '203.0.113.1', 'source_path' => '/.env',
            'triggered' => 1, 'triggered_by_ip' => '203.0.113.2', 'triggered_at' => '2026-12-09 10:00:00', 'trigger_count' => 3,
        ]);

        $groups = $this->intel->getGroups();
        $this->t->assertEquals(2, $groups['total']);
        ['readers' => $readers, 'users' => $users] = $groups['rows'][0];
        sort($readers);
        sort($users);
        $this->t->assertEquals([['192.0.2.1', '192.0.2.2'], ['192.0.2.2', '192.0.2.3', '192.0.2.4']], [$readers, $users]);
        $this->t->assertEquals([2, 4], [$groups['rows'][0]['tokens'], $groups['rows'][0]['uses']]);
        $this->t->assertEquals([['203.0.113.1'], ['203.0.113.2'], 3], [$groups['rows'][1]['readers'], $groups['rows'][1]['users'], $groups['rows'][1]['uses']]);

        // The user from before the update stays when another one follows
        $tokens->detectReuse('HPtbbbbbbbbbbbbbbbb', '203.0.113.3');
        $group = array_values(array_filter($this->intel->getGroups()['rows'], static fn (array $row): bool => $row['readers'] === ['203.0.113.1']))[0];
        sort($group['users']);
        $this->t->assertEquals([['203.0.113.2', '203.0.113.3'], 4], [$group['users'], $group['uses']]);

        // A scanner of our own links nobody
        (new Whitelist($this->db))->add('203.0.113.1');
        $this->t->assertEquals(1, $this->intel->getGroups()['total']);
    }

    public function testGetCaptureDecodesContent(): void
    {
        $id = $this->db->insert('honeypot_captures', [
            'ip' => '2.2.2.2', 'capture_type' => 'admin_upload',
            'filename' => 'evil.zip', 'content_b64' => base64_encode('PK\x03\x04payload'), 'size' => 12,
        ]);

        $capture = $this->intel->getCapture($id);
        $this->t->assertNotNull($capture);
        $this->t->assertEquals('PK\x03\x04payload', $capture['content']);
    }

    public function testGetCaptureReturnsNullForMissing(): void
    {
        $this->t->assertNull($this->intel->getCapture(99999));
    }

    public function testCaptureListOmitsBlob(): void
    {
        $this->db->insert('honeypot_captures', [
            'ip' => '2.2.2.2', 'capture_type' => 'webshell_post',
            'content_b64' => base64_encode('secret-payload'), 'size' => 14,
        ]);
        $result = $this->intel->getCaptures(1);
        $this->t->assertEquals(1, $result['total']);
        $this->t->assertFalse(isset($result['rows'][0]['content_b64']));
    }
}
