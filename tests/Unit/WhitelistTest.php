<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Tests\Unit;

use ReportedIp\Honeypot\Persistence\Database;
use ReportedIp\Honeypot\Persistence\Whitelist;
use ReportedIp\Honeypot\Tests\TestCase;

final class WhitelistTest extends TestCase
{
    private string $dbPath;
    private Database $db;
    private Whitelist $whitelist;

    public function setUp(): void
    {
        $this->dbPath = sys_get_temp_dir() . '/honeypot_wl_test_' . uniqid() . '.sqlite';
        $this->db = new Database($this->dbPath);
        $this->db->initialize();
        $this->whitelist = new Whitelist($this->db);
    }

    public function tearDown(): void
    {
        @unlink($this->dbPath);
    }

    public function testAddAndIsWhitelisted(): void
    {
        $this->whitelist->add('10.0.0.1', 'Test IP');
        $this->t->assertTrue($this->whitelist->isWhitelisted('10.0.0.1'));
    }

    public function testIsWhitelistedReturnsFalseForUnknown(): void
    {
        $this->t->assertFalse($this->whitelist->isWhitelisted('99.99.99.99'));
    }

    public function testRemove(): void
    {
        $this->whitelist->add('10.0.0.2', 'To remove');
        $this->t->assertTrue($this->whitelist->isWhitelisted('10.0.0.2'));

        $this->whitelist->remove('10.0.0.2');
        $this->t->assertFalse($this->whitelist->isWhitelisted('10.0.0.2'));
    }

    public function testAddReactivatesRemovedEntry(): void
    {
        $this->whitelist->add('10.0.0.3', 'First add');
        $this->whitelist->remove('10.0.0.3');
        $this->t->assertFalse($this->whitelist->isWhitelisted('10.0.0.3'));

        $this->whitelist->add('10.0.0.3', 'Re-added');
        $this->t->assertTrue($this->whitelist->isWhitelisted('10.0.0.3'));
    }

    public function testCidrWhitelisting(): void
    {
        $this->whitelist->add('192.168.1.0/24', 'Local network');
        $this->t->assertTrue($this->whitelist->isWhitelisted('192.168.1.50'));
        $this->t->assertTrue($this->whitelist->isWhitelisted('192.168.1.254'));
        $this->t->assertFalse($this->whitelist->isWhitelisted('192.168.2.1'));
    }

    public function testGetAll(): void
    {
        $this->whitelist->add('10.0.0.10', 'Entry 1');
        $this->whitelist->add('10.0.0.11', 'Entry 2');
        $all = $this->whitelist->getAll();
        $this->t->assertGreaterThanOrEqual(2, count($all));
    }

    public function testIsActive(): void
    {
        $this->whitelist->add('10.0.0.20', 'Active test');
        $this->t->assertTrue($this->whitelist->isActive('10.0.0.20'));

        $this->whitelist->remove('10.0.0.20');
        $this->t->assertFalse($this->whitelist->isActive('10.0.0.20'));
    }

    public function testEverySpellingOfAnAddressIsTheSameAddress(): void
    {
        $this->whitelist->add('2A01:4F8:0:1::0042');
        $this->t->assertTrue($this->whitelist->isWhitelisted('2a01:4f8:0:1::42'));
        $this->t->assertTrue($this->whitelist->isActive('2a01:4f8:0:1:0:0:0:42'));
        $this->whitelist->add('2a01:4f8:0:1::42', 'same');
        $this->t->assertCount(1, $this->whitelist->getAll());
        $this->t->assertTrue($this->whitelist->remove('2a01:04f8:0:1::42'));
        $this->t->assertFalse($this->whitelist->isWhitelisted('2a01:4f8:0:1::42'));

        $this->whitelist->add('::ffff:192.0.2.7');
        $this->t->assertTrue($this->whitelist->isWhitelisted('192.0.2.7'));
    }

    public function testEntriesOfOlderVersionsWorkInTheirSpelling(): void
    {
        foreach (['2A01:4F8::0042', '2A01:4F8:1::/48', 'foo/bar'] as $stored) {
            $this->db->insert('honeypot_whitelist', ['ip_address' => $stored]);
        }
        $this->t->assertTrue($this->whitelist->isWhitelisted('2a01:4f8::42'));
        $this->t->assertTrue($this->whitelist->isWhitelisted('2a01:4f8:1::9'));
        $this->t->assertTrue($this->whitelist->remove('2A01:4F8::0042'), 'the panel sends the stored spelling');
        $this->t->assertTrue($this->whitelist->remove('2a01:4f8:1::/48'));
        $this->t->assertTrue($this->whitelist->remove('foo/bar'), 'invalid entries can be removed');
        $this->t->assertFalse($this->whitelist->isWhitelisted('2a01:4f8::42'));
        $this->t->assertFalse($this->whitelist->remove('9.9.9.9'));
    }

    public function testIsActiveReturnsFalseForUnknownIp(): void
    {
        $this->t->assertFalse($this->whitelist->isActive('255.255.255.255'));
    }
}
