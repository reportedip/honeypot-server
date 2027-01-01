<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Tests\Unit;

use ReportedIp\Honeypot\Admin\AdminAuth;
use ReportedIp\Honeypot\Core\Config;
use ReportedIp\Honeypot\Persistence\Database;
use ReportedIp\Honeypot\Persistence\Whitelist;
use ReportedIp\Honeypot\Tests\TestCase;

final class AdminAuthTest extends TestCase
{
    private string $dir;
    private AdminAuth $auth;

    public function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/honeypot_auth_test_' . uniqid();
        mkdir($this->dir);
        $this->auth = new AdminAuth($this->config());
    }

    public function tearDown(): void
    {
        array_map('unlink', glob($this->dir . '/*') ?: []);
        rmdir($this->dir);
    }

    private function config(): Config
    {
        // Lowest cost: the tests only need wrong passwords.
        return new Config([
            'admin_password_hash' => password_hash('right', PASSWORD_BCRYPT, ['cost' => 4]),
            'db_path'             => $this->dir . '/honeypot.sqlite',
        ]);
    }

    /** @param array<string, array{count: int, last: int}> $attempts */
    private function store(array $attempts): void
    {
        file_put_contents($this->dir . '/login_attempts.json', json_encode($attempts));
    }

    public function testIpv6AddressesOfOneNetworkShareTheLimit(): void
    {
        $this->store(['2001:db8:1:2::/64' => ['count' => 4, 'last' => time()]]);
        $this->t->assertEquals(0, $this->auth->getLockoutRemaining('2001:db8:1:2::77'));

        $this->t->assertFalse($this->auth->login('wrong', $this->createRequest(['ip' => '2001:db8:1:2:aaaa::1'])));

        $this->t->assertTrue($this->auth->getLockoutRemaining('2001:db8:1:2::99') > 0);
        $this->t->assertEquals(0, $this->auth->getLockoutRemaining('2001:db8:1:3::1'));
        $this->t->assertFalse($this->auth->login('right', $this->createRequest(['ip' => '2001:db8:1:2::5'])), 'locked even with the right password');
    }

    public function testManyNetworksTogetherReachTheGlobalLimit(): void
    {
        $this->store(['*' => ['count' => 99, 'last' => time()]]);
        $this->auth->login('wrong', $this->createRequest(['ip' => '198.51.100.1']));

        $this->t->assertTrue($this->auth->getLockoutRemaining('203.0.113.200') > 0);
    }

    public function testStrangersCannotLockOutAWhitelistedAddress(): void
    {
        $db = new Database($this->dir . '/honeypot.sqlite');
        $db->initialize();
        $whitelist = new Whitelist($db);
        $whitelist->add('203.0.113.200');
        $auth = new AdminAuth($this->config(), $whitelist);

        $this->store(['*' => ['count' => 100, 'last' => time()]]);
        $this->t->assertEquals(0, $auth->getLockoutRemaining('203.0.113.200'));
        $this->t->assertTrue($auth->getLockoutRemaining('203.0.113.201') > 0);

        $this->store(['203.0.113.200' => ['count' => 5, 'last' => time()]]);
        $this->t->assertTrue($auth->getLockoutRemaining('203.0.113.200') > 0, 'its own limit stays');
        unset($db, $whitelist, $auth);
    }

    public function testLockoutEndsAndOldFilesKeepWorking(): void
    {
        // Entry of an older version: plain IP key, no global entry
        $this->store(['198.51.100.1' => ['count' => 5, 'last' => time() - 10], '198.51.100.2' => ['count' => 5, 'last' => time() - 901]]);

        $this->t->assertTrue($this->auth->getLockoutRemaining('198.51.100.1') > 0);
        $this->t->assertEquals(0, $this->auth->getLockoutRemaining('198.51.100.2'));
    }

    public function testIpv4OverDualStackSocketIsCountedPerAddress(): void
    {
        $this->store(['198.51.100.1' => ['count' => 5, 'last' => time()]]);

        $this->t->assertTrue($this->auth->getLockoutRemaining('::ffff:198.51.100.1') > 0);
        $this->t->assertEquals(0, $this->auth->getLockoutRemaining('::ffff:198.51.100.2'));
    }

    public function testDamagedFileDoesNotBreakTheLogin(): void
    {
        file_put_contents($this->dir . '/login_attempts.json', '{"198.51.100.1": "x", "broken');

        $this->t->assertEquals(0, $this->auth->getLockoutRemaining('198.51.100.1'));
    }

    public function testParallelAttemptsAreAllCounted(): void
    {
        $script = $this->dir . '/attempt.php';
        file_put_contents($script, strtr(<<<'PHP'
            <?php
            use ReportedIp\Honeypot\{Admin\AdminAuth, Core\Config, Core\Request};
            foreach (['Core/Config', 'Core/Request', 'Admin/AdminAuth'] as $class) {
                require %src% . $class . '.php';
            }
            (new AdminAuth(new Config(%config%)))->login('wrong', new Request(['REMOTE_ADDR' => '198.51.100.9']));
            PHP, [
            '%src%'    => var_export(dirname(__DIR__, 2) . '/src/', true),
            '%config%' => var_export([
                'admin_password_hash' => $this->config()->get('admin_password_hash'),
                'db_path'             => $this->dir . '/honeypot.sqlite',
            ], true),
        ]));

        $processes = [];
        for ($i = 0; $i < 8; $i++) {
            $processes[] = popen(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($script) . ' 2>&1', 'r');
        }
        $output = '';
        foreach ($processes as $process) {
            $output .= stream_get_contents($process);
            pclose($process);
        }

        $attempts = json_decode((string) file_get_contents($this->dir . '/login_attempts.json'), true);
        $this->t->assertEquals('', $output);
        $this->t->assertEquals(5, $attempts['198.51.100.9']['count'] ?? 0, 'the limit holds for simultaneous attempts');
        $this->t->assertEquals(5, $attempts['*']['count'] ?? 0);
    }
}
