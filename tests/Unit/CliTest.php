<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Tests\Unit;

use ReportedIp\Honeypot\Tests\TestCase;

/**
 * Runs cli.php in an installation of its own.
 */
final class CliTest extends TestCase
{
    private string $dir;

    public function setUp(): void
    {
        $root = dirname(__DIR__, 2);
        $this->dir = sys_get_temp_dir() . '/honeypot_cli_test_' . uniqid();
        mkdir($this->dir . '/vendor', 0775, true);
        mkdir($this->dir . '/config');
        mkdir($this->dir . '/data');
        copy($root . '/cli.php', $this->dir . '/cli.php');
        file_put_contents($this->dir . '/vendor/autoload.php', '<?php spl_autoload_register(static function (string $class): void {
            require ' . var_export($root . '/src/', true) . ' . str_replace("\\\\", "/", substr($class, strlen("ReportedIp\\\\Honeypot\\\\"))) . ".php";
        });');
    }

    public function tearDown(): void
    {
        foreach ([$this->dir . '/vendor', $this->dir . '/config', $this->dir . '/data', $this->dir] as $dir) {
            array_map('unlink', glob($dir . '/*') ?: []);
            rmdir($dir);
        }
    }

    /** @param array<string, mixed> $config */
    private function install(array $config = []): void
    {
        file_put_contents($this->dir . '/config/config.php', '<?php return ' . var_export($config + [
            'api_key' => str_repeat('a', 64), 'api_url' => 'http://127.0.0.1:9/report', 'db_path' => $this->dir . '/data/honeypot.sqlite',
        ], true) . ';');
    }

    /** @return array{int, string} Exit code and output. */
    private function cli(string ...$arguments): array
    {
        exec(implode(' ', array_map('escapeshellarg', [PHP_BINARY, $this->dir . '/cli.php', ...$arguments])) . ' 2>&1', $lines, $code);

        return [$code, implode("\n", $lines)];
    }

    public function testHelpWorksBeforeTheInstallation(): void
    {
        [$code, $output] = $this->cli('help');
        $this->t->assertEquals(0, $code);
        $this->t->assertContains('whitelist-add', $output);

        $this->t->assertEquals(1, $this->cli('stats')[0]);
    }

    public function testWhitelistOnlyConfirmsWhatHappened(): void
    {
        $this->install();
        foreach (['foo/bar', '1.2.3.4/99', '1.2.3.4/'] as $invalid) {
            [$code, $output] = $this->cli('whitelist-add', $invalid);
            $this->t->assertEquals(1, $code, $invalid);
            $this->t->assertNotContains('Added', $output);
        }
        $this->t->assertContains('empty', $this->cli('whitelist-list')[1]);

        $this->t->assertEquals([0, 'Added to whitelist: 192.0.2.0/24'], $this->cli('whitelist-add', '192.0.2.0/24'));
        $this->t->assertEquals([1, 'Not on the whitelist: 9.9.9.9'], $this->cli('whitelist-remove', '9.9.9.9'));
        $this->t->assertEquals([0, 'Removed from whitelist: 192.0.2.0/24'], $this->cli('whitelist-remove', '192.0.2.0/24'));
        $this->t->assertEquals(1, $this->cli('whitelist-remove', '192.0.2.0/24')[0], 'already removed');
    }

    public function testApiCheckNamesARefusedKey(): void
    {
        $this->install(['api_key' => '']);
        $this->t->assertContains('No Community Access Key configured', $this->cli('test-api')[1]);

        $port = random_int(20000, 40000);
        file_put_contents($this->dir . '/data/api.php', '<?php http_response_code(
            str_contains($_SERVER["HTTP_USER_AGENT"] ?? "", "server/1.0.0") ? 500 : (int) basename($_SERVER["REQUEST_URI"]));');
        $server = proc_open([PHP_BINARY, '-S', '127.0.0.1:' . $port, $this->dir . '/data/api.php'], [1 => ['file', $this->dir . '/data/out', 'w'], 2 => ['file', $this->dir . '/data/out', 'a']], $pipes);
        try {
            for ($i = 0; $i < 50 && !($socket = @fsockopen('127.0.0.1', $port)); $i++) {
                usleep(100_000);
            }
            foreach ([401 => 1, 403 => 1, 404 => 0] as $status => $expected) {
                $this->install(['api_url' => 'http://127.0.0.1:' . $port . '/' . $status]);
                [$code, $output] = $this->cli('test-api');
                $this->t->assertEquals($expected, $code, $output);
                $this->t->assertContains($expected === 1 ? 'refuses this Community Access Key' : 'The API is reachable', $output);
            }
        } finally {
            proc_terminate($server);
            proc_close($server);
        }
    }
}
