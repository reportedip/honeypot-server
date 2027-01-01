<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Tests\Unit;

use ReportedIp\Honeypot\Core\Config;
use ReportedIp\Honeypot\Tests\TestCase;

final class ConfigTest extends TestCase
{
    public function testGetReturnsValueForExistingKey(): void
    {
        $config = new Config(['api_key' => 'abc123', 'debug' => true]);
        $this->t->assertEquals('abc123', $config->get('api_key'));
    }

    public function testGetReturnsDefaultForMissingKey(): void
    {
        $config = new Config([]);
        $this->t->assertEquals('fallback', $config->get('missing_key', 'fallback'));
    }

    public function testGetReturnsNullWhenNoDefault(): void
    {
        $config = new Config([]);
        $this->t->assertNull($config->get('nonexistent'));
    }

    public function testAllReturnsEntireArray(): void
    {
        $data = ['a' => 1, 'b' => 2, 'c' => 3];
        $config = new Config($data);
        $this->t->assertEquals($data, $config->all());
    }

    public function testFromFileThrowsOnMissingFile(): void
    {
        $threw = false;
        try {
            Config::fromFile('/nonexistent/path/config.php');
        } catch (\RuntimeException $e) {
            $threw = true;
            $this->t->assertContains('not found', $e->getMessage());
        }
        $this->t->assertTrue($threw, 'Expected RuntimeException for missing file');
    }

    public function testFromFileLoadsValidConfig(): void
    {
        $tmpFile = sys_get_temp_dir() . '/honeypot_test_config_' . uniqid() . '.php';
        file_put_contents($tmpFile, '<?php return ["api_key" => "test123"];');

        try {
            $config = Config::fromFile($tmpFile);
            $this->t->assertEquals('test123', $config->get('api_key'));
        } finally {
            @unlink($tmpFile);
        }
    }

    public function testFromFileMigratesLegacyApiUrlDomain(): void
    {
        $tmpFile = sys_get_temp_dir() . '/honeypot_test_config_legacy_' . uniqid() . '.php';
        file_put_contents($tmpFile, '<?php return ["api_url" => "https://reportedip.de/wp-json/reportedip/v2/report"];');

        try {
            $config = Config::fromFile($tmpFile);
            $this->t->assertEquals('https://reportedip.com/wp-json/reportedip/v2/report', $config->get('api_url'));
        } finally {
            @unlink($tmpFile);
        }
    }

    public function testFromFileKeepsCurrentApiUrlDomain(): void
    {
        $tmpFile = sys_get_temp_dir() . '/honeypot_test_config_current_' . uniqid() . '.php';
        file_put_contents($tmpFile, '<?php return ["api_url" => "https://reportedip.com/wp-json/reportedip/v2/report"];');

        try {
            $config = Config::fromFile($tmpFile);
            $this->t->assertEquals('https://reportedip.com/wp-json/reportedip/v2/report', $config->get('api_url'));
        } finally {
            @unlink($tmpFile);
        }
    }

    public function testFromFileThrowsOnNonArrayReturn(): void
    {
        $tmpFile = sys_get_temp_dir() . '/honeypot_test_config_bad_' . uniqid() . '.php';
        file_put_contents($tmpFile, '<?php return "not an array";');

        $threw = false;
        try {
            Config::fromFile($tmpFile);
        } catch (\RuntimeException $e) {
            $threw = true;
            $this->t->assertContains('must return an array', $e->getMessage());
        } finally {
            @unlink($tmpFile);
        }
        $this->t->assertTrue($threw, 'Expected RuntimeException for non-array config');
    }

    public function testExampleCodeAndReadmeListTheSameOptions(): void
    {
        $root = dirname(__DIR__, 2);
        $options = array_keys(require $root . '/config/config.example.php');

        $code = (string) file_get_contents($root . '/cli.php');
        foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root . '/src', \FilesystemIterator::SKIP_DOTS)) as $file) {
            // The installer writes options, it does not use them.
            $code .= $file->getFilename() === 'WebInstaller.php' ? '' : (string) file_get_contents($file->getPathname());
        }
        foreach ($options as $option) {
            $this->t->assertMatchesRegex('/(->get\(|config\[)\'' . $option . '\'/', $code, $option . ' is documented but never read');
        }

        $readme = (string) file_get_contents($root . '/README.md');
        $section = explode("\n## ", explode("\n## Configuration\n", $readme)[1])[0];
        preg_match_all('/^\| (`[^|]+) \|/m', $section, $rows);
        preg_match_all('/`([a-z_]+)`/', implode(' ', $rows[1]), $matches);
        sort($options);
        sort($matches[1]);
        $this->t->assertEquals($options, $matches[1], 'The table in README.md must list the options of config.example.php');
    }
}
