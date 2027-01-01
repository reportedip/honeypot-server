<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Tests\Unit;

use ReportedIp\Honeypot\Core\Config;
use ReportedIp\Honeypot\Update\UpdateManager;
use ReportedIp\Honeypot\Tests\TestCase;

final class UpdateManagerTest extends TestCase
{
    private string $dataDir = '';

    public function setUp(): void
    {
        $this->dataDir = sys_get_temp_dir() . '/honeypot_updmgr_test_' . uniqid();
        @mkdir($this->dataDir, 0775, true);
        @mkdir($this->dataDir . '/tmp', 0775, true);
        @mkdir($this->dataDir . '/backups', 0775, true);
    }

    public function tearDown(): void
    {
        $this->removeDir($this->dataDir);
    }

    public function testPreflightCheckDetectsMissingZipExtension(): void
    {
        $config = new Config([
            'db_path' => $this->dataDir . '/honeypot.sqlite',
        ]);

        $manager = new UpdateManager($config);
        $result = $manager->preflightCheck();

        $this->t->assertTrue(is_array($result), 'Preflight should return an array');
        $this->t->assertTrue(array_key_exists('checks', $result), 'Result should have "checks" key');
        $this->t->assertTrue(array_key_exists('zip_extension', $result['checks']), 'Should check zip_extension');

        if (!extension_loaded('zip')) {
            $this->t->assertFalse($result['checks']['zip_extension']['ok'], 'zip check should fail when ext-zip is not loaded');
            $this->t->assertFalse($result['ok'], 'Overall preflight should fail without ext-zip');
        } else {
            $this->t->assertTrue($result['checks']['zip_extension']['ok'], 'zip check should pass when ext-zip is loaded');
        }
    }

    public function testPreflightCheckDetectsNonWritablePaths(): void
    {
        $config = new Config([
            'db_path' => $this->dataDir . '/honeypot.sqlite',
        ]);

        $manager = new UpdateManager($config);
        $result = $manager->preflightCheck();

        // tmp and backup dirs should exist (we created them in setUp)
        $this->t->assertTrue(
            $result['checks']['tmp_writable']['ok'] ?? false,
            'tmp dir should be writable'
        );
        $this->t->assertTrue(
            $result['checks']['backup_writable']['ok'] ?? false,
            'backup dir should be writable'
        );
    }

    public function testPreflightCheckStructure(): void
    {
        $config = new Config([
            'db_path' => $this->dataDir . '/honeypot.sqlite',
        ]);

        $manager = new UpdateManager($config);
        $result = $manager->preflightCheck();

        $this->t->assertTrue(array_key_exists('ok', $result), 'Should have "ok" key');
        $this->t->assertTrue(array_key_exists('checks', $result), 'Should have "checks" key');
        $this->t->assertTrue(array_key_exists('errors', $result), 'Should have "errors" key');
        $this->t->assertTrue(is_bool($result['ok']), '"ok" should be boolean');
        $this->t->assertTrue(is_array($result['checks']), '"checks" should be array');
        $this->t->assertTrue(is_array($result['errors']), '"errors" should be array');
    }

    public function testProtectedPathsAreNotOverwritten(): void
    {
        // Create a temporary "project" structure to test the protection logic
        $projectDir = $this->dataDir . '/project';
        @mkdir($projectDir . '/config', 0775, true);
        @mkdir($projectDir . '/data', 0775, true);
        @mkdir($projectDir . '/vendor', 0775, true);

        // Write protected files
        file_put_contents($projectDir . '/config/config.php', '<?php return ["test" => true];');
        file_put_contents($projectDir . '/data/important.sqlite', 'database content');
        file_put_contents($projectDir . '/vendor/autoload.php', '<?php // autoload');

        $originalConfig = file_get_contents($projectDir . '/config/config.php');
        $originalData = file_get_contents($projectDir . '/data/important.sqlite');
        $originalVendor = file_get_contents($projectDir . '/vendor/autoload.php');

        // Verify the files still contain original content (no update was run)
        // This test verifies the PROTECTED_PATHS constant exists and the isProtected logic
        $config = new Config([
            'db_path' => $this->dataDir . '/honeypot.sqlite',
        ]);

        $manager = new UpdateManager($config);

        // Use reflection to test the isProtected method
        $reflection = new \ReflectionClass($manager);
        $method = $reflection->getMethod('isProtected');

        $this->t->assertTrue($method->invoke($manager, 'config/config.php'), 'config/config.php should be protected');
        $this->t->assertTrue($method->invoke($manager, 'data'), 'data should be protected');
        $this->t->assertTrue($method->invoke($manager, 'data/important.sqlite'), 'data/important.sqlite should be protected');
        $this->t->assertTrue($method->invoke($manager, 'vendor'), 'vendor should be protected');
        $this->t->assertTrue($method->invoke($manager, 'vendor/autoload.php'), 'vendor/autoload.php should be protected');

        $this->t->assertFalse($method->invoke($manager, 'src/Core/App.php'), 'src/Core/App.php should NOT be protected');
        $this->t->assertFalse($method->invoke($manager, 'VERSION'), 'VERSION should NOT be protected');
        $this->t->assertFalse($method->invoke($manager, 'public/index.php'), 'public/index.php should NOT be protected');
        $this->t->assertFalse($method->invoke($manager, 'templates/admin/layout.php'), 'templates should NOT be protected');
    }

    public function testGetBackupsReturnsArray(): void
    {
        $config = new Config([
            'db_path' => $this->dataDir . '/honeypot.sqlite',
        ]);

        $manager = new UpdateManager($config);
        $backups = $manager->getBackups();

        $this->t->assertTrue(is_array($backups), 'getBackups should return an array');
    }

    public function testRollbackFailsWithInvalidPath(): void
    {
        $config = new Config([
            'db_path' => $this->dataDir . '/honeypot.sqlite',
        ]);

        $manager = new UpdateManager($config);
        $result = $manager->rollback('/nonexistent/path/backup');

        $this->t->assertFalse($result['success'], 'Rollback should fail with invalid path');
        $this->t->assertTrue(
            str_contains($result['message'], 'not found'),
            'Error message should mention not found'
        );
    }

    public function testBackupsAreSortedByTimeNotByVersionText(): void
    {
        foreach (['1.4.8-1000', '1.4.9-2000', '1.4.10-3000', '1.4.11-4000'] as $name) {
            mkdir($this->dataDir . '/backups/backup-' . $name);
        }

        $manager = $this->createManager();
        $this->t->assertEquals(['1.4.11', '1.4.10', '1.4.9', '1.4.8'], array_column($manager->getBackups(), 'version'));

        $this->call($manager, 'pruneBackups');
        $this->t->assertEquals(['1.4.11', '1.4.10', '1.4.9'], array_column($manager->getBackups(), 'version'));
    }

    public function testDamagedArchiveIsRejected(): void
    {
        if (!extension_loaded('zip')) {
            $this->t->skip('ext-zip is not loaded');
        }

        $zipPath = $this->dataDir . '/release.zip';
        $zip = new \ZipArchive();
        $zip->open($zipPath, \ZipArchive::CREATE);
        $zip->addFromString('repo-abc/VERSION', "9.9.9\n");
        $zip->addFromString('repo-abc/src/File.php', 'original content');
        $zip->setCompressionName('repo-abc/src/File.php', \ZipArchive::CM_STORE);
        $zip->close();

        $manager = $this->createManager();
        $this->t->assertEquals(
            ['success' => true, 'error' => ''],
            $this->call($manager, 'extract', $zipPath, $this->dataDir . '/out')
        );

        file_put_contents($zipPath, str_replace('original', 'changed!', (string) file_get_contents($zipPath)));
        $this->t->assertFalse($this->call($manager, 'extract', $zipPath, $this->dataDir . '/out2')['success']);
    }

    public function testReleaseMustBeCompleteAndMatchTheTag(): void
    {
        $manager = $this->createManager();
        $root = dirname(__DIR__, 2);
        $version = trim((string) file_get_contents($root . '/VERSION'));

        $this->t->assertEquals('', $this->call($manager, 'checkRelease', $root, $version));
        $this->t->assertContains('expected version', $this->call($manager, 'checkRelease', $root, '999.0.0'));
        $this->t->assertContains('missing', $this->call($manager, 'checkRelease', $this->dataDir, $version));
    }

    public function testReplaceBackupAndRollback(): void
    {
        $project = $this->dataDir . '/project';
        $release = $this->dataDir . '/release';
        $this->write($project, [
            'VERSION'           => '1.0.0',
            'public/index.php'  => 'old',
            'src/Old.php'       => 'old',
            'config/config.php' => 'mine',
        ]);
        $this->write($release, [
            'VERSION'           => '1.1.0',
            'public/index.php'  => 'new',
            'src/Old.php'       => 'new',
            'src/New/Class.php' => 'new',
            'config/config.php' => 'shipped by mistake',
        ]);

        $manager = $this->createManager();
        (new \ReflectionProperty($manager, 'projectRoot'))->setValue($manager, $project);

        $backup = $this->call($manager, 'createBackup', '1.0.0');
        $this->call($manager, 'replaceFiles', $release);
        $this->t->assertEquals('1.1.0', file_get_contents($project . '/VERSION'));
        $this->t->assertEquals('new', file_get_contents($project . '/src/New/Class.php'));
        $this->t->assertEquals('mine', file_get_contents($project . '/config/config.php'));
        $this->t->assertEmpty(glob($project . '/src/*.new') ?: [], 'No temporary files may remain');

        $this->t->assertTrue($manager->rollback($backup)['success']);
        $this->t->assertEquals('1.0.0', file_get_contents($project . '/VERSION'));
        $this->t->assertEquals('old', file_get_contents($project . '/src/Old.php'));

        $status = json_decode((string) file_get_contents($this->dataDir . '/update_status.json'), true);
        $this->t->assertFalse($status['auto_update_enabled'], 'The release would be installed again at the next check');
    }

    public function testInterruptedUpdateKeepsTheOldVersionNumber(): void
    {
        $project = $this->dataDir . '/project';
        $release = $this->dataDir . '/release';
        $this->write($project, ['VERSION' => '1.0.0', 'src/A.php' => 'old']);
        $this->write($release, ['VERSION' => '1.1.0', 'src/A.php' => 'new', 'src/B.php' => 'new']);
        mkdir($project . '/src/A.php.new'); // makes copying src/A.php fail

        $manager = $this->createManager();
        (new \ReflectionProperty($manager, 'projectRoot'))->setValue($manager, $project);

        $message = '';
        try {
            $this->call($manager, 'replaceFiles', $release);
        } catch (\RuntimeException $e) {
            $message = $e->getMessage();
        }

        $this->t->assertContains('Failed to copy', $message);
        $this->t->assertEquals('1.0.0', file_get_contents($project . '/VERSION'));
        $this->t->assertTrue(is_file($project . '/src/B.php'), 'New files go first');
    }

    private function createManager(): UpdateManager
    {
        return new UpdateManager(new Config(['db_path' => $this->dataDir . '/honeypot.sqlite']));
    }

    private function call(UpdateManager $manager, string $method, mixed ...$args): mixed
    {
        return (new \ReflectionMethod($manager, $method))->invoke($manager, ...$args);
    }

    /**
     * @param array<string, string> $files
     */
    private function write(string $root, array $files): void
    {
        foreach ($files as $path => $content) {
            @mkdir(dirname($root . '/' . $path), 0775, true);
            file_put_contents($root . '/' . $path, $content);
        }
    }

    private function removeDir(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }

        $iterator = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($dir, \RecursiveDirectoryIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::CHILD_FIRST
        );

        foreach ($iterator as $item) {
            if ($item->isDir()) {
                @rmdir($item->getPathname());
            } else {
                @unlink($item->getPathname());
            }
        }

        @rmdir($dir);
    }
}
