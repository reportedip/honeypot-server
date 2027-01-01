<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Tests\Unit;

use ReportedIp\Honeypot\Core\Config;
use ReportedIp\Honeypot\Update\UpdateChecker;
use ReportedIp\Honeypot\Tests\TestCase;

final class UpdateCheckerTest extends TestCase
{
    private string $dataDir = '';

    public function setUp(): void
    {
        $this->dataDir = sys_get_temp_dir() . '/honeypot_update_test_' . uniqid();
        @mkdir($this->dataDir, 0775, true);
    }

    public function tearDown(): void
    {
        $files = @glob($this->dataDir . '/*');
        if (is_array($files)) {
            foreach ($files as $file) {
                @unlink($file);
            }
        }
        @rmdir($this->dataDir);
    }

    public function testGetCurrentVersionReadsFile(): void
    {
        $config = new Config([
            'db_path' => $this->dataDir . '/honeypot.sqlite',
        ]);

        $checker = new UpdateChecker($config);
        $version = $checker->getCurrentVersion();

        // The VERSION file should exist in the project root and contain a semver string
        $this->t->assertTrue($version !== '', 'Version should not be empty');
        $this->t->assertTrue($version !== 'unknown', 'Version should not be "unknown"');
        $this->t->assertTrue(
            (bool) preg_match('/^\d+\.\d+\.\d+/', $version),
            'Version should be a valid semver string, got: ' . $version
        );
    }

    public function testMaybeCheckSkipsWhenIntervalNotElapsed(): void
    {
        $config = new Config([
            'db_path' => $this->dataDir . '/honeypot.sqlite',
            'update_check_interval' => 10800,
            'auto_update' => false,
        ]);

        $checker = new UpdateChecker($config);

        // Write a status file with a recent check timestamp
        $statusFile = $this->dataDir . '/update_status.json';
        file_put_contents($statusFile, json_encode([
            'last_check_ts' => time(),
            'last_check_time' => date('Y-m-d H:i:s'),
            'update_available' => false,
        ], JSON_PRETTY_PRINT));

        // maybeCheck should return without hitting the API
        $checker->maybeCheck();

        // Verify the status was not updated (timestamp stays the same)
        $data = json_decode((string) file_get_contents($statusFile), true);
        $this->t->assertTrue(is_array($data), 'Status file should still be valid JSON');
        $this->t->assertTrue(
            (time() - ($data['last_check_ts'] ?? 0)) < 5,
            'last_check_ts should not have been updated significantly'
        );
    }

    public function testFailedCheckKeepsTheKnownUpdate(): void
    {
        $checker = $this->createChecker();
        $release = (string) json_encode([
            'tag_name'    => 'v999.0.1',
            'zipball_url' => 'https://api.github.com/repos/example/example/zipball/v999.0.1',
        ]);

        $this->assertUpdateKnown($this->respond($checker, 200, $release, '"E2"'));
        foreach ([[403, '{}', 'HTTP 403'], [0, '', 'timed out'], [200, 'not json', 'HTTP 200']] as [$code, $body, $error]) {
            $result = $this->respond($checker, $code, $body, '', $code === 0 ? 'timed out' : '');
            $this->assertUpdateKnown($result);
            $this->t->assertContains($error, $result['error']);
        }

        $result = $this->respond($checker, 304);
        $this->assertUpdateKnown($result);
        $this->t->assertEquals('', $result['error']);
        $this->t->assertTrue($checker->loadStatus()['update_available'], 'The panel reads the status file');
    }

    public function testNotModifiedComparesWithTheInstalledVersionAgain(): void
    {
        $checker = $this->createChecker();
        $checker->saveStatus([
            'latest_version'   => $checker->getCurrentVersion(),
            'update_available' => true,
            'etag'             => '"E1"',
        ]);

        $this->t->assertFalse($this->respond($checker, 304)['available'], 'The installed release is no update');
    }

    public function testDownloadUrlOutsideGitHubIsDropped(): void
    {
        $checker = $this->createChecker();
        $release = (string) json_encode(['tag_name' => 'v999.0.1', 'zipball_url' => 'https://example.com/a.zip']);

        $this->t->assertEquals('', $this->respond($checker, 200, $release)['download_url']);
    }

    public function testCheckIsSkippedWhileAnotherProcessHoldsTheLock(): void
    {
        $checker = $this->createChecker();
        $checker->saveStatus(['last_check_ts' => 0, 'auto_update_enabled' => false]);

        $lock = $checker->acquireLock();
        $this->t->assertNotNull($lock);
        $this->t->assertNull($checker->acquireLock(), 'The lock must be exclusive');
        $checker->maybeCheck();
        $this->t->assertEquals(0, $checker->loadStatus()['last_check_ts'], 'No check may have run');

        fclose($lock);
        $lock = $checker->acquireLock();
        $this->t->assertNotNull($lock, 'Closing the handle releases the lock');
        fclose($lock);
    }

    public function testSaveAndLoadStatus(): void
    {
        $config = new Config([
            'db_path' => $this->dataDir . '/honeypot.sqlite',
        ]);

        $checker = new UpdateChecker($config);

        $testData = [
            'current_version' => '1.0.0',
            'last_check_ts' => time(),
            'update_available' => true,
            'latest_version' => '2.0.0',
        ];

        $checker->saveStatus($testData);

        $loaded = $checker->loadStatus();
        $this->t->assertEquals('1.0.0', $loaded['current_version'] ?? '', 'current_version should persist');
        $this->t->assertTrue($loaded['update_available'] ?? false, 'update_available should persist');
        $this->t->assertEquals('2.0.0', $loaded['latest_version'] ?? '', 'latest_version should persist');
    }

    public function testGetStatusFilePath(): void
    {
        $config = new Config([
            'db_path' => $this->dataDir . '/honeypot.sqlite',
        ]);

        $checker = new UpdateChecker($config);
        $path = $checker->getStatusFilePath();

        $this->t->assertNotNull($path, 'Status file path should not be null');
        $this->t->assertTrue(
            str_ends_with($path, '/update_status.json'),
            'Status file should be named update_status.json'
        );
    }

    private function createChecker(): UpdateChecker
    {
        return new UpdateChecker(new Config(['db_path' => $this->dataDir . '/honeypot.sqlite']));
    }

    /**
     * Feed a GitHub response to the checker without a network request.
     *
     * @return array<string, mixed>
     */
    private function respond(UpdateChecker $checker, int $code, string $body = '', string $etag = '', string $curlError = ''): array
    {
        return (new \ReflectionMethod($checker, 'applyResponse'))->invoke($checker, $code, $body, $etag, $curlError);
    }

    /**
     * @param array<string, mixed> $result
     */
    private function assertUpdateKnown(array $result): void
    {
        $this->t->assertTrue($result['available']);
        $this->t->assertEquals('999.0.1', $result['latest_version']);
        $this->t->assertContains('zipball', $result['download_url']);
    }
}
