<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Update;

use ReportedIp\Honeypot\Core\Config;

/**
 * Orchestrates the complete self-update process.
 *
 * Download → Verify → Backup → Replace with automatic rollback on failure.
 */
final class UpdateManager
{
    private const MAX_BACKUPS = 3;

    /**
     * Paths that must never be overwritten during an update.
     */
    private const PROTECTED_PATHS = [
        'config/config.php',
        'data',
        'vendor',
    ];

    /**
     * Files that must exist in the extracted release for sanity validation.
     */
    private const REQUIRED_FILES = [
        'src/Core/App.php',
        'src/Core/Config.php',
        'src/Persistence/Database.php',
        'src/Update/UpdateManager.php',
        'templates/admin/layout.php',
        'VERSION',
        'public/index.php',
        'cli.php',
    ];

    /**
     * Directories and files to include in the backup.
     */
    private const BACKUP_ITEMS = [
        'src',
        'templates',
        'public/index.php',
        'cli.php',
        'VERSION',
        'composer.json',
        'tests',
    ];

    private Config $config;
    private string $projectRoot;

    public function __construct(Config $config)
    {
        $this->config = $config;
        $this->projectRoot = dirname(__DIR__, 2);
    }

    /**
     * Execute the full update process.
     *
     * @return array{success: bool, from_version: string, to_version: string, message: string, backup_path: string, errors: string[]}
     */
    public function update(string $targetVersion, string $downloadUrl): array
    {
        $checker = new UpdateChecker($this->config);
        $fromVersion = $checker->getCurrentVersion();

        $result = [
            'success' => false,
            'from_version' => $fromVersion,
            'to_version' => $targetVersion,
            'message' => '',
            'backup_path' => '',
            'errors' => [],
        ];

        // 1. Preflight check
        $preflight = $this->preflightCheck();
        if (!empty($preflight['errors'])) {
            $result['message'] = 'Preflight check failed';
            $result['errors'] = $preflight['errors'];
            $this->recordHistory($result);
            return $result;
        }

        // Validate download URL
        if (!str_starts_with($downloadUrl, 'https://')) {
            $result['message'] = 'Invalid download URL: must use HTTPS';
            $result['errors'] = ['Download URL must use HTTPS'];
            $this->recordHistory($result);
            return $result;
        }

        $host = parse_url($downloadUrl, PHP_URL_HOST);
        if (!is_string($host) || !in_array($host, ['github.com', 'api.github.com', 'codeload.github.com'], true)) {
            $result['message'] = 'Invalid download URL: must be from GitHub';
            $result['errors'] = ['Download URL must be from GitHub'];
            $this->recordHistory($result);
            return $result;
        }

        // 2. Lock out every other check and update
        $lock = $checker->acquireLock();
        if ($lock === null) {
            $result['message'] = 'Another update is already running';
            $result['errors'] = ['Could not lock data/update.lock'];
            return $result;
        }

        // The run that held the lock until now may have installed this release.
        if (version_compare($checker->getCurrentVersion(), $targetVersion, '>=')) {
            fclose($lock);
            $result['message'] = sprintf('Version %s is already installed', $targetVersion);
            return $result;
        }

        // A half-copied release is worse than a slow one
        if (function_exists('set_time_limit')) {
            @set_time_limit(0);
        }
        ignore_user_abort(true);
        $this->setInProgress(true);

        $workDir = '';
        try {
            // 3. Download
            $workDir = $this->createWorkDir();
            $zipPath = $workDir . '/release.zip';
            $downloadResult = $this->download($downloadUrl, $zipPath);
            if (!$downloadResult['success']) {
                throw new \RuntimeException('Download failed: ' . $downloadResult['error']);
            }

            // 4. Extract and check everything before the first file is touched
            $extractDir = $workDir . '/release';
            $extractResult = $this->extract($zipPath, $extractDir);
            if (!$extractResult['success']) {
                throw new \RuntimeException('Extraction failed: ' . $extractResult['error']);
            }

            $sourceRoot = $this->findSourceRoot($extractDir);
            $releaseError = $sourceRoot === null ? 'no VERSION file' : $this->checkRelease($sourceRoot, $targetVersion);
            if ($sourceRoot === null || $releaseError !== '') {
                throw new \RuntimeException('Invalid release archive: ' . $releaseError);
            }

            foreach ($this->listFiles($sourceRoot) as $relativePath) {
                $dir = dirname($this->projectRoot . '/' . $relativePath);
                if (!$this->isProtected($relativePath) && is_dir($dir) && !is_writable($dir)) {
                    throw new \RuntimeException('Directory is not writable: ' . $dir);
                }
            }

            // 5. Backup
            $result['backup_path'] = $this->createBackup($fromVersion);

            // 6. Replace files
            try {
                $this->replaceFiles($sourceRoot);
            } catch (\Throwable $e) {
                $result['errors'][] = $e->getMessage();
                $this->replaceFiles($result['backup_path']);
                throw new \RuntimeException('File replacement failed, previous version restored');
            }

            $this->pruneBackups();

            $result['success'] = true;
            $result['message'] = sprintf('Updated successfully from %s to %s', $fromVersion, $targetVersion);
        } catch (\Throwable $e) {
            $result['message'] = $e->getMessage();
            $result['errors'][] = $e->getMessage();
        } finally {
            if ($workDir !== '') {
                $this->removeDirectory($workDir);
            }
            $this->recordHistory($result);
            $this->setInProgress(false);
            fclose($lock);
        }

        return $result;
    }

    /**
     * Check system requirements for update.
     *
     * @return array{ok: bool, checks: array<string, array{ok: bool, message: string}>, errors: string[]}
     */
    public function preflightCheck(): array
    {
        $checks = [];
        $errors = [];

        // ext-zip
        $zipLoaded = extension_loaded('zip');
        $checks['zip_extension'] = [
            'ok' => $zipLoaded,
            'message' => $zipLoaded ? 'ZipArchive available' : 'ext-zip is required for updates',
        ];
        if (!$zipLoaded) {
            $errors[] = 'PHP zip extension is not loaded';
        }

        // ext-curl
        $curlLoaded = extension_loaded('curl');
        $checks['curl_extension'] = [
            'ok' => $curlLoaded,
            'message' => $curlLoaded ? 'cURL available' : 'ext-curl is required for updates',
        ];
        if (!$curlLoaded) {
            $errors[] = 'PHP curl extension is not loaded';
        }

        // src/ writable
        $srcWritable = is_writable($this->projectRoot . '/src');
        $checks['src_writable'] = [
            'ok' => $srcWritable,
            'message' => $srcWritable ? 'src/ is writable' : 'src/ is not writable',
        ];
        if (!$srcWritable) {
            $errors[] = 'src/ directory is not writable';
        }

        // data/tmp/ writable
        $tmpDir = $this->getTmpDir();
        if (!is_dir($tmpDir)) {
            @mkdir($tmpDir, 0775, true);
        }
        $tmpWritable = is_dir($tmpDir) && is_writable($tmpDir);
        $checks['tmp_writable'] = [
            'ok' => $tmpWritable,
            'message' => $tmpWritable ? 'data/tmp/ is writable' : 'data/tmp/ is not writable',
        ];
        if (!$tmpWritable) {
            $errors[] = 'data/tmp/ directory is not writable';
        }

        // data/backups/ available
        $backupDir = $this->getBackupDir();
        if (!is_dir($backupDir)) {
            @mkdir($backupDir, 0775, true);
        }
        $backupWritable = is_dir($backupDir) && is_writable($backupDir);
        $checks['backup_writable'] = [
            'ok' => $backupWritable,
            'message' => $backupWritable ? 'data/backups/ is writable' : 'data/backups/ is not writable',
        ];
        if (!$backupWritable) {
            $errors[] = 'data/backups/ directory is not writable';
        }

        return [
            'ok' => empty($errors),
            'checks' => $checks,
            'errors' => $errors,
        ];
    }

    /**
     * Restore a backup by copying files back to the project root.
     *
     * Turns auto-update off, otherwise the next check would install the release
     * that was just rolled back again.
     *
     * @return array{success: bool, message: string}
     */
    public function rollback(string $backupPath): array
    {
        if (!is_dir($backupPath)) {
            return ['success' => false, 'message' => 'Backup directory not found: ' . $backupPath];
        }

        $checker = new UpdateChecker($this->config);
        $lock = $checker->acquireLock();
        if ($lock === null) {
            return ['success' => false, 'message' => 'Rollback failed: another update is running'];
        }

        try {
            $status = $checker->loadStatus();
            $status['auto_update_enabled'] = false;
            $checker->saveStatus($status);

            $this->replaceFiles($backupPath);
            return [
                'success' => true,
                'message' => 'Rollback completed from ' . basename($backupPath) . '. Auto-update is now off.',
            ];
        } catch (\Throwable $e) {
            return ['success' => false, 'message' => 'Rollback failed: ' . $e->getMessage()];
        } finally {
            fclose($lock);
        }
    }

    /**
     * Get a list of available backups.
     *
     * @return array<int, array{path: string, name: string, version: string, timestamp: string, size: string}>
     */
    public function getBackups(): array
    {
        $backupDir = $this->getBackupDir();
        if (!is_dir($backupDir)) {
            return [];
        }

        $backups = [];
        $entries = @scandir($backupDir);
        if (!is_array($entries)) {
            return [];
        }

        foreach ($entries as $entry) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }

            $path = $backupDir . '/' . $entry;
            if (!is_dir($path)) {
                continue;
            }

            // Parse backup directory name: backup-{version}-{timestamp}
            if (preg_match('/^backup-(.+?)-(\d+)$/', $entry, $matches)) {
                $backups[] = [
                    'path' => $path,
                    'name' => $entry,
                    'version' => $matches[1],
                    'timestamp' => date('Y-m-d H:i:s', (int) $matches[2]),
                    'size' => $this->getDirectorySize($path),
                ];
            }
        }

        // Newest first, by the Unix time at the end of the name: as text,
        // 1.4.10 would sort before 1.4.9.
        $time = static fn (array $backup): int => (int) substr((string) strrchr($backup['name'], '-'), 1);
        usort($backups, static fn (array $a, array $b): int => $time($b) <=> $time($a));

        return $backups;
    }

    /**
     * Download a file from a URL.
     *
     * @return array{success: bool, error: string}
     */
    private function download(string $url, string $destination): array
    {
        $fp = @fopen($destination, 'w');
        if ($fp === false) {
            return ['success' => false, 'error' => 'Cannot create temporary file'];
        }

        $ch = curl_init();
        if ($ch === false) {
            fclose($fp);
            @unlink($destination);
            return ['success' => false, 'error' => 'cURL init failed'];
        }

        $curlOpts = [
            CURLOPT_URL            => $url,
            CURLOPT_FILE           => $fp,
            CURLOPT_TIMEOUT        => 120,
            CURLOPT_CONNECTTIMEOUT => 15,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_MAXREDIRS      => 5,
            CURLOPT_HTTPHEADER     => [
                'Accept: application/vnd.github+json',
                'User-Agent: ' . UpdateChecker::class,
            ],
        ];

        $caBundle = (string) $this->config->get('ca_bundle', '');
        if ($caBundle !== '' && file_exists($caBundle)) {
            $curlOpts[CURLOPT_CAINFO] = $caBundle;
        }

        curl_setopt_array($ch, $curlOpts);

        curl_exec($ch);
        $httpCode = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $curlError = curl_error($ch);
        fclose($fp);

        if ($curlError !== '') {
            @unlink($destination);
            return ['success' => false, 'error' => 'cURL error: ' . $curlError];
        }

        if ($httpCode < 200 || $httpCode >= 300) {
            @unlink($destination);
            return ['success' => false, 'error' => sprintf('HTTP %d from download URL', $httpCode)];
        }

        return ['success' => true, 'error' => ''];
    }

    /**
     * Extract a ZIP archive.
     *
     * @return array{success: bool, error: string}
     */
    private function extract(string $zipPath, string $destination): array
    {
        if (!extension_loaded('zip')) {
            return ['success' => false, 'error' => 'ext-zip is not loaded'];
        }

        $zip = new \ZipArchive();
        $openResult = $zip->open($zipPath);
        if ($openResult !== true) {
            return ['success' => false, 'error' => 'Failed to open ZIP archive (code: ' . $openResult . ')'];
        }

        try {
            if (!$zip->extractTo($destination)) {
                return ['success' => false, 'error' => 'ZIP archive could not be extracted completely'];
            }

            // Compare what is on disk with the checksums in the archive, which
            // also catches a full disk and entries outside the target folder.
            for ($i = 0; $i < $zip->numFiles; $i++) {
                $entry = $zip->statIndex($i);
                if ($entry === false) {
                    return ['success' => false, 'error' => 'ZIP archive is damaged'];
                }
                if (str_ends_with($entry['name'], '/')) {
                    continue;
                }
                $checksum = @hash_file('crc32b', $destination . '/' . $entry['name']);
                if ($checksum !== sprintf('%08x', $entry['crc'] & 0xFFFFFFFF)) {
                    return ['success' => false, 'error' => 'Checksum mismatch: ' . $entry['name']];
                }
            }
        } finally {
            $zip->close();
        }

        return ['success' => true, 'error' => ''];
    }

    /**
     * Check that the unpacked archive is complete and is the release asked for.
     *
     * @return string Empty when the release may be installed, otherwise the reason.
     */
    private function checkRelease(string $sourceRoot, string $targetVersion): string
    {
        foreach (self::REQUIRED_FILES as $requiredFile) {
            if (!is_file($sourceRoot . '/' . $requiredFile)) {
                return 'missing ' . $requiredFile;
            }
        }

        $version = trim((string) file_get_contents($sourceRoot . '/VERSION'));
        if ($version !== $targetVersion) {
            return sprintf('expected version %s, found %s', $targetVersion, $version);
        }

        return '';
    }

    /**
     * Find the actual source root in the extracted archive.
     *
     * GitHub ZIPs contain a wrapper directory like {repo}-{hash}/.
     */
    private function findSourceRoot(string $extractDir): ?string
    {
        // Check if the required files are directly in the extract dir
        if (file_exists($extractDir . '/VERSION')) {
            return $extractDir;
        }

        // Look one level deep
        $entries = @scandir($extractDir);
        if (!is_array($entries)) {
            return null;
        }

        foreach ($entries as $entry) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }

            $subDir = $extractDir . '/' . $entry;
            if (is_dir($subDir) && file_exists($subDir . '/VERSION')) {
                return $subDir;
            }
        }

        return null;
    }

    /**
     * Create a backup of current files.
     *
     * @throws \RuntimeException When a file cannot be copied; an incomplete backup is no backup.
     */
    private function createBackup(string $version): string
    {
        $backupPath = sprintf('%s/backup-%s-%d', $this->getBackupDir(), $version, time());

        try {
            foreach (self::BACKUP_ITEMS as $item) {
                $source = $this->projectRoot . '/' . $item;
                if (is_dir($source)) {
                    foreach ($this->listFiles($source) as $relativePath) {
                        $this->copyFile($source . '/' . $relativePath, $backupPath . '/' . $item . '/' . $relativePath);
                    }
                } elseif (is_file($source)) {
                    $this->copyFile($source, $backupPath . '/' . $item);
                }
            }
        } catch (\Throwable $e) {
            $this->removeDirectory($backupPath);
            throw new \RuntimeException('Backup failed: ' . $e->getMessage());
        }

        return $backupPath;
    }

    /**
     * Copy a release or a backup over the project files.
     *
     * Requests keep coming in meanwhile, so new files are added first (no class
     * may be missing), the entry points follow last, and VERSION is the very
     * last file: an interrupted update still counts as not installed.
     *
     * @throws \RuntimeException When a file cannot be written.
     */
    private function replaceFiles(string $sourceRoot): void
    {
        $order = function (string $relativePath): int {
            return match (true) {
                $relativePath === 'VERSION' => 3,
                in_array($relativePath, ['public/index.php', 'cli.php'], true) => 2,
                is_file($this->projectRoot . '/' . $relativePath) => 1,
                default => 0,
            };
        };

        $files = [];
        foreach ($this->listFiles($sourceRoot) as $relativePath) {
            if (!$this->isProtected($relativePath)) {
                $files[$relativePath] = $order($relativePath);
            }
        }
        asort($files);

        foreach (array_keys($files) as $relativePath) {
            $this->copyFile($sourceRoot . '/' . $relativePath, $this->projectRoot . '/' . $relativePath);
        }
    }

    /**
     * Copy one file so that a parallel request sees the old or the new version,
     * never a half-written one.
     */
    private function copyFile(string $source, string $target): void
    {
        $targetDir = dirname($target);
        if (!is_dir($targetDir) && !@mkdir($targetDir, 0775, true) && !is_dir($targetDir)) {
            throw new \RuntimeException('Failed to create directory: ' . $targetDir);
        }

        $tmpFile = $target . '.new';
        if (!@copy($source, $tmpFile) || filesize($tmpFile) !== filesize($source)) {
            @unlink($tmpFile);
            throw new \RuntimeException('Failed to copy: ' . $target);
        }

        if (is_file($target)) {
            @chmod($tmpFile, (int) fileperms($target) & 0777);
            if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
                // An update started by root must leave the files to the web user.
                @chown($tmpFile, (int) fileowner($target));
                @chgrp($tmpFile, (int) filegroup($target));
            }
        }

        // rename() over an open file fails on Windows, copy() does not.
        if (!@rename($tmpFile, $target)) {
            $copied = @copy($tmpFile, $target);
            @unlink($tmpFile);
            if (!$copied) {
                throw new \RuntimeException('Failed to replace: ' . $target);
            }
        }

        if (function_exists('opcache_invalidate')) {
            @opcache_invalidate($target, true);
        }
    }

    /**
     * @return list<string> Paths relative to $dir with forward slashes.
     */
    private function listFiles(string $dir): array
    {
        $files = [];
        $iterator = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($dir, \RecursiveDirectoryIterator::SKIP_DOTS)
        );
        foreach ($iterator as $item) {
            /** @var \SplFileInfo $item */
            $files[] = str_replace('\\', '/', substr($item->getPathname(), strlen($dir) + 1));
        }

        return $files;
    }

    /**
     * Check if a relative path is protected from being overwritten.
     */
    private function isProtected(string $relativePath): bool
    {
        foreach (self::PROTECTED_PATHS as $protected) {
            if ($relativePath === $protected || str_starts_with($relativePath, $protected . '/')) {
                return true;
            }
        }

        return false;
    }

    /**
     * Create an empty working directory for this run.
     *
     * Leftovers of runs that were killed are removed; the lock guarantees that
     * no other run is using them.
     */
    private function createWorkDir(): string
    {
        $tmpDir = $this->getTmpDir();
        foreach (glob($tmpDir . '/update-*') ?: [] as $leftover) {
            is_dir($leftover) ? $this->removeDirectory($leftover) : @unlink($leftover);
        }

        $workDir = $tmpDir . '/update-' . bin2hex(random_bytes(6));
        if (!@mkdir($workDir, 0775, true)) {
            throw new \RuntimeException('Cannot create ' . $workDir);
        }

        return $workDir;
    }

    /**
     * Remove old backups, keeping only MAX_BACKUPS most recent.
     */
    private function pruneBackups(): void
    {
        $backups = $this->getBackups();

        if (count($backups) <= self::MAX_BACKUPS) {
            return;
        }

        $toRemove = array_slice($backups, self::MAX_BACKUPS);
        foreach ($toRemove as $backup) {
            $this->removeDirectory($backup['path']);
        }
    }

    /**
     * Show or clear "in progress" in the status file (admin panel).
     */
    private function setInProgress(bool $locked): void
    {
        $checker = new UpdateChecker($this->config);
        $status = $checker->loadStatus();
        $status['update_in_progress'] = $locked;
        $status['update_in_progress_since'] = $locked ? time() : null;
        $checker->saveStatus($status);
    }

    /**
     * Record an update attempt in the status history.
     *
     * @param array{success: bool, from_version: string, to_version: string, message: string, backup_path: string, errors: string[]} $result
     */
    private function recordHistory(array $result): void
    {
        $checker = new UpdateChecker($this->config);
        $status = $checker->loadStatus();

        $historyEntry = [
            'time' => date('Y-m-d H:i:s'),
            'from_version' => $result['from_version'],
            'to_version' => $result['to_version'],
            'success' => $result['success'],
            'message' => $result['message'],
        ];

        if ($result['success']) {
            $status['last_update'] = array_merge($historyEntry, [
                'backup_path' => $result['backup_path'],
            ]);
            $status['current_version'] = $result['to_version'];
            $status['update_available'] = false;
        }

        if (!isset($status['history']) || !is_array($status['history'])) {
            $status['history'] = [];
        }
        array_unshift($status['history'], $historyEntry);
        $status['history'] = array_slice($status['history'], 0, 20);

        $checker->saveStatus($status);
    }

    /**
     * Recursively remove a directory.
     */
    private function removeDirectory(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }

        $iterator = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($dir, \RecursiveDirectoryIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::CHILD_FIRST
        );

        foreach ($iterator as $item) {
            /** @var \SplFileInfo $item */
            if ($item->isDir()) {
                @rmdir($item->getPathname());
            } else {
                @unlink($item->getPathname());
            }
        }

        @rmdir($dir);
    }

    /**
     * Get a human-readable size for a directory.
     */
    private function getDirectorySize(string $dir): string
    {
        $bytes = 0;

        if (!is_dir($dir)) {
            return '0 B';
        }

        $iterator = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($dir, \RecursiveDirectoryIterator::SKIP_DOTS)
        );

        foreach ($iterator as $item) {
            /** @var \SplFileInfo $item */
            if ($item->isFile()) {
                $bytes += $item->getSize();
            }
        }

        if ($bytes === 0) {
            return '0 B';
        }

        $units = ['B', 'KB', 'MB', 'GB'];
        $factor = (int) floor(log($bytes, 1024));
        $factor = min($factor, count($units) - 1);

        return sprintf('%.1f %s', $bytes / pow(1024, $factor), $units[$factor]);
    }

    /**
     * Get the temporary directory path.
     */
    private function getTmpDir(): string
    {
        $dbPath = (string) $this->config->get('db_path', '');
        $dataDir = $dbPath !== '' ? dirname($dbPath) : $this->projectRoot . '/data';

        return $dataDir . '/tmp';
    }

    /**
     * Get the backup directory path.
     */
    private function getBackupDir(): string
    {
        $dbPath = (string) $this->config->get('db_path', '');
        $dataDir = $dbPath !== '' ? dirname($dbPath) : $this->projectRoot . '/data';

        return $dataDir . '/backups';
    }
}
