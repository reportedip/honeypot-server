<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Update;

use ReportedIp\Honeypot\Core\Config;

/**
 * Checks for new releases via the GitHub Releases API.
 *
 * Uses an interval-gated approach (default 3 hours) to avoid excessive API calls.
 * Stores check results in data/update_status.json.
 */
final class UpdateChecker
{
    private const CHECK_INTERVAL = 10800; // 3 hours
    private const GITHUB_API = 'https://api.github.com/repos/%s/releases/latest';
    private const USER_AGENT = 'reportedip-honeypot-server-updater/1.0';
    private const DEFAULT_REPO = 'reportedip/honeypot-server';
    private const STALE_LOCK_TIMEOUT = 600; // 10 minutes

    private Config $config;

    public function __construct(Config $config)
    {
        $this->config = $config;
    }

    /**
     * Interval-gated check: only hits GitHub API if enough time has elapsed.
     */
    public function maybeCheck(): void
    {
        if (!$this->isCheckDue($this->loadStatus())) {
            return;
        }

        // Claim the check before asking GitHub, otherwise every request that
        // arrives during the API call starts its own check and update.
        $lock = $this->acquireLock();
        if ($lock === null) {
            return;
        }
        $status = $this->loadStatus();
        if (!$this->isCheckDue($status)) {
            return;
        }
        $status['last_check_ts'] = time();
        $this->saveStatus($status);
        fclose($lock);

        $this->forceCheck();
        $this->maybeAutoUpdate();
    }

    /**
     * @param array<string, mixed> $status
     */
    private function isCheckDue(array $status): bool
    {
        $interval = (int) $this->config->get('update_check_interval', self::CHECK_INTERVAL);

        return (time() - (int) ($status['last_check_ts'] ?? 0)) >= $interval;
    }

    /**
     * Take the lock shared by update checks and updates.
     *
     * @return resource|null Close the handle to release it; null when another process holds it.
     */
    public function acquireLock()
    {
        $statusFile = $this->getStatusFilePath();
        if ($statusFile === null) {
            return null;
        }

        // A lock file created by a root cron job is read-only for the web user,
        // which is enough for flock().
        $lockFile = dirname($statusFile) . '/update.lock';
        $handle = @fopen($lockFile, 'c') ?: @fopen($lockFile, 'r');
        if ($handle === false) {
            return null;
        }

        if (!flock($handle, LOCK_EX | LOCK_NB)) {
            fclose($handle);
            return null;
        }

        return $handle;
    }

    /**
     * Immediately check GitHub for the latest release.
     *
     * When the check fails, "error" says why and the other fields keep what the
     * last successful check found.
     *
     * @return array{available: bool, latest_version: string, download_url: string, release_notes: string, published_at: string, error: string}
     */
    public function forceCheck(): array
    {
        $repo = (string) $this->config->get('github_repo', self::DEFAULT_REPO);
        $url = sprintf(self::GITHUB_API, $repo);

        $status = $this->loadStatus();
        // Without a known release a 304 would have nothing to refer to.
        $etag = ($status['latest_version'] ?? '') !== '' ? (string) ($status['etag'] ?? '') : '';

        $headers = [
            'Accept: application/vnd.github+json',
            'User-Agent: ' . self::USER_AGENT,
            'X-GitHub-Api-Version: 2022-11-28',
        ];

        if ($etag !== '') {
            $headers[] = 'If-None-Match: ' . $etag;
        }

        $ch = curl_init();
        if ($ch === false) {
            return $this->applyResponse(0, '', '', 'cURL init failed');
        }

        $responseHeaders = [];
        $curlOpts = [
            CURLOPT_URL            => $url,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => 15,
            CURLOPT_CONNECTTIMEOUT => 10,
            CURLOPT_HTTPHEADER     => $headers,
            CURLOPT_HEADERFUNCTION => static function ($ch, string $header) use (&$responseHeaders): int {
                $parts = explode(':', $header, 2);
                if (count($parts) === 2) {
                    $responseHeaders[strtolower(trim($parts[0]))] = trim($parts[1]);
                }
                return strlen($header);
            },
        ];

        $caBundle = (string) $this->config->get('ca_bundle', '');
        if ($caBundle !== '' && file_exists($caBundle)) {
            $curlOpts[CURLOPT_CAINFO] = $caBundle;
        }

        curl_setopt_array($ch, $curlOpts);

        $response = curl_exec($ch);
        $httpCode = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);

        return $this->applyResponse($httpCode, (string) $response, $responseHeaders['etag'] ?? '', curl_error($ch));
    }

    /**
     * Merge a GitHub response into the stored status.
     *
     * @return array{available: bool, latest_version: string, download_url: string, release_notes: string, published_at: string, error: string}
     */
    private function applyResponse(int $httpCode, string $body, string $etag, string $curlError): array
    {
        // Read again: an update may have written to the file during the request.
        $status = $this->loadStatus();
        $error = '';
        $data = $httpCode === 200 ? json_decode($body, true) : null;

        if (is_array($data)) {
            $downloadUrl = (string) ($data['zipball_url'] ?? '');

            $status['etag'] = $etag;
            $status['latest_version'] = ltrim((string) ($data['tag_name'] ?? ''), 'vV');
            $status['latest_download_url'] = $this->isValidDownloadUrl($downloadUrl) ? $downloadUrl : '';
            $status['latest_release_notes'] = (string) ($data['body'] ?? '');
            $status['latest_published_at'] = (string) ($data['published_at'] ?? '');
        } elseif ($httpCode !== 304) {
            $error = $curlError !== '' ? $curlError : sprintf('GitHub answered with HTTP %d', $httpCode);
        }

        // An unreachable GitHub must not make a known update disappear, so the
        // latest_* fields stay and only the comparison is done again.
        $currentVersion = $this->getCurrentVersion();
        $latestVersion = (string) ($status['latest_version'] ?? '');
        $status['update_available'] = $latestVersion !== '' && $currentVersion !== ''
            && version_compare($latestVersion, $currentVersion, '>');
        $status['current_version'] = $currentVersion;
        $status['last_check_ts'] = time();
        $status['last_check_time'] = date('Y-m-d H:i:s');

        // Preserve admin panel toggle; only set default if not yet defined
        $status['auto_update_enabled'] ??= (bool) $this->config->get('auto_update', true);

        $this->saveStatus($status);

        if ($error !== '') {
            $this->logError('Update check failed: ' . $error);
        }

        return [
            'available' => $status['update_available'],
            'latest_version' => $latestVersion,
            'download_url' => (string) ($status['latest_download_url'] ?? ''),
            'release_notes' => (string) ($status['latest_release_notes'] ?? ''),
            'published_at' => (string) ($status['latest_published_at'] ?? ''),
            'error' => $error,
        ];
    }

    /**
     * Get the current application version from the VERSION file.
     */
    public function getCurrentVersion(): string
    {
        $versionFile = dirname(__DIR__, 2) . '/VERSION';
        if (!file_exists($versionFile)) {
            return 'unknown';
        }

        return trim((string) file_get_contents($versionFile));
    }

    /**
     * If auto_update is enabled and an update is available, trigger it.
     *
     * Checks both the status file toggle (admin panel) and the config file setting.
     * The status file toggle takes precedence as it reflects the user's latest choice.
     */
    public function maybeAutoUpdate(): void
    {
        $status = $this->loadStatus();

        // Status file toggle (set via admin panel) takes precedence over config
        $autoUpdate = $status['auto_update_enabled'] ?? (bool) $this->config->get('auto_update', true);
        if (!$autoUpdate) {
            return;
        }

        if (!($status['update_available'] ?? false)) {
            return;
        }

        $downloadUrl = $status['latest_download_url'] ?? '';
        $targetVersion = $status['latest_version'] ?? '';

        if ($downloadUrl === '' || $targetVersion === '') {
            return;
        }

        // Don't auto-update if an update is already in progress
        if ($this->isUpdateInProgress($status)) {
            return;
        }

        try {
            $manager = new UpdateManager($this->config);
            $manager->update($targetVersion, $downloadUrl);
        } catch (\Throwable $e) {
            // Log but don't crash
            $this->logError('Auto-update failed: ' . $e->getMessage());
        }
    }

    /**
     * Get the path to the update status JSON file.
     */
    public function getStatusFilePath(): ?string
    {
        $dbPath = (string) $this->config->get('db_path', '');
        $dataDir = $dbPath !== '' ? dirname($dbPath) : dirname(__DIR__, 2) . '/data';

        if (!is_dir($dataDir)) {
            return null;
        }

        return $dataDir . '/update_status.json';
    }

    /**
     * Load the update status from the JSON file.
     *
     * @return array<string, mixed>
     */
    public function loadStatus(): array
    {
        $file = $this->getStatusFilePath();
        if ($file === null || !file_exists($file)) {
            return $this->getDefaultStatus();
        }

        $data = @json_decode((string) file_get_contents($file), true);
        if (!is_array($data)) {
            return $this->getDefaultStatus();
        }

        return $data;
    }

    /**
     * Save the update status to the JSON file.
     *
     * @param array<string, mixed> $data
     */
    public function saveStatus(array $data): void
    {
        $file = $this->getStatusFilePath();
        if ($file === null) {
            return;
        }

        // Swap the file in one step: a reader that catches it half written would
        // fall back to the defaults and forget the auto-update setting.
        $json = (string) json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
        $tmpFile = $file . '.' . bin2hex(random_bytes(4));
        if (@file_put_contents($tmpFile, $json) !== strlen($json) || !@rename($tmpFile, $file)) {
            @unlink($tmpFile);
            @file_put_contents($file, $json, LOCK_EX);
        }
    }

    /**
     * Validate that a download URL is safe (HTTPS, GitHub domain).
     */
    private function isValidDownloadUrl(string $url): bool
    {
        if (!str_starts_with($url, 'https://')) {
            return false;
        }

        $host = parse_url($url, PHP_URL_HOST);
        if (!is_string($host)) {
            return false;
        }

        $allowedHosts = ['github.com', 'api.github.com', 'codeload.github.com'];
        return in_array($host, $allowedHosts, true);
    }

    /**
     * Check if an update is currently in progress (with stale timeout).
     *
     * @param array<string, mixed> $status
     */
    private function isUpdateInProgress(array $status): bool
    {
        if (!($status['update_in_progress'] ?? false)) {
            return false;
        }

        $since = (int) ($status['update_in_progress_since'] ?? 0);
        if ($since > 0 && (time() - $since) > self::STALE_LOCK_TIMEOUT) {
            return false; // Lock is stale
        }

        return true;
    }

    /**
     * Get the default status structure.
     *
     * @return array<string, mixed>
     */
    private function getDefaultStatus(): array
    {
        return [
            'current_version' => $this->getCurrentVersion(),
            'last_check_ts' => 0,
            'last_check_time' => null,
            'latest_version' => '',
            'latest_download_url' => '',
            'latest_release_notes' => '',
            'latest_published_at' => '',
            'update_available' => false,
            'auto_update_enabled' => (bool) $this->config->get('auto_update', true),
            'update_in_progress' => false,
            'update_in_progress_since' => null,
            'etag' => '',
            'last_update' => null,
            'history' => [],
            'errors' => [],
        ];
    }

    /**
     * Log an update error to the status file.
     */
    private function logError(string $message): void
    {
        $status = $this->loadStatus();
        if (!isset($status['errors']) || !is_array($status['errors'])) {
            $status['errors'] = [];
        }

        array_unshift($status['errors'], [
            'time' => date('Y-m-d H:i:s'),
            'message' => $message,
        ]);

        // Keep only last 20 errors
        $status['errors'] = array_slice($status['errors'], 0, 20);
        $this->saveStatus($status);
    }
}
