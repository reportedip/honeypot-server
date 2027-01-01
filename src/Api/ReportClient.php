<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Api;

use ReportedIp\Honeypot\Core\Config;
use ReportedIp\Honeypot\Core\Version;

/**
 * HTTP client for the reportedip.com API.
 *
 * Sends IP abuse reports with automatic rate limiting and exponential
 * backoff. Every answer that is not about the single report counts as a
 * temporary failure: the report stays queued (see isPermanentRejection()).
 *
 * The backoff state is persisted to disk so it survives between requests
 * and processes — under the web-cron model a fresh client is built on every
 * page visit, so an in-memory-only backoff would never take effect and the
 * server would keep hammering an already overloaded API (retry storm).
 */
final class ReportClient
{
    private const BASE_BACKOFF_SECONDS = 5;
    private const MAX_BACKOFF_SECONDS = 300;

    /** A refused key needs the operator: start slower and wait up to an hour. */
    private const KEY_BASE_BACKOFF_SECONDS = 60;
    private const KEY_MAX_BACKOFF_SECONDS = 3600;

    /**
     * Highest category ID every reportedip.com deployment is known to accept.
     *
     * The API validates each reported ID against its own catalogue and rejects
     * the ENTIRE report with HTTP 400 (`rest_invalid_param`) as soon as one ID
     * is unknown to it — so a single honeypot-only category (59-63, added with
     * the high-interaction traps) used to drop the whole detection. IDs up to
     * this bound have existed since API v2 and are safe as a retry payload.
     */
    private const CORE_CATEGORY_MAX = 58;

    private Config $config;

    /** @var int[] Timestamps of recent requests for rate limiting */
    private array $requestTimestamps = [];

    private int $currentBackoff = 0;
    private int $backoffUntil = 0;

    /** @var array{since: int, http_code: int, message: string}|null */
    private ?array $keyProblem = null;

    /** @var string|null Last error message for debugging */
    private ?string $lastError = null;

    /** @var int|null HTTP status code of the most recent API response */
    private ?int $lastHttpCode = null;

    /** @var string Body of the most recent API response */
    private string $lastResponseBody = '';

    /**
     * @param bool $visitorWaits True when a visitor still waits for this process.
     *                           Otherwise a slow API gets its time: giving up
     *                           early sends the same report again and again.
     */
    public function __construct(Config $config, private readonly bool $visitorWaits = false)
    {
        $this->config = $config;
        $this->loadBackoffState();
        $this->loadRateLimitState();
    }

    /**
     * Get the User-Agent string carrying the current application version.
     */
    public static function getUserAgent(): string
    {
        return 'reportedip-honeypot-server/' . Version::current();
    }

    /**
     * Get the last error message from the most recent report() call.
     */
    public function getLastError(): ?string
    {
        return $this->lastError;
    }

    /**
     * Tell whether and since when the API refuses the Community Access Key.
     *
     * Set by the answers 401, 402 and 403, cleared by the next accepted report
     * and by entering another key. The message comes from the API: escape it.
     *
     * @return array{since: int, http_code: int, message: string}|null
     */
    public static function getKeyProblem(Config $config): ?array
    {
        return (new self($config))->keyProblem;
    }

    /**
     * Check if the most recent report() call was permanently rejected
     * by the API (e.g. whitelisted IP). Such entries must not be retried.
     */
    public function wasPermanentlyRejected(): bool
    {
        return $this->lastHttpCode !== null
            && self::isPermanentRejection($this->lastHttpCode, $this->lastResponseBody);
    }

    /**
     * Check whether the API rejected the last report because the IP is on its
     * own whitelist (verified search-engine crawlers and the like).
     *
     * Such an IP will be rejected on every future attempt too, so the caller
     * can stop sending reports for it instead of queueing them up again.
     */
    public function wasWhitelistedUpstream(): bool
    {
        return $this->lastHttpCode !== null
            && self::isWhitelistRejection($this->lastHttpCode, $this->lastResponseBody);
    }

    /**
     * Describe the upstream whitelisting of the last rejected report.
     *
     * Falls back to the API's plain message when the structured
     * `whitelist_info` payload is missing, and to a fixed string when the
     * response cannot be parsed at all.
     */
    public function getWhitelistReason(): string
    {
        $data = json_decode($this->lastResponseBody, true);

        if (is_array($data)) {
            $info = $data['data']['whitelist_info'] ?? null;

            if (is_array($info)) {
                $category = trim((string) ($info['category'] ?? ''));
                $reason = trim((string) ($info['reason'] ?? ''));

                $label = implode(': ', array_filter([$category, $reason], static fn (string $v): bool => $v !== ''));

                if ($label !== '') {
                    return mb_substr($label, 0, 200);
                }
            }

            $message = trim((string) ($data['message'] ?? ''));
            if ($message !== '') {
                return mb_substr($message, 0, 200);
            }
        }

        return 'whitelisted upstream';
    }

    /**
     * Detect the API's "IP is whitelisted" rejection.
     *
     * The API answers with HTTP 400 and `code: ip_whitelisted` when the
     * reported IP belongs to a verified crawler or another whitelisted
     * operator — see ReportedIP_Whitelist_Manager::check_whitelist_before_report().
     */
    public static function isWhitelistRejection(int $httpCode, string $responseBody): bool
    {
        if ($httpCode !== 400) {
            return false;
        }

        return stripos($responseBody, 'ip_whitelisted') !== false;
    }

    /**
     * Detect the API's "unknown category" rejection.
     *
     * WordPress answers a failed `validate_callback` with HTTP 400,
     * `code: rest_invalid_param` and the offending parameter name in the message.
     * Only that exact shape warrants a retry with a reduced payload — an
     * invalid key (403) or a malformed IP must not silently be resent.
     */
    public static function isInvalidCategoryRejection(int $httpCode, string $responseBody): bool
    {
        if ($httpCode !== 400) {
            return false;
        }

        if (stripos($responseBody, 'rest_invalid_param') === false) {
            return false;
        }

        return stripos($responseBody, 'categories') !== false;
    }

    /**
     * Reduce a category list to the IDs every API deployment accepts.
     *
     * Used as the retry payload after an "unknown category" rejection: the
     * detection is still reported, just without the categories this API does
     * not know yet. Returns an empty string when nothing is left — there is
     * then no point in retrying.
     */
    public static function stripUnsupportedCategories(string $categories): string
    {
        $kept = [];

        foreach (explode(',', $categories) as $raw) {
            $raw = trim($raw);

            if ($raw === '' || !ctype_digit($raw)) {
                continue;
            }

            $id = (int) $raw;

            if ($id >= 1 && $id <= self::CORE_CATEGORY_MAX) {
                $kept[] = $id;
            }
        }

        return implode(',', array_unique($kept));
    }

    /**
     * Whether the answer condemns this one report, so that sending it again can
     * never succeed: the IP is whitelisted or not a valid address, or the
     * payload is too large (413) or cannot be processed (422).
     *
     * Everything else says something about the key, the account, the address of
     * the API or its current state. Once that is solved the report is welcome.
     */
    public static function isPermanentRejection(int $httpCode, string $responseBody): bool
    {
        return $httpCode === 413
            || $httpCode === 422
            || self::isWhitelistRejection($httpCode, $responseBody)
            || self::isInvalidIpRejection($httpCode, $responseBody);
    }

    /**
     * Detect the API's "this is not a valid IP" rejection.
     *
     * WordPress lists the refused parameters as keys of `data.params`.
     */
    private static function isInvalidIpRejection(int $httpCode, string $responseBody): bool
    {
        if ($httpCode !== 400) {
            return false;
        }

        $data = json_decode($responseBody, true);

        return is_array($data)
            && ($data['code'] ?? '') === 'rest_invalid_param'
            && (isset($data['data']['params']['ip'])
                || preg_match('/: (?:.*, )?ip(?:,|$)/', (string) ($data['message'] ?? '')) === 1);
    }

    /**
     * Report an IP address to the reportedip.com API.
     *
     * @param string $ip         The IP to report.
     * @param string $categories Comma-separated category IDs.
     * @param string $comment    Description of the detected threat.
     * @return bool True if the report was accepted.
     */
    public function report(string $ip, string $categories, string $comment): bool
    {
        $this->lastError = null;
        $this->lastHttpCode = null;
        $this->lastResponseBody = '';

        if ($this->isRateLimited()) {
            $this->lastError = 'Local rate limit exceeded';
            $this->logApiError($ip, 0, 'Local rate limit exceeded', '');
            return false;
        }

        if ($this->isBackedOff()) {
            $this->lastError = sprintf('Backoff active until %s', date('H:i:s', $this->backoffUntil));
            return false;
        }

        $apiUrl = $this->config->get('api_url', 'https://reportedip.com/wp-json/reportedip/v2/report');
        $apiKey = $this->config->get('api_key', '');

        if (empty($apiKey)) {
            $this->lastError = 'No Community Access Key configured';
            $this->logApiError($ip, 0, 'No Community Access Key configured', '');
            return false;
        }

        return $this->send($apiUrl, $apiKey, $ip, $categories, $comment, true);
    }

    /**
     * Perform a single report request and evaluate the response.
     *
     * @param bool $allowCategoryRetry Whether an "unknown category" rejection
     *                                 may be retried once without the
     *                                 categories this API does not know.
     */
    private function send(
        string $apiUrl,
        string $apiKey,
        string $ip,
        string $categories,
        string $comment,
        bool $allowCategoryRetry
    ): bool {
        $postFields = http_build_query([
            'ip'         => $ip,
            'categories' => $categories,
            'comment'    => $comment,
        ]);

        $ch = curl_init();
        if ($ch === false) {
            $this->lastError = 'cURL init failed';
            $this->logApiError($ip, 0, 'cURL init failed', '');
            return false;
        }

        $curlOpts = [
            CURLOPT_URL            => $apiUrl,
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => $postFields,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => $this->visitorWaits ? 8 : 30,
            CURLOPT_CONNECTTIMEOUT => $this->visitorWaits ? 3 : 10,
            CURLOPT_HTTPHEADER     => [
                'X-Key: ' . $apiKey,
                'Content-Type: application/x-www-form-urlencoded',
                'User-Agent: ' . self::getUserAgent(),
                'X-Honeypot-Version: ' . Version::current(),
            ],
        ];

        // Use bundled CA cert if system CA is unavailable
        $caBundle = $this->config->get('ca_bundle', '');
        if ($caBundle !== '' && file_exists($caBundle)) {
            $curlOpts[CURLOPT_CAINFO] = $caBundle;
        }

        curl_setopt_array($ch, $curlOpts);

        $response = curl_exec($ch);
        $httpCode = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $curlError = curl_error($ch);

        $this->lastHttpCode = $httpCode;
        $this->lastResponseBody = (string) $response;
        $this->trackRequest();

        // Handle cURL errors (timeout, connection refused, …) — the API is
        // unreachable/overloaded, so back off instead of retrying immediately.
        if ($curlError !== '') {
            $this->lastError = sprintf('cURL error: %s', $curlError);
            $this->logApiError($ip, 0, $curlError, '');
            $this->applyBackoff();
            return false;
        }

        // Handle rate limiting from the API
        if ($httpCode === 429) {
            $this->lastError = 'API rate limited (429)';
            $this->logApiError($ip, 429, 'Rate limited by API', (string) $response);
            $this->applyBackoff();
            return false;
        }

        // Reset backoff on successful request
        if ($httpCode >= 200 && $httpCode < 300) {
            $this->resetBackoff();
            return true;
        }

        // An API that does not know one of the reported categories rejects the
        // WHOLE report (HTTP 400, rest_invalid_param), today and tomorrow.
        // Retry once with only the categories every deployment accepts; better
        // a report with fewer categories than none at all.
        if ($allowCategoryRetry && self::isInvalidCategoryRejection($httpCode, (string) $response)) {
            $reduced = self::stripUnsupportedCategories($categories);

            if ($reduced !== '' && $reduced !== $categories && !$this->isRateLimited()) {
                $this->logApiError(
                    $ip,
                    $httpCode,
                    sprintf('Unknown categories rejected, retrying with %s', $reduced),
                    (string) $response
                );

                return $this->send($apiUrl, $apiKey, $ip, $reduced, $comment, false);
            }
        }

        // Log all other errors
        $this->lastError = sprintf('HTTP %d: %s', $httpCode, substr((string) $response, 0, 200));
        $this->logApiError($ip, $httpCode, 'API request failed', (string) $response);

        if (in_array($httpCode, [401, 402, 403], true)) {
            $this->keyProblem = [
                'since'     => $this->keyProblem['since'] ?? time(),
                'http_code' => $httpCode,
                'message'   => self::describeRefusal($httpCode, (string) $response),
            ];
        }

        // Everything that stays queued gets a backoff. Final rejections do not,
        // the queue drops those entries.
        if (!$this->wasPermanentlyRejected()) {
            $this->applyBackoff();
        }

        return false;
    }

    /**
     * The API's own message for a refused key, or the bare status code.
     */
    private static function describeRefusal(int $httpCode, string $responseBody): string
    {
        $data = json_decode($responseBody, true);
        $message = is_array($data) && is_string($data['message'] ?? null) ? trim(strip_tags($data['message'])) : '';

        return $message !== '' ? mb_substr($message, 0, 200) : 'HTTP ' . $httpCode;
    }

    /**
     * Check if the client is currently rate limited (sliding 60s window).
     *
     * Reloads the persisted timestamps first so the cap is enforced globally
     * across all requests/processes, not just within this single client
     * instance (web-cron builds a fresh client on every page visit).
     */
    public function isRateLimited(): bool
    {
        $limit = (int) $this->config->get('report_rate_limit', 60);

        $this->loadRateLimitState();

        $now = time();
        $windowStart = $now - 60;

        // Prune old timestamps
        $this->requestTimestamps = array_values(array_filter(
            $this->requestTimestamps,
            static function (int $ts) use ($windowStart): bool {
                return $ts >= $windowStart;
            }
        ));

        return count($this->requestTimestamps) >= $limit;
    }

    /**
     * Check if the client is in a backoff period after a transient failure.
     *
     * Public so the queue processor can stop a batch early instead of letting
     * every entry fail individually while the API is known to be unavailable.
     */
    public function isBackedOff(): bool
    {
        return $this->backoffUntil > time();
    }

    /**
     * Unix timestamp until which the client is backed off (0 if none active).
     */
    public function getBackoffUntil(): int
    {
        return $this->backoffUntil;
    }

    /**
     * Apply exponential backoff after a temporary failure and persist it.
     */
    private function applyBackoff(): void
    {
        [$base, $max] = $this->keyProblem === null
            ? [self::BASE_BACKOFF_SECONDS, self::MAX_BACKOFF_SECONDS]
            : [self::KEY_BASE_BACKOFF_SECONDS, self::KEY_MAX_BACKOFF_SECONDS];
        $this->currentBackoff = min(max($this->currentBackoff * 2, $base), $max);

        $this->backoffUntil = time() + $this->currentBackoff;
        $this->persistBackoffState();
    }

    /**
     * Clear backoff and key problem after an accepted report and persist the reset.
     */
    private function resetBackoff(): void
    {
        if ($this->currentBackoff === 0 && $this->backoffUntil === 0 && $this->keyProblem === null) {
            return; // already clear — avoid an unnecessary disk write
        }

        $this->keyProblem = null;

        $this->currentBackoff = 0;
        $this->backoffUntil = 0;
        $this->persistBackoffState();
    }

    /**
     * Record a request timestamp for rate limiting.
     *
     * Performs an atomic read-modify-write under an exclusive file lock so
     * concurrent page visits (each with their own client) accumulate into one
     * shared, globally enforced window instead of overwriting each other.
     */
    private function trackRequest(): void
    {
        $now = time();
        $windowStart = $now - 60;

        $file = $this->getRateLimitFilePath();
        if ($file === null) {
            // No persistent store (e.g. unit tests) — in-memory only
            $this->requestTimestamps[] = $now;
            return;
        }

        $fp = @fopen($file, 'c+');
        if ($fp === false) {
            $this->requestTimestamps[] = $now;
            return;
        }

        if (flock($fp, LOCK_EX)) {
            $stored = $this->decodeTimestamps(stream_get_contents($fp) ?: '');
            $stored[] = $now;
            $stored = array_values(array_filter(
                $stored,
                static function (int $ts) use ($windowStart): bool {
                    return $ts >= $windowStart;
                }
            ));
            $this->requestTimestamps = $stored;

            ftruncate($fp, 0);
            rewind($fp);
            fwrite($fp, json_encode(['timestamps' => $stored]));
            fflush($fp);
            flock($fp, LOCK_UN);
        }

        fclose($fp);
    }

    /**
     * Load the persisted rate-limit window so the cap survives across requests.
     */
    private function loadRateLimitState(): void
    {
        $file = $this->getRateLimitFilePath();
        // A file we cannot write to would throw away the requests counted in memory
        if ($file === null || !is_file($file) || !is_writable($file)) {
            return;
        }

        $this->requestTimestamps = $this->decodeTimestamps(
            (string) @file_get_contents($file)
        );
    }

    /**
     * Decode a JSON rate-limit payload into a list of integer timestamps.
     *
     * @return int[]
     */
    private function decodeTimestamps(string $json): array
    {
        $data = @json_decode($json, true);
        if (is_array($data) && isset($data['timestamps']) && is_array($data['timestamps'])) {
            return array_map('intval', $data['timestamps']);
        }

        return [];
    }

    /**
     * Load the persisted backoff state so it survives across requests/processes.
     */
    private function loadBackoffState(): void
    {
        $file = $this->getBackoffFilePath();
        if ($file === null || !is_file($file)) {
            return;
        }

        $data = @json_decode((string) @file_get_contents($file), true);
        if (!is_array($data)) {
            return;
        }

        if (is_array($data['key_problem'] ?? null)) {
            if (($data['key_hash'] ?? '') !== $this->keyHash()) {
                return; // another key was entered since: try it right away
            }
            $this->keyProblem = [
                'since'     => (int) ($data['key_problem']['since'] ?? 0),
                'http_code' => (int) ($data['key_problem']['http_code'] ?? 0),
                'message'   => (string) ($data['key_problem']['message'] ?? ''),
            ];
        }

        $this->backoffUntil = (int) ($data['backoff_until'] ?? 0);
        $this->currentBackoff = (int) ($data['current_backoff'] ?? 0);
    }

    /**
     * Persist the current backoff state to disk.
     */
    private function persistBackoffState(): void
    {
        $file = $this->getBackoffFilePath();
        if ($file === null) {
            return;
        }

        @file_put_contents(
            $file,
            json_encode([
                'backoff_until'   => $this->backoffUntil,
                'current_backoff' => $this->currentBackoff,
                'key_problem'     => $this->keyProblem,
                'key_hash'        => $this->keyHash(),
                'updated_at'      => date('Y-m-d H:i:s'),
            ], JSON_PRETTY_PRINT | JSON_INVALID_UTF8_SUBSTITUTE),
            LOCK_EX
        );
    }

    /**
     * Recognises the configured key without writing it to the status file.
     */
    private function keyHash(): string
    {
        return substr(hash('sha256', (string) $this->config->get('api_key', '')), 0, 16);
    }

    /**
     * Get the path to the persisted backoff state file.
     *
     * Returns null when no data directory is configured (e.g. in unit tests),
     * keeping the backoff purely in-memory and the filesystem untouched.
     */
    private function getBackoffFilePath(): ?string
    {
        $dataDir = $this->resolveDataDir();

        return $dataDir === null ? null : $dataDir . '/report_backoff.json';
    }

    /**
     * Get the path to the persisted rate-limit window file.
     */
    private function getRateLimitFilePath(): ?string
    {
        $dataDir = $this->resolveDataDir();

        return $dataDir === null ? null : $dataDir . '/report_ratelimit.json';
    }

    /**
     * Resolve the writable data directory, or null when none is available.
     */
    private function resolveDataDir(): ?string
    {
        $dataDir = (string) $this->config->get('data_dir', '');
        if ($dataDir === '') {
            $dbPath = (string) $this->config->get('db_path', '');
            if ($dbPath === '') {
                return null;
            }
            $dataDir = dirname($dbPath);
        }

        return is_dir($dataDir) ? $dataDir : null;
    }

    /**
     * Log an API error to the dedicated error log file.
     */
    private function logApiError(string $ip, int $httpCode, string $error, string $responseBody): void
    {
        $logFile = $this->getErrorLogPath();
        if ($logFile === null) {
            return;
        }

        $responseExcerpt = substr(trim($responseBody), 0, 500);
        $line = sprintf(
            "[%s] IP=%s HTTP=%d Error=%s Response=%s\n",
            date('Y-m-d H:i:s'),
            $ip,
            $httpCode,
            $error,
            $responseExcerpt !== '' ? $responseExcerpt : '(empty)'
        );

        @file_put_contents($logFile, $line, FILE_APPEND | LOCK_EX);
    }

    /**
     * Get the path to the API error log file.
     */
    private function getErrorLogPath(): ?string
    {
        $dataDir = $this->config->get('data_dir', '');
        if ($dataDir === '') {
            // Derive from db_path
            $dbPath = $this->config->get('db_path', '');
            if ($dbPath !== '') {
                $dataDir = dirname($dbPath);
            } else {
                $dataDir = dirname(__DIR__, 2) . '/data';
            }
        }

        if (!is_dir($dataDir)) {
            return null;
        }

        return $dataDir . '/api_errors.log';
    }
}
