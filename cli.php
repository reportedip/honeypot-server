<?php

declare(strict_types=1);

/**
 * reportedip-honeypot-server CLI Tool
 *
 * Usage:
 *   php cli.php <command> [options]
 *
 * Commands:
 *   stats                          Show attack statistics
 *   process-queue                  Send pending reports to API
 *   cleanup [--days=90]            Remove old log, visitor and capture entries
 *   whitelist-add <ip> [desc]      Add an IP address or range to the whitelist
 *   whitelist-remove <ip>          Remove it from the whitelist
 *   whitelist-list                 Show all whitelist entries
 *   test-api                       Test API connectivity
 *   check-update                   Check for new versions
 *   update [--rollback]            Apply the available update or restore the last backup
 */

if (PHP_SAPI !== 'cli') {
    echo 'This script must be run from the command line.';
    exit(1);
}

$baseDir = __DIR__;

// Autoloader
$autoloader = $baseDir . '/vendor/autoload.php';
if (file_exists($autoloader)) {
    require $autoloader;
}

// PSR-4 fallback — always registered, even alongside Composer.
// A stale Composer classmap (vendor/ is protected during self-updates)
// would otherwise miss classes added in newer releases.
spl_autoload_register(static function (string $class) use ($baseDir): void {
    $prefix = 'ReportedIp\\Honeypot\\';
    $len = strlen($prefix);
    if (strncmp($prefix, $class, $len) !== 0) {
        return;
    }
    $relativeClass = substr($class, $len);
    $file = $baseDir . '/src/' . str_replace('\\', '/', $relativeClass) . '.php';
    if (file_exists($file)) {
        require $file;
    }
});

use ReportedIp\Honeypot\Admin\Html;
use ReportedIp\Honeypot\Api\QueueRunner;
use ReportedIp\Honeypot\Api\ReportClient;
use ReportedIp\Honeypot\Core\Config;
use ReportedIp\Honeypot\Persistence\Cleanup;
use ReportedIp\Honeypot\Persistence\Database;
use ReportedIp\Honeypot\Persistence\Logger;
use ReportedIp\Honeypot\Persistence\Whitelist;
use ReportedIp\Honeypot\Update\UpdateChecker;
use ReportedIp\Honeypot\Update\UpdateManager;

$command = $argv[1] ?? 'help';

// Works before the installation as well
if (in_array($command, ['help', '--help', '-h'], true)) {
    showHelp();
    exit(0);
}

// Load configuration
$configPath = $baseDir . '/config/config.php';
if (!file_exists($configPath)) {
    fwrite(STDERR, "Error: Configuration not found. Open the website in your browser to run the web installer.\n");
    exit(1);
}

$config = Config::fromFile($configPath);
$db = new Database($config->get('db_path', $baseDir . '/data/honeypot.sqlite'));
$db->initialize();

switch ($command) {
    case 'stats':
        commandStats($db, $config);
        break;

    case 'process-queue':
        commandProcessQueue($db, $config);
        break;

    case 'cleanup':
        $days = getOption($argv, '--days', '90');
        if (!ctype_digit($days) || (int) $days < 1) {
            fwrite(STDERR, "Error: --days needs a whole number of at least 1, e.g. --days 30\n");
            exit(1);
        }
        commandCleanup($db, $config, (int) $days);
        break;

    case 'whitelist-add':
        $ip = $argv[2] ?? null;
        $description = $argv[3] ?? '';
        if ($ip === null) {
            fwrite(STDERR, "Usage: php cli.php whitelist-add <ip> [description]\n");
            exit(1);
        }
        commandWhitelistAdd($db, $ip, $description);
        break;

    case 'whitelist-remove':
        $ip = $argv[2] ?? null;
        if ($ip === null) {
            fwrite(STDERR, "Usage: php cli.php whitelist-remove <ip>\n");
            exit(1);
        }
        commandWhitelistRemove($db, $ip);
        break;

    case 'whitelist-list':
        commandWhitelistList($db);
        break;

    case 'test-api':
        commandTestApi($config);
        break;

    case 'check-update':
        commandCheckUpdate($config);
        break;

    case 'update':
        $rollback = in_array('--rollback', $argv, true);
        commandUpdate($config, $rollback);
        break;

    default:
        fwrite(STDERR, "Error: Unknown command: {$command}\n");
        showHelp();
        exit(1);
}

exit(0);

// ---- Command Implementations ----

function commandStats(Database $db, Config $config): void
{
    $logger = new Logger($db, $config);
    $stats = $logger->getStats();

    echo "\n";
    echo "=== Honeypot Statistics ===\n\n";
    echo sprintf("  Total events:    %d\n", $stats['total']);
    echo sprintf("  Today:           %d\n", $stats['today']);
    echo sprintf("  Unique IPs:      %d\n", $stats['unique_ips']);
    echo sprintf("  Pending reports: %d\n", $stats['pending']);

    if (!empty($stats['top_ips'])) {
        echo "\n  Top 10 IPs:\n";
        foreach ($stats['top_ips'] as $row) {
            echo sprintf("    %-18s %s\n", $row['ip'], Html::count((int) $row['cnt'], 'event'));
        }
    }

    if (!empty($stats['top_categories'])) {
        echo "\n  Top 10 Categories:\n";
        foreach ($stats['top_categories'] as $row) {
            echo sprintf("    %-20s %s\n", $row['categories'], Html::count((int) $row['cnt'], 'event'));
        }
    }

    echo "\n";
}

function commandProcessQueue(Database $db, Config $config): void
{
    $pending = (int) $db->query('SELECT COUNT(*) FROM honeypot_logs WHERE sent = 0')->fetchColumn();
    echo sprintf("Queue size: %s\n", Html::count($pending, 'pending report'));

    // Stop before the next run of the recommended 5-minute cron job starts
    $result = (new QueueRunner($db, $config))->run('cron', 240);

    if ($result === null) {
        echo "Another process is already working on the queue.\n";
    } else {
        echo sprintf(
            "Processed: %d sent, %d failed, %d skipped\n",
            $result['sent'],
            $result['failed'],
            $result['skipped']
        );

        if ($result['whitelisted'] > 0) {
            echo sprintf("Whitelisted locally, because the API exempts them: %s\n", Html::count((int) $result['whitelisted'], 'IP'));
        }

        if ($result['errors'] !== []) {
            echo "\nErrors:\n";
            foreach ($result['errors'] as $error) {
                echo sprintf("  - %s\n", $error);
            }
            echo "\nSee data/api_errors.log for full details.\n";
        }

        $keyProblem = ReportClient::getKeyProblem($config);
        if ($keyProblem !== null) {
            echo sprintf(
                "The API has refused your Community Access Key since %s: %s\n",
                date('Y-m-d H:i', $keyProblem['since']),
                $keyProblem['message']
            );
        }

        if ($result['remaining'] > 0) {
            echo sprintf("Remaining: %s\n", Html::count((int) $result['remaining'], 'pending report'));
        }

        printCleanup($result['cleanup'] ?? []);
    }

    // Cron mode has no web request that would do this. Last step, because an
    // automatic update replaces the files this script is running from.
    try {
        (new UpdateChecker($config))->maybeCheck();
    } catch (\Throwable $e) {
        fwrite(STDERR, sprintf("Update check failed: %s\n", $e->getMessage()));
    }
}

function commandCleanup(Database $db, Config $config, int $days): void
{
    echo sprintf("Removing entries older than %s.\n", Html::count($days, 'day'));
    printCleanup((new Cleanup($db, $config))->run($days));
}

/**
 * @param array<string, int> $removed Result of Cleanup::run().
 */
function printCleanup(array $removed): void
{
    foreach (array_filter($removed) as $what => $count) {
        echo sprintf("Cleanup: %d %s\n", $count, $what);
    }
}

function commandWhitelistAdd(Database $db, string $ip, string $description): void
{
    if (!Whitelist::isIpOrRange($ip)) {
        fwrite(STDERR, "Error: {$ip} is not an address such as 192.0.2.10 or a range such as 192.0.2.0/24\n");
        exit(1);
    }

    $whitelist = new Whitelist($db);
    $whitelist->add($ip, $description);
    echo "Added to whitelist: {$ip}\n";
}

function commandWhitelistRemove(Database $db, string $ip): void
{
    $whitelist = new Whitelist($db);
    if (!$whitelist->remove($ip)) {
        fwrite(STDERR, "Not on the whitelist: {$ip}\n");
        exit(1);
    }
    echo "Removed from whitelist: {$ip}\n";
}

function commandWhitelistList(Database $db): void
{
    $whitelist = new Whitelist($db);
    $entries = $whitelist->getAll();

    if (empty($entries)) {
        echo "Whitelist is empty.\n";
        return;
    }

    echo "\n=== Whitelist ===\n\n";
    echo sprintf("  %-18s %-8s %-20s %-22s %s\n", 'IP Address', 'Active', 'Added', 'Expires', 'Description');
    echo "  " . str_repeat('-', 95) . "\n";

    foreach ($entries as $entry) {
        $expiresAt = (string) ($entry['expires_at'] ?? '');
        $isExpired = $expiresAt !== '' && strtotime($expiresAt) <= time();

        echo sprintf(
            "  %-18s %-8s %-20s %-22s %s\n",
            $entry['ip_address'],
            $entry['is_active'] ? 'Yes' : 'No',
            $entry['added_date'],
            $expiresAt === '' ? 'never' : $expiresAt . ($isExpired ? ' (expired)' : ''),
            $entry['description'] ?? ''
        );
    }

    echo "\n";
}

function commandTestApi(Config $config): void
{
    $apiKey = $config->get('api_key', '');
    $apiUrl = $config->get('api_url', '');

    echo "Testing API connectivity...\n";
    echo sprintf("  URL: %s\n", $apiUrl);
    echo sprintf("  Key: %s...%s\n",
        substr($apiKey, 0, 8),
        strlen($apiKey) > 8 ? substr($apiKey, -4) : ''
    );

    if (empty($apiKey)) {
        echo "  Error: No Community Access Key configured.\n";
        exit(1);
    }

    if (!extension_loaded('curl')) {
        echo "  Error: cURL extension not loaded.\n";
        exit(1);
    }

    // Test connectivity with a HEAD-like request
    $ch = curl_init();
    $curlOpts = [
        CURLOPT_URL            => $apiUrl,
        CURLOPT_NOBODY         => true,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT        => 10,
        CURLOPT_CONNECTTIMEOUT => 5,
        CURLOPT_HTTPHEADER     => [
            'X-Key: ' . $apiKey,
            'User-Agent: ' . ReportClient::getUserAgent(),
        ],
    ];

    $caBundle = $config->get('ca_bundle', '');
    if ($caBundle !== '' && file_exists($caBundle)) {
        $curlOpts[CURLOPT_CAINFO] = $caBundle;
    }

    curl_setopt_array($ch, $curlOpts);

    curl_exec($ch);
    $httpCode = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $error = curl_error($ch);

    if (!empty($error)) {
        echo sprintf("  Connection failed: %s\n", $error);
        exit(1);
    }

    echo sprintf("  HTTP Status: %d\n", $httpCode);

    if ($httpCode === 401 || $httpCode === 403) {
        echo "  The API refuses this Community Access Key.\n";
        exit(1);
    }
    if ($httpCode >= 200 && $httpCode < 500) {
        echo "  The API is reachable. Whether it accepts the key shows with the first report.\n";
    } else {
        echo "  Warning: Unexpected response code.\n";
    }
}

/**
 * Extract "--option=value" or "--option value" from argv.
 *
 * An option without a value comes back as an empty string.
 */
function getOption(array $argv, string $option, string $default): string
{
    foreach ($argv as $i => $arg) {
        if ($arg === $option) {
            return $argv[$i + 1] ?? '';
        }
        if (str_starts_with($arg, $option . '=')) {
            return substr($arg, strlen($option) + 1);
        }
    }
    return $default;
}

function commandCheckUpdate(Config $config): void
{
    $checker = new UpdateChecker($config);
    $currentVersion = $checker->getCurrentVersion();

    echo "\n";
    echo "=== Update Check ===\n\n";
    echo sprintf("  Current version: %s\n", $currentVersion);
    echo "  Checking GitHub for updates...\n";

    try {
        $result = $checker->forceCheck();
    } catch (\Throwable $e) {
        echo sprintf("  Error: %s\n\n", $e->getMessage());
        exit(1);
    }

    if ($result['error'] !== '') {
        echo sprintf("  Check failed: %s\n", $result['error']);
    }

    if ($result['available']) {
        echo sprintf("  Latest version:  %s (update available!)\n", $result['latest_version']);
        echo sprintf("  Published:       %s\n", $result['published_at'] !== '' ? substr($result['published_at'], 0, 10) : 'unknown');
        if ($result['release_notes'] !== '') {
            echo "\n  Release Notes:\n";
            foreach (explode("\n", $result['release_notes']) as $line) {
                echo "    " . $line . "\n";
            }
        }
        echo "\n  Run 'php cli.php update' to apply the update.\n";
    } elseif ($result['error'] === '') {
        echo "  You are running the latest version.\n";
    }
    echo "\n";

    if ($result['error'] !== '') {
        exit(1);
    }
}

function commandUpdate(Config $config, bool $rollback): void
{
    $manager = new UpdateManager($config);

    if ($rollback) {
        $backups = $manager->getBackups();
        if (empty($backups)) {
            echo "No backups available for rollback.\n";
            exit(1);
        }

        $latest = $backups[0];
        echo sprintf("Rolling back to backup: %s (version %s)\n", $latest['name'], $latest['version']);

        $result = $manager->rollback($latest['path']);
        echo $result['message'] . "\n";
        exit($result['success'] ? 0 : 1);
    }

    $checker = new UpdateChecker($config);
    echo "Checking for updates...\n";
    $check = $checker->forceCheck();
    if ($check['error'] !== '') {
        echo sprintf("Check failed: %s\n", $check['error']);
    }
    if (!$check['available']) {
        if ($check['error'] !== '') {
            exit(1);
        }
        echo "Already running the latest version.\n";
        exit(0);
    }

    $downloadUrl = $check['download_url'];
    $targetVersion = $check['latest_version'];

    if ($downloadUrl === '' || $targetVersion === '') {
        echo "Error: Missing download URL or target version.\n";
        exit(1);
    }

    echo "\n=== Self-Update ===\n\n";
    echo sprintf("  From: %s\n", $checker->getCurrentVersion());
    echo sprintf("  To:   %s\n\n", $targetVersion);

    // Preflight
    echo "  Running preflight checks...\n";
    $preflight = $manager->preflightCheck();
    if (!empty($preflight['errors'])) {
        echo "  Preflight FAILED:\n";
        foreach ($preflight['errors'] as $error) {
            echo "    - " . $error . "\n";
        }
        exit(1);
    }
    echo "  Preflight OK.\n";

    echo "  Downloading update...\n";
    $result = $manager->update($targetVersion, $downloadUrl);

    if ($result['success']) {
        echo "  " . $result['message'] . "\n";
        if ($result['backup_path'] !== '') {
            echo sprintf("  Backup saved to: %s\n", $result['backup_path']);
        }
    } else {
        echo "  Update FAILED: " . $result['message'] . "\n";
        if (!empty($result['errors'])) {
            foreach ($result['errors'] as $error) {
                echo "    - " . $error . "\n";
            }
        }
        exit(1);
    }

    echo "\n";
}

function showHelp(): void
{
    echo "\n";
    echo "reportedip-honeypot-server CLI\n\n";
    echo "Usage: php cli.php <command> [options]\n\n";
    echo "Commands:\n";
    echo "  stats                          Show attack statistics\n";
    echo "  process-queue                  Send pending reports to API\n";
    echo "  cleanup [--days=N]             Remove old log, visitor and capture entries (default 90)\n";
    echo "  whitelist-add <ip> [desc]      Add an IP address or range to the whitelist\n";
    echo "  whitelist-remove <ip>          Remove it from the whitelist\n";
    echo "  whitelist-list                 Show all whitelist entries\n";
    echo "  test-api                       Test API connectivity\n";
    echo "  check-update                   Check for new versions\n";
    echo "  update                         Apply available update\n";
    echo "  update --rollback              Restore most recent backup and turn auto-update off\n";
    echo "  help                           Show this help message\n";
    echo "\n";
}
