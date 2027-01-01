<?php

declare(strict_types=1);

/**
 * Proves that parallel processes never send a queued report twice.
 *
 * Starts a local fake API and 12 PHP processes that all work on the same queue
 * of 200 rows from 40 IPs. Exactly 40 reports must arrive. In a second scenario
 * the process that is sending gets killed; the others must finish the queue,
 * and only the report that was under way may arrive twice.
 *
 * Usage: php tests/e2e-queue-concurrency.php [runs]
 * HONEYPOT_SRC=/path/to/src tests another version of the code.
 */

const ROWS = 200;
const IPS = 40;
const WORKERS = 12;

$src = getenv('HONEYPOT_SRC') ?: dirname(__DIR__) . '/src';

// Fake API: one line per request
if (PHP_SAPI === 'cli-server') {
    file_put_contents(getenv('FAKE_API_LOG'), json_encode($_POST) . "\n", FILE_APPEND | LOCK_EX);
    usleep(20000);
    http_response_code(201);
    echo '{"success":true}';
    return;
}

spl_autoload_register(static function (string $class) use ($src): void {
    $file = $src . '/' . str_replace('\\', '/', substr($class, strlen('ReportedIp\\Honeypot\\'))) . '.php';
    if (is_file($file)) {
        require $file;
    }
});

use ReportedIp\Honeypot\Api\WebCronProcessor;
use ReportedIp\Honeypot\Core\Config;
use ReportedIp\Honeypot\Persistence\Database;

// Worker: behaves like a busy PHP-FPM process, one queue run per page visit
if (($argv[1] ?? '') === 'worker') {
    [, , $dbPath, $port] = $argv;
    $config = new Config([
        'api_key'           => str_repeat('a', 64),
        'api_url'           => "http://127.0.0.1:{$port}/report",
        'db_path'           => $dbPath,
        'report_rate_limit' => 1000,
    ]);
    for ($visit = 0; $visit < 60; $visit++) {
        $db = new Database($dbPath);
        (new WebCronProcessor($db, $config))->process();
        $db = null;
        usleep(random_int(1000, 50000));
    }
    exit(0);
}

$runs = (int) ($argv[1] ?? 3);
$failures = 0;

foreach (['parallel', 'killed sender'] as $scenario) {
    for ($run = 1; $run <= $runs; $run++) {
        $dir = sys_get_temp_dir() . '/honeypot_concurrency_' . uniqid();
        mkdir($dir);
        $log = $dir . '/requests.log';
        touch($log);

        $db = new Database($dir . '/honeypot.sqlite');
        $db->initialize();
        for ($i = 0; $i < ROWS; $i++) {
            $db->insert('honeypot_logs', [
                'ip'             => '45.134.26.' . ($i % IPS + 1),
                'categories'     => '18,31',
                'comment'        => 'queued detection ' . $i,
                'request_uri'    => '/wp-login.php',
                'request_method' => 'POST',
            ]);
        }

        // Ask the system: Windows reserves whole port ranges
        $probe = stream_socket_server('tcp://127.0.0.1:0');
        $port = (int) substr(strrchr((string) stream_socket_get_name($probe, false), ':'), 1);
        fclose($probe);
        $null = ['file', PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null', 'w'];
        $server = proc_open(
            [PHP_BINARY, '-S', "127.0.0.1:{$port}", __FILE__],
            [1 => $null, 2 => $null],
            $pipes,
            null,
            ['FAKE_API_LOG' => $log] + getenv()
        );
        while (!$fp = @fsockopen('127.0.0.1', $port)) {
            usleep(50000);
        }
        fclose($fp);

        $start = static fn () => proc_open(
            [PHP_BINARY, __FILE__, 'worker', $dir . '/honeypot.sqlite', (string) $port],
            [1 => $null, 2 => ['file', $dir . '/worker-errors.log', 'a']],
            $pipes
        );

        $workers = [];
        if ($scenario === 'killed sender') {
            // Alone at first, so it is certain to hold the lock when it dies
            $victim = $start();
            while (count(file($log)) < 10) {
                usleep(5000);
            }
            proc_terminate($victim, 9);
            proc_close($victim);
        }
        for ($i = 0; $i < WORKERS; $i++) {
            $workers[] = $start();
        }
        array_map('proc_close', $workers);
        proc_terminate($server);
        proc_close($server);

        $reports = count(file($log));
        $ips = count(array_unique(array_map(static fn (string $l): string => json_decode($l, true)['ip'], file($log))));
        $pending = (int) $db->query('SELECT COUNT(*) FROM honeypot_logs WHERE sent = 0')->fetchColumn();
        $counted = json_decode((string) @file_get_contents($dir . '/cron_status.json'), true)['total_sent'] ?? 0;
        $errors = trim((string) file_get_contents($dir . '/worker-errors.log'));

        $ok = $ips === IPS && $pending === 0 && $errors === ''
            && ($scenario === 'parallel' ? $reports === IPS && $counted === IPS : $reports <= IPS + 1);
        $failures += $ok ? 0 : 1;
        printf(
            "%s  %-13s run %d: %d reports for %d IPs, %d rows pending, %d counted in cron_status.json %s\n",
            $ok ? 'OK  ' : 'FAIL',
            $scenario,
            $run,
            $reports,
            $ips,
            $pending,
            $counted,
            $errors
        );

        $db = null;
        array_map('unlink', glob($dir . '/*') ?: []);
        rmdir($dir);
    }
}

exit($failures === 0 ? 0 : 1);
