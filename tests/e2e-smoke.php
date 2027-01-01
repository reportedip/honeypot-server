<?php

declare(strict_types=1);

/**
 * Smoke test: runs the real entry point in PHP's built-in web server.
 *
 * Works on a temporary copy of the project with its own database. Reports go to
 * a closed local port and no update check is made, so nothing leaves the machine.
 *
 * Usage: php tests/e2e-smoke.php
 */

$root = dirname(__DIR__);
$copy = str_replace('\\', '/', sys_get_temp_dir()) . '/hp_smoke_' . bin2hex(random_bytes(4));
$port = random_int(20000, 40000);
$base = 'http://127.0.0.1:' . $port;
$openTag = '<' . '?php ';
$failed = 0;

function copyTree(string $source, string $target): void
{
    @mkdir($target, 0775, true);
    foreach (array_diff((array) scandir($source), ['.', '..']) as $entry) {
        is_dir("$source/$entry") ? copyTree("$source/$entry", "$target/$entry") : copy("$source/$entry", "$target/$entry");
    }
}

function removeTree(string $dir): void
{
    foreach (array_diff((array) scandir($dir), ['.', '..']) as $entry) {
        is_dir("$dir/$entry") ? removeTree("$dir/$entry") : @unlink("$dir/$entry");
    }
    @rmdir($dir);
}

function check(bool $ok, string $label, string $details = ''): void
{
    global $failed;
    $failed += $ok ? 0 : 1;
    echo ($ok ? '  [PASS] ' : '  [FAIL] ') . $label . ($ok || $details === '' ? '' : ' (' . $details . ')') . "\n";
}

/**
 * @param array<int, mixed> $options Extra cURL options.
 * @return array{status: int, body: string}
 */
function request(string $url, array $options = []): array
{
    $ch = curl_init($url);
    curl_setopt_array($ch, $options + [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_PATH_AS_IS     => true,
        CURLOPT_TIMEOUT        => 20,
        CURLOPT_PROXY          => '',
        CURLOPT_USERAGENT      => 'Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/140.0',
    ]);
    $body = (string) curl_exec($ch);

    return ['status' => (int) curl_getinfo($ch, CURLINFO_HTTP_CODE), 'body' => $body];
}

/** What a visitor must never see; returns the first match. */
function leak(string $body): string
{
    global $copy, $openTag;
    $needles = ['ReportedIp\\', 'honeypot', 'Fatal error', 'Warning</b>', 'Deprecated</b>', 'Stack trace', basename($copy), trim($openTag)];
    foreach ($needles as $needle) {
        if (stripos($body, $needle) !== false) {
            return $needle;
        }
    }

    return '';
}

foreach (['src', 'templates', 'public'] as $dir) {
    copyTree("$root/$dir", "$copy/$dir");
}
copy("$root/VERSION", "$copy/VERSION");
mkdir("$copy/config");
mkdir("$copy/data");

$writeConfig = static function (string $profile) use ($copy, $openTag): void {
    file_put_contents("$copy/config/config.php", $openTag . 'return ' . var_export([
        'api_key'        => str_repeat('0', 64),
        'api_url'        => 'http://127.0.0.1:9/report',
        'cms_profile'    => $profile,
        'admin_path'     => '/_hp_admin',
        'db_path'        => "$copy/data/honeypot.sqlite",
        'queue_mode'     => 'web',
        'auto_update'    => false,
        'tarpit_enabled' => false,
    ], true) . ';');
};
$writeConfig('wordpress');
file_put_contents("$copy/data/update_status.json", json_encode(['last_check_ts' => time(), 'auto_update_enabled' => false]));

// display_errors=1 is PHP's default without a php.ini and must not matter.
$log = "$copy/server.log";
touch($log);
$server = proc_open(
    [PHP_BINARY, '-d', 'display_errors=1', '-d', 'error_reporting=-1', '-d', 'opcache.enable=0', '-S', "127.0.0.1:$port", "$copy/public/index.php"],
    [1 => ['file', $log, 'a'], 2 => ['file', $log, 'a']],
    $pipes,
    $copy
);

try {
    $up = false;
    for ($i = 0; $i < 50 && !$up; $i++) {
        usleep(100_000);
        $up = request($base . '/')['status'] > 0;
    }
    check($up, 'server answers');

    $upload = new CURLStringFile("harmless text\n", 'notes.txt', 'text/plain');
    $requests = [
        ['/'],
        ['/?s=test'],
        ['/?s[]=1&s[a][b]=2'],
        ['/?p[]=1&author[]=1&page_id[]=1'],
        ['/wp-login.php'],
        ['/wp-login.php?action[]=x&redirect_to[]=y'],
        ['/wp-login.php', 'log[]=a&pwd[]=b'],
        ['/wp-comments-post.php', 'comment[]=a&author[]=b&url[]=c&email[]=d'],
        ['/?rest_route[]=/wp/v2/users'],
        ['/wp-json/wp/v2/posts?per_page[]=1'],
        ['/wp-admin/admin-ajax.php', 'action[]=x'],
        ['/xmlrpc.php', 'a[]=b'],
        ['//'],
        ['//xmlrpc.php'],
        ['//wp-login.php?x=1'],
        ['///wp-includes///x.php'],
        ['/.env'],
        ['/robots.txt'],
        ['/wp-content/uploads/', ['file' => $upload, 'action' => 'upload']],
        ['/wp-admin/update.php?action=upload-plugin', ['pluginzip[0]' => $upload, 'pluginzip[1]' => $upload]],
        ['/_hp_admin/login?next[]=1', 'password[]=a&csrf_token[]=b'],
        ['/does-not-exist?x[]=1'],
    ];

    foreach (['wordpress', 'drupal', 'joomla'] as $profile) {
        $writeConfig($profile);
        foreach ($requests as $request) {
            $options = isset($request[1]) ? [CURLOPT_POST => true, CURLOPT_POSTFIELDS => $request[1]] : [];
            $response = request($base . $request[0], $options);
            // The admin panel names the product, so only PHP errors count there.
            $leak = str_starts_with($request[0], '/_hp_admin')
                ? (str_contains($response['body'], 'Fatal error') ? 'Fatal error' : '')
                : leak($response['body']);
            check(
                $response['status'] >= 200 && $response['status'] < 500 && $leak === '',
                sprintf('%-9s %s %s', $profile, $options === [] ? 'GET ' : 'POST', $request[0]),
                'status ' . $response['status'] . ($leak !== '' ? ', leaks "' . $leak . '"' : '')
            );
        }
    }

    // A broken template: neutral page, error in the log, queue still processed.
    $template = "$copy/templates/wordpress/login.php";
    $writeConfig('wordpress');
    $broken = [
        'exception'             => 'echo "half a page"; throw new RuntimeException("smoke-exception");',
        'error at compile time' => 'echo "half a page"; final class A {} class B extends A {}',
    ];
    foreach ($broken as $label => $code) {
        file_put_contents($template, $openTag . $code);
        @unlink("$copy/data/cron_status.json");
        $response = request($base . '/wp-login.php?x=' . rawurlencode($label));
        check(
            $response['status'] === 500 && str_contains($response['body'], 'critical error on this website')
                && !str_contains($response['body'], 'half a page') && leak($response['body']) === '',
            $label . ' becomes a neutral page',
            $response['status'] . ' ' . substr($response['body'], 0, 200)
        );
        if ($label === 'exception') {
            check(str_contains((string) file_get_contents($log), 'smoke-exception'), 'the exception is logged');
            request($base . '/favicon.ico'); // the server is single-threaded, so the request above has ended now
            check(is_file("$copy/data/cron_status.json"), 'the queue is processed after a failed page');
        }
    }
} finally {
    proc_terminate($server);
    proc_close($server);

    // PHP notices do not fail the run, but they belong in the output.
    $lines = (array) preg_replace('/^\[[^]]*\] /', '', (array) file($log, FILE_IGNORE_NEW_LINES));
    foreach (array_unique((array) preg_grep('/PHP (Warning|Deprecated|Notice|Fatal)|reportedip-honeypot-server/', $lines)) as $line) {
        echo '  [LOG] ' . $line . "\n";
    }
    removeTree($copy);
}

echo $failed === 0 ? "\nAll smoke tests passed.\n" : "\n$failed smoke test(s) failed.\n";
exit($failed === 0 ? 0 : 1);
