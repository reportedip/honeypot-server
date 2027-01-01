<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Trap;

use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Core\Response;
use ReportedIp\Honeypot\Detection\Honeytoken;
use ReportedIp\Honeypot\Detection\RequestInput;
use ReportedIp\Honeypot\Persistence\Database;
use ReportedIp\Honeypot\Persistence\PayloadCapture;
use ReportedIp\Honeypot\Profile\CmsProfile;

/**
 * Fake database-admin tool trap (phpMyAdmin / Adminer).
 *
 * These panels are heavily scanned but not part of any CMS the honeypot
 * emulates, so a convincing login screen keeps the scanner engaged and its
 * submitted credentials are captured for intel. Guessed logins always fail. Only
 * a password that a trap has leaked before opens the {@see FakeDatabase}, which
 * leaks the next ones.
 */
final class DbAdminTrap implements TrapInterface, DatabaseAwareInterface
{
    private const ADMINER_VERSION = '4.8.1';
    private const PHPMYADMIN_VERSION = '5.2.1';

    private ?Database $db = null;

    public function getName(): string
    {
        return 'db_admin';
    }

    public function setDatabase(Database $db): void
    {
        $this->db = $db;
    }

    public function handle(Request $request, Response $response, CmsProfile $profile): Response
    {
        // Match the profile's Server header so this panel is not fingerprintable
        // by a header mismatch, but skip the WordPress-specific headers (Link,
        // X-Pingback) that would themselves be out of place on a DB-admin page.
        $serverHeader = $profile->getDefaultHeaders()['Server'] ?? null;
        if ($serverHeader !== null) {
            $response->setHeader('Server', $serverHeader);
        }
        $response->setHeader('X-Content-Type-Options', 'nosniff');
        $response->setContentType('text/html; charset=UTF-8');
        $response->setStatusCode(200);

        $path = $request->getPath();
        $isAdminer = (bool) preg_match('#adminer#i', $path);

        // A directory: the web server adds the slash, and the form needs it
        if (!$isAdminer && preg_match('#/[^/.]+$#', $path) === 1) {
            $this->capture($request, 'phpmyadmin_login', $request->getBody());

            return $response->redirect($path . '/', 301);
        }

        $post = $request->getPostData();
        $login = $isAdminer ? ($post['auth'] ?? null) : (isset($post['pma_username']) ? $post : null);
        if (is_array($login)) {
            return $this->logIn($request, $response, $profile, $login, $isAdminer);
        }

        $cookie = $isAdminer ? 'adminer_sid' : 'phpMyAdmin';
        $session = $request->getCookies()[$cookie] ?? '';
        $user = is_string($session) ? FakeDatabase::userOfSession($session, $profile) : null;
        if ($user !== null && (isset($post['logout']) || $request->getQueryParam('route') === '/logout')) {
            $response->setHeader('Set-Cookie', $cookie . '=deleted; expires=Thu, 01-Jan-1970 00:00:01 GMT; Max-Age=0; path=/; HttpOnly');
            $user = null;
        }
        if ($user === null || ($isAdminer && !in_array($request->getQueryParam('username'), [null, $user], true))) {
            $isAttempt = $request->isPost() && !isset($post['logout']);
            if ($isAttempt) {
                $this->capture($request, $isAdminer ? 'adminer_login' : 'phpmyadmin_login', $request->getBody());
            }

            return $response->setBody($this->loginPage($isAdminer, $isAttempt));
        }

        return $this->showDatabase($request, $response, $profile, $user, $isAdminer);
    }

    /**
     * @param array<mixed> $login Submitted fields of the login form.
     */
    private function logIn(Request $request, Response $response, CmsProfile $profile, array $login, bool $isAdminer): Response
    {
        usleep(random_int(150000, 450000));
        $encoded = json_encode($request->getPostData(), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        $this->capture($request, $isAdminer ? 'adminer_login' : 'phpmyadmin_login', $encoded !== false ? $encoded : '');

        $user = $login[$isAdminer ? 'username' : 'pma_username'] ?? '';
        $password = $login[$isAdminer ? 'password' : 'pma_password'] ?? '';
        if (!RequestInput::maySignIn($request) || $this->db === null || !is_string($user) || !is_string($password)
            || FakeDatabase::databaseOf($user, $profile) === null || !(new Honeytoken($this->db))->isIssued($password)) {
            return $response->setBody($this->loginPage($isAdminer, true));
        }

        $response->setHeader('Set-Cookie', ($isAdminer ? 'adminer_sid' : 'phpMyAdmin') . '=' . FakeDatabase::startSession($user)
            . '; path=/; HttpOnly' . ($isAdminer ? '' : '; SameSite=Strict'));
        if (!$isAdminer) {
            return $response->redirect('index.php?route=/');
        }

        // Adminer keeps the address that was asked for and adds the login to it
        $database = is_string($login['db'] ?? null) ? $login['db'] : '';
        $query = ['username' => $user] + ($database !== '' ? ['db' => $database] : []) + $request->getQueryParams();

        return $response->redirect($request->getPath() . '?' . http_build_query($query));
    }

    /**
     * One page of the panel: list of databases, list of tables, rows or a query.
     */
    private function showDatabase(Request $request, Response $response, CmsProfile $profile, string $user, bool $isAdminer): Response
    {
        $own = (string) FakeDatabase::databaseOf($user, $profile);
        $data = new FakeDatabase($this->db, $profile, $request->getIp(), $request->getPath(), $user);
        $database = (string) $request->getQueryParam('db');
        $current = $database === 'information_schema' ? $database : $own;
        $table = (string) ($request->getQueryParam('select') ?? $request->getQueryParam('table') ?? $request->getQueryParam('edit'));
        $sql = $request->getPostParam($isAdminer ? 'query' : 'sql_query') ?? $request->getQueryParam('sql') ?? $request->getQueryParam('sql_query');

        if ($request->getQueryParam('dump') !== null || str_contains((string) $request->getQueryParam('route'), '/export')) {
            return $response->setContentType('text/plain; charset=utf-8')
                ->setHeader('Content-Disposition', 'attachment; filename="' . $own . '.sql"')
                ->setBody($data->dump());
        }

        if ($sql !== null && $sql !== '') {
            $this->capture($request, 'db_query', $sql);
            $sql = mb_strcut($sql, 0, 4000);
            $title = 'SQL command';
            $result = $data->query($sql, $current);
        } elseif ($database !== '' && $database !== $current) {
            $title = 'Database: ' . $database;
            $result = ['error' => "Access denied for user '{$user}'@'localhost' to database '{$database}'"];
        } elseif ($table !== '') {
            $title = ($isAdminer ? 'Select: ' : 'Table: ') . $table;
            $result = $data->query("SELECT * FROM `{$table}`", $current);
        } elseif ($database !== '' || $sql !== null) {
            $title = $sql === null ? 'Database: ' . $current : 'SQL command';
            $result = [];
        } else {
            $title = 'Select database';
            $result = $data->query('SHOW DATABASES');
        }

        return $response->setBody($this->databasePage($title, $result, $data, $current, $user, $sql, $isAdminer));
    }

    /**
     * @param array{table?: array{columns: list<string>, rows: list<list<?string>>}, error?: string, message?: string} $result
     */
    private function databasePage(string $title, array $result, FakeDatabase $data, string $database, string $user, ?string $sql, bool $isAdminer): string
    {
        $e = static fn (string $text): string => htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $base = $isAdminer ? '?username=' . rawurlencode($user) . '&' : 'index.php?';
        $link = static fn (string $query, string $text): string => '<a href="' . $e($base . $query) . '">' . $e($text) . '</a>';
        $databaseQuery = ($isAdminer ? '' : 'route=/database/structure&') . 'db=';
        $tableQuery = ($isAdminer ? '' : 'route=/sql&') . 'db=' . $database . ($isAdminer ? '&select=' : '&table=');

        $tables = $data->tables($database);
        $menu = '';
        foreach (array_keys($tables) as $name) {
            $menu .= '<li>' . $link($tableQuery . $name, $name) . '</li>';
        }

        $content = '';
        if (isset($result['error'])) {
            $content = '<p class="error">' . ($sql !== null && $isAdminer ? 'Error in query: ' : '') . $e($result['error']) . '</p>';
        } elseif (isset($result['message'])) {
            $content = '<p class="message">' . $e($result['message']) . '</p>';
        } elseif (isset($result['table'])) {
            $rows = '';
            foreach ($result['table']['rows'] as $row) {
                $cells = array_map(static fn (?string $value): string => match (true) {
                    $value === null          => '<i>NULL</i>',
                    $title === 'Select database' => $link($databaseQuery . $value, $value),
                    default                  => nl2br($e($value)),
                }, $row);
                $rows .= '<tr><td>' . implode('</td><td>', $cells) . "</td></tr>\n";
            }
            $content = '<table><thead><tr><th>' . implode('</th><th>', array_map($e, $result['table']['columns'])) . "</th></tr></thead>\n<tbody>{$rows}</tbody></table>"
                . '<p class="count">' . (count($result['table']['rows']) === 0 ? 'No rows.' : count($result['table']['rows']) . ' rows') . '</p>';
        } elseif ($sql === null) {
            $rows = '';
            foreach ($tables as $name => $table) {
                $rows .= '<tr><th>' . $link($tableQuery . $name, $name) . '</th><td>InnoDB</td><td>utf8mb4_unicode_ci</td><td>' . count($table['rows']) . "</td></tr>\n";
            }
            $content = "<h3>Tables</h3><table><thead><tr><th>Table</th><th>Engine</th><th>Collation</th><th>Rows</th></tr></thead>\n<tbody>{$rows}</tbody></table>";
        }
        if ($sql !== null) {
            $content .= '<form method="post" action=""><textarea name="' . ($isAdminer ? 'query' : 'sql_query') . '" rows="10" cols="80">' . $e($sql)
                . '</textarea><p><input type="submit" value="' . ($isAdminer ? 'Execute' : 'Go') . '"></p></form>';
        }

        $tool = $isAdminer ? 'Adminer' : 'phpMyAdmin';
        $version = $isAdminer ? self::ADMINER_VERSION : self::PHPMYADMIN_VERSION;
        $actions = $link($isAdminer ? 'db=' . $database . '&sql=' : 'route=/database/sql&db=' . $database . '&sql_query=', $isAdminer ? 'SQL command' : 'SQL') . ' '
            . $link($isAdminer ? 'db=' . $database . '&dump=' : 'route=/database/export&db=' . $database, 'Export');
        $logout = $isAdminer
            ? '<form action="" method="post"><p class="logout"><input type="submit" name="logout" value="Logout"></p></form>'
            : '<p class="logout">' . $link('route=/logout', 'Log out') . '</p>';
        $server = FakeDatabase::version();
        $color = $isAdminer ? '#eee' : '#e7e9f3';

        return <<<HTML
        <!DOCTYPE html>
        <html lang="en" dir="ltr">
        <head>
        <meta charset="utf-8">
        <meta name="robots" content="noindex,nofollow">
        <title>{$e($title)} - localhost - {$tool}</title>
        <style>
        body{font:90%/1.25 Verdana,Arial,sans-serif;margin:0;color:#000}
        #menu{position:absolute;top:0;left:0;width:17em;padding:1em}
        #menu ul{list-style:none;padding:0}
        #content{margin:1em 1em 1em 20em}
        h1,h2{font-size:150%;font-weight:normal;margin:0 0 .8em;padding:.4em;background:{$color}}
        table{border-collapse:collapse}
        td,th{border:1px solid #999;padding:.2em .3em;text-align:left;vertical-align:top}
        thead th{background:{$color}}
        .error{color:red;background:#fee;padding:.5em .8em}
        .message{color:green;background:#efe;padding:.5em .8em}
        </style>
        </head>
        <body>
        <div id="content">
        <h2>{$e($title)}</h2>
        <p>MariaDB version: <b>{$server}</b> Logged as: <b>{$e($user)}@localhost</b></p>
        {$content}
        </div>
        <div id="menu">
        <h1>{$tool} <span class="version">{$version}</span></h1>
        {$logout}
        <p class="links">{$actions}</p>
        <p>{$link($databaseQuery . $database, $database)}</p>
        <ul id="tables">{$menu}</ul>
        </div>
        </body>
        </html>
        HTML;
    }

    /**
     * Store what was sent to the panel for later analysis.
     */
    private function capture(Request $request, string $type, string $content): void
    {
        if ($this->db !== null && $content !== '') {
            (new PayloadCapture($this->db))->store($request, $type, $content, '', 'application/x-www-form-urlencoded');
        }
    }

    private function loginPage(bool $isAdminer, bool $failed): string
    {
        return $isAdminer
            ? $this->adminerPage($failed ? 'Invalid credentials.' : '')
            : $this->phpMyAdminPage($failed ? '#1045 - Access denied for user (using password: YES)' : '');
    }

    private function phpMyAdminPage(string $error): string
    {
        $errorHtml = $error !== ''
            ? '<div class="error">' . htmlspecialchars($error, ENT_QUOTES, 'UTF-8') . '</div>'
            : '';

        $token = bin2hex(random_bytes(16));

        return <<<HTML
        <!DOCTYPE html>
        <html lang="en" dir="ltr">
        <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <meta name="robots" content="noindex,nofollow">
        <title>phpMyAdmin</title>
        <style>
        body{font-family:sans-serif;background:#f5f5f5;color:#333;margin:0}
        #page{width:400px;margin:80px auto;background:#fff;border:1px solid #ccc;padding:0}
        .header{background:#6c78af;color:#fff;padding:14px 20px;font-size:18px}
        form{padding:24px 20px}
        label{display:block;margin:10px 0 4px;font-size:13px}
        input[type=text],input[type=password]{width:100%;padding:7px;border:1px solid #aaa;box-sizing:border-box}
        .error{background:#f2dede;color:#a94442;border:1px solid #ebccd1;padding:10px;margin:16px 20px 0;font-size:13px}
        .btn{margin-top:18px;background:#6c78af;color:#fff;border:0;padding:9px 22px;cursor:pointer}
        .footer{color:#999;font-size:11px;text-align:center;padding:12px}
        </style>
        </head>
        <body>
        <div id="page">
        <div class="header">phpMyAdmin</div>
        {$errorHtml}
        <form method="post" action="index.php">
        <label for="input_username">Username:</label>
        <input type="text" name="pma_username" id="input_username" value="" autocomplete="username">
        <label for="input_password">Password:</label>
        <input type="password" name="pma_password" id="input_password" value="" autocomplete="current-password">
        <label for="input_servername">Server Choice:</label>
        <input type="text" name="pma_servername" id="input_servername" value="localhost">
        <input type="hidden" name="server" value="1">
        <input type="hidden" name="token" value="{$token}">
        <input type="submit" class="btn" value="Go">
        </form>
        <div class="footer">phpMyAdmin 5.2.1</div>
        </div>
        </body>
        </html>
        HTML;
    }

    private function adminerPage(string $error): string
    {
        $errorHtml = $error !== ''
            ? '<div class="error">' . htmlspecialchars($error, ENT_QUOTES, 'UTF-8') . '</div>'
            : '';

        $token = random_int(100000, 999999) . ':' . random_int(100000, 999999);

        return <<<HTML
        <!DOCTYPE html>
        <html lang="en">
        <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <meta name="robots" content="noindex">
        <title>Login - Adminer</title>
        <style>
        body{font-family:sans-serif;margin:1em;color:#000}
        h1{font-size:150%;margin:.2em 0}
        .error{background:#fdd;padding:.5em;margin:.5em 0;border:1px solid #c00}
        table{border-collapse:collapse}
        th{text-align:right;padding:.3em .5em;font-weight:normal}
        input{padding:.2em;border:1px solid #999}
        .h1{background:#eee;padding:.3em .5em}
        </style>
        </head>
        <body>
        <div class="h1">Adminer 4.8.1</div>
        <h1>Login</h1>
        {$errorHtml}
        <form action="" method="post">
        <table>
        <tr><th>System<td><select name="auth[driver]"><option value="server">MySQL</option></select>
        <tr><th>Server<td><input name="auth[server]" value="localhost">
        <tr><th>Username<td><input name="auth[username]" value="" autocomplete="username">
        <tr><th>Password<td><input type="password" name="auth[password]" autocomplete="current-password">
        <tr><th>Database<td><input name="auth[db]" value="">
        </table>
        <p><input type="hidden" name="token" value="{$token}"><input type="submit" value="Login">
        </form>
        </body>
        </html>
        HTML;
    }
}
