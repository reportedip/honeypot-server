<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Tests\Unit;

use ReportedIp\Honeypot\Core\App;
use ReportedIp\Honeypot\Core\Config;
use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Core\Response;
use ReportedIp\Honeypot\Core\Router;
use ReportedIp\Honeypot\Core\SiteSeed;
use ReportedIp\Honeypot\Detection\DetectionPipeline;
use ReportedIp\Honeypot\Detection\Honeytoken;
use ReportedIp\Honeypot\Persistence\Database;
use ReportedIp\Honeypot\Profile\CmsProfile;
use ReportedIp\Honeypot\Profile\WordPressProfile;
use ReportedIp\Honeypot\Tests\TestCase;
use ReportedIp\Honeypot\Trap\FakeDatabase;
use ReportedIp\Honeypot\Trap\LoginTrap;
use ReportedIp\Honeypot\Trap\SourceLeakTrap;

/**
 * The way of an attacker from a leaked file through the database to the admin area.
 */
final class FakeDatabaseTest extends TestCase
{
    private const READER = '192.0.2.1';
    private const USER = '192.0.2.2';

    private string $dir;
    private App $app;
    private CmsProfile $profile;
    private Database $db;

    public function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/hp-fakedb-' . bin2hex(random_bytes(4));
        mkdir($this->dir);
    }

    public function tearDown(): void
    {
        unset($this->app, $this->profile, $this->db);
        (new \ReflectionProperty(SiteSeed::class, 'seed'))->setValue(null, '');
        gc_collect_cycles();
        foreach (array_merge(glob($this->dir . '/*') ?: [], glob($this->dir . '/.*') ?: []) as $file) {
            if (is_file($file)) {
                @unlink($file);
            }
        }
        @rmdir($this->dir);
    }

    public function testLeakedPasswordLeadsThroughAdminerToTheAdminArea(): void
    {
        $sources = ['wordpress' => '/wp-config.php.bak', 'joomla' => '/configuration.php.bak', 'drupal' => '/.env'];
        foreach ($sources as $cms => $source) {
            $this->boot($cms);
            [$user, $password] = $this->credentials($this->send($source, self::READER)->getBody());

            $response = $this->send('/adminer.php?select=wp_users', self::USER, ['auth' => ['driver' => 'server', 'server' => 'localhost', 'username' => $user, 'password' => $password, 'db' => '']]);
            $this->t->assertEquals(302, $response->getStatusCode(), $cms);
            $this->t->assertEquals("/adminer.php?username={$user}&select=wp_users", $response->getHeaders()['Location']);
            $cookie = strtok((string) $response->getHeaders()['Set-Cookie'], ';');

            $overview = $this->send('/adminer.php?username=' . $user, self::USER, [], $cookie)->getBody();
            $this->t->assertEquals(1, preg_match('/href="\?username=\w+&amp;db=((?!information)\w+)"/', $overview, $database), $cms);
            $tables = $this->send("/adminer.php?username={$user}&db={$database[1]}", self::USER, [], $cookie)->getBody();
            $this->t->assertTrue(preg_match_all('/select=(\w+)"/', $tables, $names) > 4, $cms);

            $note = '';
            foreach (array_unique($names[1]) as $table) {
                $page = $this->send("/adminer.php?username={$user}&db={$database[1]}&select={$table}", self::USER, [], $cookie)->getBody();
                $this->t->assertNotContains('class="error"', $page, $table);
                $note .= $page;
            }
            $login = (string) $this->db->query("SELECT token FROM honeypot_honeytokens WHERE token_type = 'site_login'")->fetchColumn();
            $this->t->assertEquals(1, preg_match('/: (\w+)<br \/>\n\w+: ' . $login . '/', $note, $name), $cms);

            // The next address signs in with what the table said
            [$userField, $passwordField, $path] = match ($cms) {
                'wordpress' => ['log', 'pwd', '/wp-login.php'],
                'joomla'    => ['username', 'passwd', '/administrator/index.php'],
                default     => ['name', 'pass', '/user/login'],
            };
            for ($i = 0; $i < 3; $i++) {
                $response = $this->send($path, '192.0.2.3', [$userField => $name[1], $passwordField => $login]);
                $this->t->assertTrue(in_array($response->getStatusCode(), [302, 303], true), $cms);
            }
            if ($cms !== 'joomla') {
                $cookies = implode('; ', array_map(static fn (string $line): string => (string) strtok($line, ';'), explode("\n", $response->getHeaders()['Set-Cookie'])));
                $this->t->assertEquals($name[1], LoginTrap::userOfSession($cookies, $this->profile));
                $this->t->assertEquals('admin', LoginTrap::userOfSession('wordpress_logged_in_x=admin%7C1; SESSx=' . str_repeat('a', 32), $this->profile));
            }
            $this->t->assertNotNull((new Honeytoken($this->db))->detectReuse($login, '192.0.2.3'));
        }
    }

    public function testOnlyALeakedPasswordOpensThePanel(): void
    {
        $this->boot('wordpress');
        [$user, $password] = $this->credentials($this->send('/wp-config.php.bak', self::READER)->getBody());
        $attempts = [[$user, 'secret'], [$user, ''], ['root', $password], ['', $password], [$user, strtoupper($password)], [$user, [$password]], [[$user], $password]];
        foreach ($attempts as [$name, $word]) {
            $response = $this->send('/adminer.php', self::USER, ['auth' => ['username' => $name, 'password' => $word]]);
            $this->t->assertEquals(200, $response->getStatusCode());
            $this->t->assertStringContains('Invalid credentials.', $response->getBody());
            $this->t->assertStringContains('#1045', $this->send('/phpmyadmin/', self::USER, ['pma_username' => $name, 'pma_password' => $word])->getBody());
        }
        foreach (['adminer_sid=' . str_repeat('a', 26), 'adminer_sid=', 'adminer_sid=x'] as $cookie) {
            $this->t->assertStringContains('auth[username]', $this->send("/adminer.php?username={$user}", self::USER, [], $cookie)->getBody());
        }
    }

    public function testAnotherWebsiteCannotGiveItsVisitorsASession(): void
    {
        foreach (['wordpress', 'drupal', 'joomla'] as $cms) {
            $this->boot($cms);
            $password = (new Honeytoken($this->db))->issue('site_login', self::READER, '/dump.sql');
            [$path, $fields] = match ($cms) {
                'wordpress' => ['/wp-login.php', ['log' => 'admin', 'pwd' => $password]],
                'joomla'    => ['/administrator/index.php', ['username' => 'admin', 'passwd' => $password]],
                default     => ['/user/login', ['name' => 'admin', 'pass' => $password]],
            };
            $panel = ['auth' => ['username' => $this->profile->getSystemName() . '_wp', 'password' => $password]];
            $foreign = [['HTTP_ORIGIN' => 'https://evil.example'], ['HTTP_REFERER' => 'https://evil.example/'], ['HTTP_ORIGIN' => 'null'],
                ['HTTP_SEC_FETCH_SITE' => 'cross-site', 'CONTENT_TYPE' => 'application/x-www-form-urlencoded']];
            foreach ($foreign as $server) {
                $this->t->assertNotContains('logged_in', $cookie = (string) json_encode($this->send($path, self::USER, $fields, '', $server)->getHeaders()));
                $this->t->assertNotContains('Location', $cookie, $cms);
                $this->t->assertEquals(200, $this->send('/adminer.php', self::USER, $panel, '', $server)->getStatusCode());
            }
            $this->t->assertTrue($this->send($path, self::USER, $fields, '', ['HTTP_ORIGIN' => 'http://www.example.test'])->getStatusCode() >= 302, $cms);
        }
    }

    public function testDumpIsWrittenLikeARealOneAndFitsTheSite(): void
    {
        foreach (['wordpress', 'drupal', 'joomla'] as $cms) {
            foreach (range(1, 8) as $site) {
                $this->boot($cms);
                SiteSeed::load($this->dir . '/missing', 'site-' . $site);
                $name = $this->profile->getSystemName();
                $user = $name . ['wordpress' => '_wp', 'drupal' => '_prod', 'joomla' => '_web'][$cms];
                $dump = (new FakeDatabase($this->db, $this->profile, self::READER, '/dump.sql', $user))->dump();
                $this->t->assertEquals(1, preg_match('/^-- Dump completed on (.+)$/m', $dump, $end));
                $this->t->assertTrue($end[1] < gmdate('Y-m-d H:i:s'));
                preg_match_all("/'(20\d\d-\d\d-\d\d \d\d:\d\d:\d\d)'/", $dump, $dates);
                $this->t->assertTrue(count($dates[1]) > 3 && max($dates[1]) <= $end[1], $cms . max($dates[1]) . $end[1]);

                // Every row has a value for every column
                preg_match_all('/^CREATE TABLE `(\w+)` \(\n(.*?)\n\) ENGINE=InnoDB/ms', $dump, $tables, PREG_SET_ORDER);
                foreach ($tables as [, $table, $body]) {
                    $columns = preg_match_all('/^  `/m', $body);
                    preg_match("/^INSERT INTO `{$table}` VALUES\n(.*?);\n\/\*!40000/ms", $dump, $rows);
                    foreach (isset($rows[1]) ? explode("),\n(", trim($rows[1], '()')) : [] as $row) {
                        $this->t->assertEquals($columns, preg_match_all("/(?:^|,)(?:NULL|-?\d+|'(?:[^'\\\\]|\\\\.)*+')(?=,|$)/s", $row), "{$cms} {$table}: {$row}");
                    }
                }
            }
        }
    }

    public function testPhpMyAdminShowsTheSameDatabase(): void
    {
        $this->boot('wordpress');
        $this->t->assertEquals('/phpmyadmin/', $this->send('/phpmyadmin', self::USER)->getHeaders()['Location']);
        [$user, $password] = $this->credentials($this->send('/wp-config.php.bak', self::READER)->getBody());
        $response = $this->send('/phpmyadmin/index.php', self::USER, ['pma_username' => $user, 'pma_password' => $password]);
        $this->t->assertEquals('index.php?route=/', $response->getHeaders()['Location']);
        $cookie = strtok((string) $response->getHeaders()['Set-Cookie'], ';');
        $page = $this->send("/phpmyadmin/index.php?route=/sql&db={$user}&table=wp_users", self::USER, [], $cookie)->getBody();
        $this->t->assertStringContains('<td>admin</td>', $page);
        $this->t->assertStringContains('name="pma_username"', $this->send('/phpmyadmin/index.php?route=/logout', self::USER, [], $cookie)->getBody());
    }

    public function testStatementsAreAnsweredButNeverExecuted(): void
    {
        $this->boot('wordpress');
        [$user, $password] = $this->credentials($this->send('/wp-config.php.bak', self::READER)->getBody());
        $login = $this->send('/adminer.php', self::USER, ['auth' => ['username' => $user, 'password' => $password]]);
        $cookie = strtok((string) $login->getHeaders()['Set-Cookie'], ';');
        $expected = [
            'SELECT user_pass, user_login FROM wp_users LIMIT 1' => "<tr><th>user_pass</th><th>user_login</th></tr></thead>\n<tbody><tr><td>\$wp\$2y\$10\$",
            "/* x */ select * from `{$user}`.`wp_options`;" => 'mailserver_pass',
            "SELECT ID FROM wp_users WHERE user_login = 'admin'" => '<tbody><tr><td>1</td></tr>' . "\n</tbody>",
            'SELECT ID FROM wp_users WHERE ID > 1 AND user_login != \'admin\'' => '<tbody><tr><td>2</td></tr>' . "\n</tbody>",
            'SELECT ID FROM wp_users ORDER BY ID DESC LIMIT 1' => '<tbody><tr><td>2</td></tr>' . "\n</tbody>",
            'SELECT ID FROM wp_users WHERE ID IN (2)'     => 'Query execution was interrupted',
            "SELECT * FROM wp_users WHERE user_login LIKE '%\xe4%'" => 'No rows.',
            'SELECT * FROM wp_users LIMIT 0'              => 'No rows.',
            'SELECT nothing FROM wp_users'                => 'Unknown column &#039;nothing&#039; in',
            'SELECT COUNT(*) FROM wp_users'               => '<td>2</td>',
            'SELECT table_name FROM information_schema.tables' => '<td>wp_usermeta</td>',
            'SELECT user, host FROM mysql.user'           => 'SELECT command denied to user',
            'SHOW TABLES'                                 => '<td>wp_usermeta</td>',
            'SHOW GRANTS'                                 => 'GRANT SELECT ON',
            "SHOW VARIABLES LIKE 'secure%'"               => '<td>secure_file_priv</td><td></td>',
            'DESCRIBE wp_users'                           => '<td>varchar(60)</td><td>NO</td><td>MUL</td>',
            'SHOW CREATE TABLE wp_users'                  => 'KEY `user_email` (`user_email`)',
            'SELECT 1'                                    => '<td>1</td>',
            'SELECT user(), version(), md5(1)'            => "<td>{$user}@localhost</td><td>10.11.",
            'SELECT VERSION()'                            => '-MariaDB',
            'SELECT sleep(1)'                             => 'Query execution was interrupted',
            "INSERT INTO wp_users VALUES (3,'x')"         => 'INSERT command denied to user',
            "SELECT '<?php' INTO OUTFILE '/var/www/x.php'" => 'Access denied for user',
            'SELECT * FROM wp_nothing'                    => 'doesn&#039;t exist',
            '"><script>alert(1)</script>'                 => '&quot;&gt;&lt;script&gt;',
        ];
        foreach ($expected as $sql => $answer) {
            $body = $this->send("/adminer.php?username={$user}&sql=", self::USER, ['query' => $sql], $cookie)->getBody();
            $this->t->assertStringContains($answer, $body, $sql);
            $this->t->assertNotContains('<script>', $body);
        }
        // The number kept per address and hour is limited
        $this->t->assertTrue(15 < (int) $this->db->query("SELECT COUNT(*) FROM honeypot_captures WHERE capture_type = 'db_query'")->fetchColumn());

        $page = $this->send("/adminer.php?username={$user}&db=" . rawurlencode('<b>x') . '&select=' . rawurlencode('<b>y'), self::USER, [], $cookie)->getBody();
        $this->t->assertNotContains('<b>x', $page);
        $this->t->assertNotContains('<b>y', $page);
    }

    public function testEveryBaitIsReportedAndBelongsToThisSite(): void
    {
        $sets = [];
        foreach (range(1, 12) as $site) {
            SiteSeed::load($this->dir . '/missing', 'site-' . $site);
            $files = [...WordPressProfile::configCopies(), ...SourceLeakTrap::looseFiles()];
            $sets[] = implode(' ', $files);
            foreach ($files as $file) {
                $this->t->assertNotEmpty(DetectionPipeline::createDefault()->analyze($this->createRequest(['uri' => $file])), $file);
            }
        }
        $this->t->assertTrue(count(array_unique($sets)) > 6);

        foreach (['wordpress', 'drupal', 'joomla'] as $cms) {
            $this->boot($cms);
            foreach ([...SourceLeakTrap::looseFiles(), ...($cms === 'wordpress' ? WordPressProfile::configCopies() : [])] as $file) {
                $response = $this->send($file, self::READER);
                $this->t->assertEquals(200, $response->getStatusCode(), $file);
                $this->t->assertNotNull((new Honeytoken($this->db))->detectReuse($response->getBody(), self::USER), $file);
                if (str_ends_with($file, '.json')) {
                    $this->t->assertNotNull(json_decode($response->getBody()), $file);
                }
            }
            $missing = array_values(array_diff(['/backup.sql', '/database.sql', '/db.sql', '/dump.sql'], SourceLeakTrap::looseFiles()));
            $this->t->assertEquals(404, $this->send($missing[0], self::READER)->getStatusCode());
        }
    }

    /**
     * @return array{string, string} User and password of the first database in a leaked file.
     */
    private function credentials(string $file): array
    {
        $this->t->assertEquals(1, preg_match('/(?:DB_USER\', \'|\$user = \'|DB_USERNAME=)(\w+)/', $file, $user));
        $this->t->assertEquals(1, preg_match('/(?:DB_PASSWORD\', \'|\$password = \'|DB_PASSWORD=)(\w+)/', $file, $password));

        return [$user[1], $password[1]];
    }

    private function boot(string $cms): void
    {
        $this->app = new App(new Config(['cms_profile' => $cms, 'content_language' => 'en', 'db_path' => "{$this->dir}/{$cms}.sqlite"]));
        $this->profile = (fn () => $this->profile)->call($this->app);
        $this->profile->setSiteUrl('http://www.example.test');
        $this->db = $this->app->getDatabase();
    }

    /**
     * @param array<string, mixed> $post
     * @param array<string, string> $server
     */
    private function send(string $uri, string $ip, array $post = [], string $cookie = '', array $server = []): Response
    {
        parse_str((string) parse_url($uri, PHP_URL_QUERY), $query);
        [$name, $value] = explode('=', $cookie, 2) + [1 => ''];
        $request = new Request(
            ['REQUEST_URI' => $uri, 'REQUEST_METHOD' => $post === [] ? 'GET' : 'POST', 'HTTP_HOST' => 'www.example.test', 'REMOTE_ADDR' => $ip] + $server,
            $query,
            $post,
            $cookie === '' ? [] : [$name => $value],
            http_build_query($post)
        );
        $trap = (new Router($this->profile, new Config([])))->route($request)['trap'];

        return (fn () => $this->traps)->call($this->app)[$trap]->handle($request, new Response(), $this->profile);
    }
}
