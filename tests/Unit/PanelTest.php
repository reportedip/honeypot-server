<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Tests\Unit;

use ReportedIp\Honeypot\Admin\Dashboard;
use ReportedIp\Honeypot\Admin\Html;
use ReportedIp\Honeypot\Admin\LogViewer;
use ReportedIp\Honeypot\Admin\Panel;
use ReportedIp\Honeypot\Admin\ProxyCheck;
use ReportedIp\Honeypot\Admin\Severity;
use ReportedIp\Honeypot\Admin\UpdateController;
use ReportedIp\Honeypot\Core\Config;
use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Core\Response;
use ReportedIp\Honeypot\Detection\VulnerabilityCatalog;
use ReportedIp\Honeypot\Network\IpResolver;
use ReportedIp\Honeypot\Persistence\Database;
use ReportedIp\Honeypot\Tests\TestCase;

/**
 * Dashboard figures, log filters and the rules every panel page has to follow.
 */
final class PanelTest extends TestCase
{
    private const TEMPLATES = __DIR__ . '/../../templates/admin/';

    private string $dir;
    private Database $db;

    public function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/honeypot_panel_test_' . uniqid();
        mkdir($this->dir);
        $this->db = new Database($this->dir . '/honeypot.sqlite');
        $this->db->initialize();
    }

    public function tearDown(): void
    {
        unset($this->db);
        array_map('unlink', glob($this->dir . '/*') ?: []);
        @rmdir($this->dir);
    }

    /** @param array<string, mixed> $row */
    private function log(array $row, string $age = '-1 minute'): void
    {
        $this->db->insert('honeypot_logs', $row + [
            'ip' => '203.0.113.5', 'categories' => '16', 'comment' => '[SqlInjection] test', 'request_uri' => '/',
            'request_method' => 'GET', 'severity' => 90, 'sent' => 1, 'timestamp' => gmdate('Y-m-d H:i:s', strtotime($age)),
        ]);
    }

    /** @param array<string, mixed> $config */
    private function dashboard(array $config = []): Dashboard
    {
        return new Dashboard($this->db, new Config($config + [
            'api_key' => str_repeat('a', 64), 'db_path' => $this->dir . '/honeypot.sqlite',
        ]));
    }

    /** @param array<string, mixed> $status */
    private function runStatus(array $status): void
    {
        file_put_contents($this->dir . '/cron_status.json', json_encode($status));
    }

    /** @param array<string, mixed> $vars */
    private function page(string $template, array $vars): string
    {
        return (new Response())->renderTemplate(self::TEMPLATES . $template . '.php', $vars + [
            'admin_path' => '/panel', 'csrf_token' => 't', 'nonce' => 'n', 'message' => '', 'message_type' => 'success',
            'retention_days' => 90, 'update_available' => false,
        ])->getBody();
    }

    public function testDashboardCountsThePeriod(): void
    {
        $this->log(['cve' => 'CVE-2026-1,CVE-2026-2', 'categories' => '16,45', 'request_uri' => '/a?x=1']);
        $this->log(['cve' => 'CVE-2026-2', 'severity' => 0, 'categories' => '16', 'request_uri' => '/a?x=2']);
        $this->log(['ip' => '203.0.113.6', 'severity' => 20], '-3 days');

        $day = $this->dashboard()->getData('24h');
        $this->t->assertEquals(2, $day['total']);
        $this->t->assertEquals(2, array_sum(array_column($day['chart'], 'count')));
        $this->t->assertCount(24, $day['chart']);
        $this->t->assertEquals(['CVE-2026-2' => 2, 'CVE-2026-1' => 1], $day['top_cves']);
        $this->t->assertEquals(2, $day['severities']['critical'], 'rows without severity count by category');
        $this->t->assertEquals(1, $day['sources']);
        $this->t->assertEquals('/a', $day['top_paths'][0]['path']);
        $this->t->assertEquals(['id' => 16, 'count' => 2], array_diff_key($day['top_categories'][0], ['name' => 1]));

        $this->t->assertEquals(3, $this->dashboard()->getData('7d')['total']);
        $this->t->assertEquals('24h', $this->dashboard()->getData('nonsense')['range']);
    }

    public function testNumbersOfTheDashboardMatchTheListBehindTheirLink(): void
    {
        // Either side of the start of each period, and far outside.
        foreach (['24h', '7d', '30d'] as $range) {
            foreach ([-1, 0] as $offset) {
                $this->log(['cve' => 'CVE-2026-1,CVE-2026-2', 'categories' => '15,16', 'timestamp' => gmdate('Y-m-d H:i:s', Dashboard::startOf($range) + $offset)]);
            }
        }
        $this->log(['cve' => 'CVE-2026-1', 'categories' => '15', 'severity' => 0, 'request_uri' => '/?x=/']);
        $this->log(['request_uri' => '/wp-login.php?a=b', 'user_agent' => '/wp-login.php', 'ip' => '2001:db8::1']);
        $this->log(['request_uri' => '/WP-login.php.bak']);
        $this->log(['request_uri' => "/a%20b+c&d\xff", 'severity' => 20]);

        $viewer = new LogViewer($this->db);
        $none = array_fill_keys(['period', 'severity', 'category', 'cve', 'sent', 'method', 'ip', 'path', 'search'], '');
        foreach (['24h', '7d', '30d'] as $range) {
            $html = $this->page('dashboard', $this->dashboard()->getData($range));
            // Rows of the rankings (link first, number last) and the severity figures.
            preg_match_all('#<th scope="row"><a [^>]*href="/panel/logs\?([^"]+)".*?<td class="rip-num">([\d,]+)</td>#s', $html, $rows, PREG_SET_ORDER);
            preg_match_all('#<dd><a href="/panel/logs\?([^"]+)">([\d,]+)</a>#', $html, $figures, PREG_SET_ORDER);
            $this->t->assertTrue(count($rows) >= 9 && count($figures) === 4, $range);
            foreach ([...$rows, ...$figures] as [, $query, $number]) {
                parse_str(html_entity_decode($query), $filters);
                $this->t->assertEquals((int) $number, $viewer->getPage(1, $filters + $none)['total'], $range . ': ' . $query);
            }
        }
    }

    public function testSingularAndPlural(): void
    {
        $this->log([]);
        $run = ['time' => '2026-01-02 03:04:05', 'sent' => 1, 'failed' => 0];
        $this->runStatus(['history' => [$run]]);
        $html = $this->page('dashboard', ['retention_days' => 1] + $this->dashboard()->getData('24h'));
        $this->t->assertContains('1 detection from 1 address<', $html);
        $this->t->assertContains('>Last queue run<', $html);
        $this->t->assertContains('>1 day<', $html);

        $this->runStatus(['history' => [$run, $run]]);
        $this->t->assertContains('>Last 2 queue runs<', $this->page('dashboard', $this->dashboard()->getData('24h')));
    }

    public function testReportingState(): void
    {
        $this->t->assertEquals('error', $this->dashboard(['api_key' => ''])->getReporting()['state']);
        $this->t->assertEquals('ok', $this->dashboard()->getReporting()['state'], 'an idle honeypot is fine');

        $this->log(['sent' => 0], '-3 hours');
        $this->t->assertEquals('warn', $this->dashboard()->getReporting()['state'], 'web mode waits for a visit');
        $this->t->assertEquals('error', $this->dashboard(['queue_mode' => 'cron'])->getReporting()['state'], 'cron job never ran');

        $now = date('Y-m-d H:i:s');
        $history = [['time' => $now, 'sent' => 0, 'failed' => 1], ['time' => '2026-01-02 03:04:05', 'sent' => 2, 'failed' => 0]];
        $this->runStatus(['last_run' => $now, 'history' => $history, 'last_result' => ['sent' => 0, 'had_errors' => true]]);
        $reporting = $this->dashboard()->getReporting();
        $this->t->assertEquals('error', $reporting['state']);
        $this->t->assertEquals(strtotime('2026-01-02 03:04:05'), $reporting['last_success']);

        $this->runStatus(['last_run' => $now, 'history' => $history, 'last_result' => ['sent' => 2, 'had_errors' => false]]);
        $this->t->assertEquals('ok', $this->dashboard()->getReporting()['state']);
    }

    public function testLogFilters(): void
    {
        $this->log(['cve' => 'CVE-2026-10', 'request_uri' => '/50%_off']);
        $this->log(['cve' => 'CVE-2026-1,CVE-2025-7', 'severity' => 0, 'categories' => '12', 'request_uri' => '/50x']);
        $this->log(['severity' => 35, 'sent' => 2], '-10 days');

        $viewer = new LogViewer($this->db);
        $count = static fn (array $filters): int => $viewer->getPage(1, $filters)['total'];

        $this->t->assertEquals(1, $count(['cve' => 'CVE-2026-1']), 'whole IDs only');
        $this->t->assertEquals(0, $count(['cve' => 'CVE-2026-%']), 'wildcards are text');
        $this->t->assertEquals(1, $count(['search' => '50%_']));
        $this->t->assertEquals(2, $count(['period' => '7d']));
        $this->t->assertEquals(1, $count(['sent' => '2', 'severity' => 'medium']));
        $this->t->assertEquals(0, $count(['severity' => 'unknown']));
        $legacyClass = Severity::classOf(Severity::score(0, '12'));
        $this->t->assertEquals(1, $count(['severity' => $legacyClass, 'category' => '12']), 'rows without severity are found');
        $this->t->assertEquals(1, $viewer->getPage(99)['page'], 'page beyond the end');
    }

    public function testAttackerDataIsEscaped(): void
    {
        $tag = '<' . 'script>alert(1)</' . 'script>';
        $this->log([
            'ip' => $tag, 'comment' => '[Xss] ' . $tag, 'user_agent' => '"\'>' . $tag, 'request_uri' => "/\xff" . $tag,
            'post_data' => json_encode(['x' => $tag]), 'cve' => $tag, 'categories' => '44', 'analyzers' => $tag,
            'last_failure_at' => gmdate('Y-m-d H:i:s'), 'last_failure_reason' => $tag, 'request_method' => 'GET',
        ]);
        $viewer = new LogViewer($this->db);
        $filters = array_fill_keys(['period', 'severity', 'category', 'cve', 'sent', 'method', 'ip', 'path', 'search'], '');
        $pages = [
            'log_detail' => ['entry' => $viewer->getEntry(1)],
            'logs'       => $viewer->getPage(1, $filters) + ['filters' => ['search' => $tag] + $filters],
            'dashboard'  => $this->dashboard()->getData('24h'),
        ];
        foreach ($pages as $template => $vars) {
            $html = $this->page($template, $vars + ['message' => $tag]);
            $this->t->assertNotContains($tag, $html, $template);
            $this->t->assertContains('&lt;' . 'script&gt;alert(1)', $html, $template . ' shows the text');
        }
        $this->t->assertEquals("\u{FFFD}x", Html::e("\xffx"), 'broken bytes do not hide the value');
        $this->t->assertEquals('/[U+202E]gpj.exe', Html::raw("/\u{202E}gpj.exe"), 'text direction cannot hide the file type');
    }

    public function testEveryReportStatusHasItsLabel(): void
    {
        $labels = ['Waiting', 'Reported', 'Rejected', 'Private address', 'Cross-site', 'Whitelisted', 'Expired'];
        $viewer = new LogViewer($this->db);
        $filters = array_fill_keys(['period', 'severity', 'category', 'cve', 'sent', 'method', 'ip', 'path', 'search'], '');
        $list = $this->page('logs', $viewer->getPage(1, $filters) + ['filters' => $filters]);
        foreach ($labels as $sent => $label) {
            $this->log(['sent' => $sent]);
            $this->t->assertContains('<option value="' . $sent . '">' . $label . '</option>', $list, 'filter');
            $this->t->assertContains('>' . $label . '</span>', $this->page('log_detail', ['entry' => $viewer->getEntry($sent + 1)]), 'detail page');
            $this->t->assertEquals(1, $viewer->getPage(1, ['sent' => (string) $sent] + $filters)['total']);
        }
        $this->t->assertEquals('Not reported', Html::statusOf(['sent' => 2, 'analyzers' => 'AdminLogin'])[0], 'never offered to the API');
        $this->t->assertContains('Not reported', Html::status(['sent' => 9]), 'a value of a newer version');
    }

    public function testFindingsOfBothCommentFormats(): void
    {
        $this->log(['comment' => '[Xss] old one | [SqlInjection] old two', 'analyzers' => '']);
        $this->log(['comment' => 'new one | new two', 'analyzers' => 'Xss,SqlInjection']);
        $this->log(['comment' => 'a | b | c', 'analyzers' => 'Xss,SqlInjection']);
        foreach ([1 => ['Xss', 'old one', 'SqlInjection', 'old two'], ['Xss', 'new one', 'SqlInjection', 'new two'], ['Detection', 'a', 'Detection', 'c']] as $id => $texts) {
            $html = $this->page('log_detail', ['entry' => (new LogViewer($this->db))->getEntry($id)]);
            foreach ($texts as $text) {
                $this->t->assertContains('>' . $text . '<', $html, 'entry ' . $id);
            }
        }
    }

    public function testRefusedKeyIsShown(): void
    {
        $config = new Config(['api_key' => str_repeat('a', 64), 'db_path' => $this->dir . '/honeypot.sqlite']);
        $this->log(['sent' => 0, 'last_failure_at' => gmdate('Y-m-d H:i:s'), 'last_failure_reason' => 'HTTP 403']);

        $html = $this->page('dashboard', (new Dashboard($this->db, $config, RefusedKey::class))->getData('24h'));
        $this->t->assertContains('reportedIP refuses your Community Access Key', $html);
        $this->t->assertContains('2 January 2026, 03:04 UTC', $html);
        $this->t->assertContains('HTTP 403: Key &lt;suspended&gt;. Correct', $html);
        $this->t->assertNotContains('A report failed', $html, 'the same problem is listed once');

        // A client without getKeyProblem(), as in the middle of an update.
        $html = $this->page('dashboard', (new Dashboard($this->db, $config, \stdClass::class))->getData('24h'));
        $this->t->assertNotContains('refuses your', $html);
        $this->t->assertContains('A report failed', $html);
    }

    public function testMissingProxyIsNamed(): void
    {
        $missing = static function (string $remote, array $headers, array $trusted = [], ?string $resolved = null): ?string {
            $request = new Request(['REMOTE_ADDR' => $remote] + $headers);
            $request->setIp($resolved ?? $remote);

            return ProxyCheck::missingProxy($request, $trusted);
        };
        $forwarded = ['HTTP_X_FORWARDED_FOR' => '203.0.113.9'];
        $cloudflare = ['HTTP_CF_CONNECTING_IP' => '203.0.113.9'];

        $this->t->assertEquals('10.0.0.2', $missing('10.0.0.2', $forwarded));
        $this->t->assertEquals('127.0.0.1', $missing('127.0.0.1', ['HTTP_X_REAL_IP' => '203.0.113.9'], IpResolver::CLOUDFLARE_RANGES));
        $this->t->assertEquals('fd00::1', $missing('fd00::1', $forwarded));
        $this->t->assertNull($missing('10.0.0.2', $forwarded, ['10.0.0.0/8'], '203.0.113.9'), 'already trusted');
        $this->t->assertNull($missing('10.0.0.2', []), 'a visitor from the own network');
        $this->t->assertNull($missing('8.8.8.8', $forwarded), 'anyone can send the header');
        $this->t->assertEquals(ProxyCheck::CLOUDFLARE, $missing('104.16.0.1', $cloudflare));
        $this->t->assertNull($missing('104.16.0.1', $cloudflare, IpResolver::CLOUDFLARE_RANGES, '203.0.113.9'));

        $request = new Request(['REMOTE_ADDR' => '10.0.0.2'] + $forwarded);
        $request->setIp('10.0.0.2');
        $html = $this->page('dashboard', $this->dashboard(['trusted_proxies' => []])->getData('24h', $request));
        $this->t->assertContains('Add the proxy 10.0.0.2 to trusted_proxies', $html);
        $html = $this->page('dashboard', $this->dashboard(['trusted_proxies' => ['10.0.0.2']])->getData('24h', $request));
        $this->t->assertNotContains('to trusted_proxies', $html);
    }

    public function testDamagedStatusFilesBreakNoPage(): void
    {
        $config = new Config(['admin_path' => '/panel', 'auto_update' => false, 'db_path' => $this->dir . '/honeypot.sqlite']);
        $updates = new UpdateController($config, new Panel($config));
        $status = new \ReflectionMethod(UpdateController::class, 'status');
        $files = [
            '', 'null', '"text"', '{', '{"last_run":null,"history":null,"last_result":null,"errors":null}',
            '{"last_run":["x"],"total_sent":"7","history":"x","last_result":"x","errors":"x","latest_version":["x"],"release_notes":{"a":1}}',
            '{"history":["x",null,{},{"time":["x"],"sent":"2","date":["x"],"message":["x"]}],"errors":[1,{"message":["x"]}],"last_check_ts":"x"}',
        ];
        foreach ($files as $content) {
            file_put_contents($this->dir . '/cron_status.json', $content);
            file_put_contents($this->dir . '/update_status.json', $content);
            set_error_handler(static function (int $level, string $text) use ($content): bool {
                throw new \ErrorException($text . ' with ' . $content);
            });
            try {
                $this->t->assertContains('</html>', $this->page('dashboard', $this->dashboard()->getData('24h')));
                $this->t->assertContains('</html>', $this->page('updates', [
                    'status' => $status->invoke($updates), 'auto_update' => false, 'current_version' => '1.0.0', 'preflight' => ['ok' => true, 'checks' => []], 'backups' => [],
                ]));
            } finally {
                restore_error_handler();
            }
        }
    }

    public function testCatalogueShowsEveryEntry(): void
    {
        $entries = VulnerabilityCatalog::all();
        $vars = [
            'entries' => $entries, 'total' => count($entries), 'types' => array_count_values(array_column($entries, 'type')),
            'hits' => [$entries[0]['cve'] => 1234], 'filters' => ['search' => '', 'type' => '', 'sort' => 'cve'],
        ];
        $html = $this->page('vulnerabilities', $vars);
        foreach ($entries as $entry) {
            $this->t->assertContains('>' . $entry['cve'] . '<', $html);
        }
        $listedOnly = count(array_filter($entries, static fn (array $entry): bool => $entry['signals'] === []));
        $this->t->assertEquals($listedOnly, substr_count($html, 'Listed only:'));
        $this->t->assertEquals(count(array_filter(array_column($entries, 'exploited'))), substr_count($html, '>In CISA KEV<'));
        $this->t->assertContains('1,234', $html);
        $this->t->assertEquals(1, substr_count($html, ' aria-sort='));
    }

    public function testTemplatesWorkWithTheContentSecurityPolicy(): void
    {
        $policy = Panel::securityHeaders('abc')['Content-Security-Policy'];
        $this->t->assertContains("script-src 'nonce-abc'", $policy);
        $this->t->assertNotContains('unsafe', $policy);

        $files = array_merge(glob(self::TEMPLATES . '*.php') ?: [], glob(self::TEMPLATES . 'assets/*') ?: []);
        foreach ($files as $file) {
            $code = (string) file_get_contents($file);
            $name = basename($file);
            $this->t->assertEquals(0, preg_match('/\s(style|on[a-z]+)\s*=\s*["\']/i', $code), $name . ': inline style or handler');
            $this->t->assertEquals(0, preg_match('/<(script|style)(?![^>]*nonce)[^>]*>/i', $code), $name . ': block without nonce');
            $this->t->assertEquals(0, preg_match('/(<script[^>]+src|<img|<link rel="stylesheet|@import|url\(\s*["\']?https?:)/i', $code), $name . ': external file');
            $this->t->assertNotContains('border-left', $code, $name);
        }
    }
}

/** Stands for a ReportClient whose key the API refuses. */
final class RefusedKey
{
    /** @return array{since: int, http_code: int, message: string} */
    public static function getKeyProblem(Config $config): array
    {
        return ['since' => (int) gmmktime(3, 4, 5, 1, 2, 2026), 'http_code' => 403, 'message' => 'Key <suspended>.'];
    }
}
