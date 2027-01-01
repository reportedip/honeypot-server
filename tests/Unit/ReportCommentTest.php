<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Tests\Unit;

use ReportedIp\Honeypot\Api\ReportComment;
use ReportedIp\Honeypot\Tests\TestCase;

final class ReportCommentTest extends TestCase
{
    public function testBundleIsReadableWithCveAndWorstFindingFirst(): void
    {
        $comment = ReportComment::build([
            $this->row('Brute force attempt detected: POST to login endpoint: /wp-login.php; Common username attempted: admin', 75, '/wp-login.php', 'POST'),
            $this->row('SQL injection attempt detected: UNION SELECT in query | HTTP header anomaly detected: missing Accept', 95, '/wp-json/x?id=1', 'GET', 'CVE-2024-27956'),
            $this->row('Brute force attempt detected: POST to login endpoint: /wp-login.php; Common username attempted: root', 75, '/wp-login.php', 'POST'),
        ]);

        $this->t->assertEquals(
            'CVE-2024-27956: SQL injection attempt detected: UNION SELECT in query. '
            . 'Brute force attempt detected: POST to login endpoint: /wp-login.php; Common username attempted: admin; Common username attempted: root. '
            . 'HTTP header anomaly detected: missing Accept. '
            . '3 requests: GET /wp-json/x, POST /wp-login.php.',
            $comment
        );
    }

    public function testRowsOfTheOldVersionAreReadClean(): void
    {
        $comment = ReportComment::build([[
            'comment'        => '[PathScanning] Path scanning/probing detected: cat /etc | nc (path: /.env) | [UserAgent] Suspicious User-Agent: curl',
            'request_uri'    => '/.env',
            'request_method' => 'GET',
            'severity'       => 0,
        ]]);

        $this->t->assertEquals(
            'Path scanning/probing detected: cat /etc | nc. Suspicious User-Agent: curl. Request: GET /.env.',
            $comment
        );
    }

    public function testContentTheApiRejectsIsNeutralised(): void
    {
        $comment = ReportComment::build([$this->row(
            'Spam: http://evil.test/a; HTTPS://evil.test; Viagra; specialist; CASINO; Buy  now; click here',
            50,
            '/?u=https://x.test'
        )]);

        foreach (['http://', 'https://', 'viagra', 'cialis', 'casino', 'poker', 'buy now', 'click here', 'free money'] as $blocked) {
            $this->t->assertFalse(stripos($comment, $blocked) !== false, $blocked . ' in: ' . $comment);
        }
        $this->t->assertContains('hxxp://evil.test/a', $comment);
    }

    public function testSecretsAndOwnHostNeverLeaveTheServer(): void
    {
        $secrets = [
            'log=admin&pwd=Sup3rGeheim!',
            '{"password":"Hunter2 x","user":"a"}',
            'wp user create --user_pass=Abc123',
            'Authorization: Bearer abcdef123',
            'Cookie: PHPSESSID=q1w2e3',
            'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc-DEF_9',
            'HPt0123456789abcdef',
            'd41d8cd98f00b204e9800998ecf8427e',
            'john.doe+x@mail.example.org',
            'john%40mail.example.org',
            'johnny@shop.honeypot-site.test',
            'ftp://root:toor@10.0.0.1/',
            'shop.honeypot-site.test and honeypot-site_test.zip',
        ];
        $row = $this->row(implode('; ', $secrets), 50, '/backup/www.shop.honeypot-site.test.zip/john@doe.test/token=zzz9');
        $comment = ReportComment::build([['host' => 'Shop.Honeypot-Site.test:8443'] + $row]);

        foreach (['Sup3rGeheim', 'Hunter2', 'Abc123', 'abcdef123', 'q1w2e3', 'eyJ', 'HPt0123', 'd41d8', 'john', 'toor', 'honeypot-site', 'zzz9'] as $secret) {
            $this->t->assertFalse(stripos($comment, $secret) !== false, $secret . ' in: ' . $comment);
        }

        $this->t->assertFalse(str_contains($comment, '@'), $comment);

        // Ordinary wording must survive
        $harmless = 'Password reset abuse detected: Session fixation attempt via URL parameter "sid"; author=1; Rate limit bypass: yes';
        $this->t->assertContains($harmless, ReportComment::build([$this->row($harmless, 50)]));
    }

    public function testLimitIsInBytesAndKeepsUtf8Intact(): void
    {
        $rows = [];
        for ($i = 0; $i < 30; $i++) {
            $rows[] = $this->row('Fund ' . $i . ': ' . str_repeat('ü€', 50), $i, '/' . str_repeat('ä', 200) . $i, 'GET', sprintf('CVE-2024-%05d', $i));
        }
        $comment = ReportComment::build($rows);

        $this->t->assertTrue(strlen($comment) <= 1000, strlen($comment) . ' bytes');
        $this->t->assertTrue(mb_check_encoding($comment, 'UTF-8'));
        $this->t->assertContains('CVE-2024-00029', $comment);
        $this->t->assertContains('and 20 more: ', $comment);
        $this->t->assertContains('30 requests: GET /', $comment);

        $broken = ReportComment::build([$this->row("bad \xff\xfe bytes\nnew line", 10, "/%ff%00x")]);
        $this->t->assertTrue(mb_check_encoding($broken, 'UTF-8') && !str_contains($broken, "\n") && !str_contains($broken, "\0"));
    }

    /**
     * @return array<string, mixed>
     */
    private function row(string $comment, int $severity, string $uri = '/', string $method = 'GET', string $cve = ''): array
    {
        return [
            'comment'        => $comment,
            'severity'       => $severity,
            'request_uri'    => $uri,
            'request_method' => $method,
            'cve'            => $cve,
            'host'           => '',
        ];
    }

    public function testAForgedHostDoesNotExposeTheHoneypot(): void
    {
        $row = $this->row('Path scanning', 50, '/www.honeypot-site.test/shop_honeypot-site_test.zip');
        foreach (['honeypot-site.test.', 'honeypot-site.test.:443'] as $host) {
            $this->t->assertNotContains('honeypot-site', ReportComment::build([['host' => $host] + $row]), $host);
        }
        $this->t->assertNotContains('honeypot-site', ReportComment::build([['host' => 'forged.example'] + $row], '', ['honeypot-site.test:8080']));
    }
}
