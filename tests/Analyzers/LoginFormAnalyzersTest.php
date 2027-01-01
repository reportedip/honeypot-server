<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Tests\Analyzers;

use ReportedIp\Honeypot\Detection\Analyzers\BruteForceAnalyzer;
use ReportedIp\Honeypot\Detection\Analyzers\HeaderAnomalyAnalyzer;
use ReportedIp\Honeypot\Detection\Analyzers\PasswordResetAbuseAnalyzer;
use ReportedIp\Honeypot\Detection\Analyzers\RateLimitBypassAnalyzer;
use ReportedIp\Honeypot\Detection\Analyzers\SessionHijackingAnalyzer;
use ReportedIp\Honeypot\Tests\TestCase;

/**
 * What remains an attack after the login page, password reset, cookie and proxy
 * checks were limited to real abuse.
 */
final class LoginFormAnalyzersTest extends TestCase
{
    public function testPasswordResetAbuse(): void
    {
        $analyzer = new PasswordResetAbuseAnalyzer();
        $reset = ['uri' => '/wp-login.php?action=lostpassword', 'method' => 'POST'];

        $this->t->assertNotNull($analyzer->analyze($this->createRequest($reset + ['postData' => ['user_login' => 'admin']])));
        $this->t->assertNotNull($analyzer->analyze($this->createRequest($reset + [
            'postData' => ['user_login' => 'erika@example.org'],
            'headers'  => ['X-Forwarded-Host' => 'evil.example.net'],
        ])));
        $this->t->assertNull($analyzer->analyze($this->createRequest($reset + [
            'postData' => ['user_login' => 'erika@example.org'],
            'headers'  => ['X-Forwarded-Host' => 'example.com'],
        ])));
        $this->t->assertNull($analyzer->analyze($this->createRequest(['uri' => '/wp-login.php?action[]=lostpassword'])));
    }

    public function testPasswordInAnyLoginFormCounts(): void
    {
        $dir = sys_get_temp_dir() . '/honeypot_brute_test_' . uniqid();
        $result = (new BruteForceAnalyzer($dir))->analyze($this->createRequest([
            'uri'      => '/wp-login.php?action=lostpassword',
            'method'   => 'POST',
            'postData' => ['log' => 'admin', 'pwd' => 'x'],
        ]));
        array_map('unlink', glob($dir . '/*') ?: []);
        @rmdir($dir);
        $this->t->assertNotNull($result);
    }

    public function testMalformedJwtCookie(): void
    {
        $analyzer = new SessionHijackingAnalyzer();
        $this->t->assertNotNull($analyzer->analyze($this->createRequest(['cookies' => ['token' => 'eyJhbGciOiJub25lIn0.eyJhZG1pbiI6MX0.']])));
        $this->t->assertNull($analyzer->analyze($this->createRequest(['cookies' => ['_ga' => 'GA1.1.1234567890.1735689600']])));
    }

    public function testLoopbackInForwardedChain(): void
    {
        $analyzer = new RateLimitBypassAnalyzer();
        $this->t->assertNotNull($analyzer->analyze($this->createRequest(['headers' => ['X-Forwarded-For' => '127.0.0.1']])));
        $this->t->assertNull($analyzer->analyze($this->createRequest(['headers' => ['X-Forwarded-For' => '192.168.1.23']])));
    }

    public function testJsonAndSessionCookiesAreNoMalformedJwt(): void
    {
        $analyzer = new SessionHijackingAnalyzer();
        $json = base64_encode('{"iv":"x","value":"abc","mac":"def"}');
        foreach ([
            $json, $json . '%3D', 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln',
            // Flask and Starlette; NextAuth (encrypted, without a key)
            'eyJ1c2VyIjogMX0=.Z4Xq0w.3aV-x_kQ', 'eyJhbGciOiJkaXIifQ..aXY.Y2lwaGVy.dGFn',
        ] as $value) {
            $this->t->assertNull($analyzer->analyze($this->createRequest(['cookies' => ['s' => $value], 'headers' => ['Cookie' => 's=' . $value]])), $value);
        }
        foreach (['eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.', 'eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0', "eyJhbGciOiJub25lIn0.x' or 1.y"] as $value) {
            $this->t->assertNotNull($analyzer->analyze($this->createRequest(['cookies' => ['s' => $value]])), $value);
        }
    }

    public function testForgedAddressHeadersAreStillFound(): void
    {
        $analyzer = new RateLimitBypassAnalyzer();
        $forged = ['X-Forwarded-For' => '127.0.0.1', 'X-Real-Ip' => '9.9.9.9', 'X-Client-Ip' => '127.0.0.1', 'True-Client-Ip' => '8.8.4.4'];
        $this->t->assertNotNull($analyzer->analyze($this->createRequest(['headers' => $forged])), 'direct');

        // Through Cloudflare and a local proxy, which append what they saw
        foreach ([['172.68.1.2', '127.0.0.1, 45.134.26.7'], ['10.0.0.1', '127.0.0.1, 45.134.26.7, 172.68.1.2']] as [$remoteAddr, $chain]) {
            $request = $this->createRequest(['ip' => $remoteAddr, 'headers' => ['X-Forwarded-For' => $chain] + $forged]);
            $request->setIp('45.134.26.7');
            $this->t->assertContains('X-Forwarded-For contains suspicious IP', (string) $analyzer->analyze($request)?->getComment(), $remoteAddr);
            $this->t->assertNotNull((new HeaderAnomalyAnalyzer())->analyze($request), $remoteAddr);
        }
    }
}
