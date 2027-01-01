<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Tests\Analyzers;

use ReportedIp\Honeypot\Detection\Analyzers\BruteForceAnalyzer;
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
}
