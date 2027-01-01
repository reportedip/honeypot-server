<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Tests\Analyzers;

use ReportedIp\Honeypot\Detection\Analyzers\OpenRedirectAnalyzer;
use ReportedIp\Honeypot\Tests\TestCase;

final class OpenRedirectAnalyzerTest extends TestCase
{
    public function testDetectsExternalTargetInUrl(): void
    {
        $result = (new OpenRedirectAnalyzer())->analyze(
            $this->createRequest(['uri' => '/wp-login.php?redirect_to=https://evil.example.net/'])
        );
        $this->t->assertNotNull($result);
        $this->t->assertEquals([50, 21], $result->getCategories());
    }

    public function testDetectsPostedLoginRedirect(): void
    {
        $this->t->assertNotNull((new OpenRedirectAnalyzer())->analyze($this->createRequest([
            'uri'      => '/wp-login.php',
            'method'   => 'POST',
            'postData' => ['redirect_to' => 'https://evil.example.net/'],
        ])));
    }

    public function testIgnoresWebsiteFieldAndReferralLink(): void
    {
        $analyzer = new OpenRedirectAnalyzer();
        $this->t->assertNull($analyzer->analyze($this->createRequest([
            'uri'      => '/wp-comments-post.php',
            'method'   => 'POST',
            'postData' => ['url' => 'https://erika.example.org'],
        ])));
        $this->t->assertNull($analyzer->analyze($this->createRequest(['uri' => '/?ref=https://www.example.org/'])));
        $this->t->assertNull($analyzer->analyze($this->createRequest(['uri' => '/?url[]=https://evil.example.net/&a=1'])));
    }
}
