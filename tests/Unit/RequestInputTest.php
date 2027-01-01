<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Tests\Unit;

use ReportedIp\Honeypot\Detection\RequestInput;
use ReportedIp\Honeypot\Tests\TestCase;

final class RequestInputTest extends TestCase
{
    public function testForeignInitiatedRequests(): void
    {
        foreach ([
            [['Sec-Fetch-Site' => 'cross-site'], true],
            [['Referer' => 'https://evil.example.net/page'], true],
            [['Origin' => 'https://evil.example.net'], true],
            [['Sec-Fetch-Site' => 'same-origin', 'Referer' => 'https://example.com/login'], false],
            [['Referer' => 'http://EXAMPLE.com:8080/', 'Host' => 'example.com:8080'], false],
            [['Origin' => 'null'], false],
            [[], false],
        ] as $i => [$headers, $expected]) {
            $this->t->assertEquals($expected, RequestInput::isForeignInitiated($this->createRequest(['headers' => $headers])), "Case {$i}");
        }
    }

    public function testOwnRefererIsNotAnalyzed(): void
    {
        $own = $this->createRequest(['headers' => ['Referer' => 'https://example.com/?s=x', 'X-A' => '1']]);
        $this->t->assertEquals(["header 'X-A'" => '1'], RequestInput::headers($own, ['Referer', 'X-A', 'X-B']));
        $foreign = $this->createRequest(['headers' => ['Referer' => 'https://evil.example.net/']]);
        $this->t->assertEquals(1, count(RequestInput::headers($foreign, ['Referer'])));
    }

    public function testParametersIncludeNestedValues(): void
    {
        $request = $this->createRequest(['uri' => '/?a[b][]=1&2=x', 'method' => 'POST', 'postData' => ['c' => ['d' => 'y']]]);
        $this->t->assertEquals(
            ["query param 'a[b][0]'" => '1', "query param '2'" => 'x', "POST field 'c[d]'" => 'y'],
            RequestInput::parameters($request)
        );
    }
}
