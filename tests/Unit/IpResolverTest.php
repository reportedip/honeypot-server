<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Tests\Unit;

use ReportedIp\Honeypot\Core\Config;
use ReportedIp\Honeypot\Detection\DetectionPipeline;
use ReportedIp\Honeypot\Network\IpResolver;
use ReportedIp\Honeypot\Tests\TestCase;

final class IpResolverTest extends TestCase
{
    public function testFallbackToRemoteAddr(): void
    {
        $config = new Config([]);
        $resolver = new IpResolver($config);
        $request = $this->createRequest(['ip' => '203.0.113.50']);
        $ip = $resolver->resolve($request);
        $this->t->assertEquals('203.0.113.50', $ip);
    }

    public function testCfConnectingIpFromCloudflareRange(): void
    {
        $config = new Config([]);
        $resolver = new IpResolver($config);

        // 173.245.48.1 is in the Cloudflare range 173.245.48.0/20
        $request = $this->createRequest([
            'ip'      => '173.245.48.1',
            'headers' => ['Cf-Connecting-Ip' => '85.10.20.30'],
        ]);
        $ip = $resolver->resolve($request);
        $this->t->assertEquals('85.10.20.30', $ip);
    }

    public function testCfConnectingIpIgnoredFromNonCloudflare(): void
    {
        $config = new Config([]);
        $resolver = new IpResolver($config);

        $request = $this->createRequest([
            'ip'      => '8.8.8.8',
            'headers' => ['Cf-Connecting-Ip' => '85.10.20.30'],
        ]);
        $ip = $resolver->resolve($request);
        $this->t->assertEquals('8.8.8.8', $ip);
    }

    public function testXForwardedForFromTrustedProxy(): void
    {
        // Use Cloudflare range as trusted proxy (default config)
        $config = new Config([]);
        $resolver = new IpResolver($config);

        $request = $this->createRequest([
            'ip'      => '104.16.0.1', // Cloudflare range
            'headers' => ['X-Forwarded-For' => '93.184.216.34, 104.16.0.1'],
        ]);
        $ip = $resolver->resolve($request);
        $this->t->assertEquals('93.184.216.34', $ip);
    }

    public function testXForwardedForIgnoredFromUntrustedProxy(): void
    {
        $config = new Config([]);
        $resolver = new IpResolver($config);

        $request = $this->createRequest([
            'ip'      => '1.2.3.4',
            'headers' => ['X-Forwarded-For' => '10.0.0.1'],
        ]);
        $ip = $resolver->resolve($request);
        $this->t->assertEquals('1.2.3.4', $ip);
    }

    public function testXRealIpFromTrustedProxy(): void
    {
        $config = new Config([]);
        $resolver = new IpResolver($config);

        $request = $this->createRequest([
            'ip'      => '162.158.0.1', // Cloudflare range
            'headers' => ['X-Real-Ip' => '45.134.26.25'],
        ]);
        $ip = $resolver->resolve($request);
        $this->t->assertEquals('45.134.26.25', $ip);
    }

    public function testFallsBackToZerosForInvalidRemoteAddr(): void
    {
        $config = new Config([]);
        $resolver = new IpResolver($config);

        $server = ['REQUEST_URI' => '/', 'REQUEST_METHOD' => 'GET', 'REMOTE_ADDR' => 'not-an-ip'];
        $request = new \ReportedIp\Honeypot\Core\Request($server);
        $ip = $resolver->resolve($request);
        $this->t->assertEquals('0.0.0.0', $ip);
    }

    public function testCfConnectingIpFromCloudflareIpv6Range(): void
    {
        $config = new Config([]);
        $resolver = new IpResolver($config);

        // 2a06:98c0:3600::103 liegt im Cloudflare-IPv6-Range 2a06:98c0::/29
        $request = $this->createRequest([
            'ip'      => '2a06:98c0:3600::103',
            'headers' => ['Cf-Connecting-Ip' => '85.10.20.30'],
        ]);
        $ip = $resolver->resolve($request);
        $this->t->assertEquals('85.10.20.30', $ip);
    }

    public function testXForwardedForFromCloudflareIpv6Range(): void
    {
        $config = new Config([]);
        $resolver = new IpResolver($config);

        // 2606:4700::1234 liegt im Cloudflare-IPv6-Range 2606:4700::/32
        $request = $this->createRequest([
            'ip'      => '2606:4700::1234',
            'headers' => ['X-Forwarded-For' => '93.184.216.34'],
        ]);
        $ip = $resolver->resolve($request);
        $this->t->assertEquals('93.184.216.34', $ip);
    }

    public function testCustomTrustedProxies(): void
    {
        $config = new Config(['trusted_proxies' => ['10.0.0.0/8']]);
        $resolver = new IpResolver($config);

        $request = $this->createRequest([
            'ip'      => '10.0.0.1',
            'headers' => ['X-Forwarded-For' => '45.134.26.100'],
        ]);
        $ip = $resolver->resolve($request);
        $this->t->assertEquals('45.134.26.100', $ip);
    }

    public function testSpoofedLeftEndOfXForwardedForIsIgnored(): void
    {
        $this->t->assertEquals('45.134.26.7', $this->resolve('10.0.0.1', '8.8.4.4, 45.134.26.7'));
        // Trusted and private hops on the way are skipped
        $this->t->assertEquals('45.134.26.7', $this->resolve('10.0.0.1', '8.8.4.4, 45.134.26.7, 192.168.1.5, 10.0.0.2'));
        $this->t->assertEquals('45.134.26.7', $this->resolve('10.0.0.1', '8.8.4.4, 45.134.26.7:51234'));
        $this->t->assertEquals('2a01:4f8::7', $this->resolve('10.0.0.1', '8.8.4.4, [2a01:4f8::7]:443'));
        // Unreadable right end: nothing left of it can be trusted
        $this->t->assertEquals('10.0.0.1', $this->resolve('10.0.0.1', '8.8.4.4, unknown'));
        $this->t->assertEquals('10.0.0.1', $this->resolve('10.0.0.1', '192.168.1.5'));
    }

    /**
     * Who is resolved and whether that address may be reported, for every way a
     * request can reach us. The attacker is 45.134.26.7 and forges 9.9.9.9.
     */
    public function testEveryChainWithAndWithoutForgedHeaders(): void
    {
        $me = '45.134.26.7';
        $v4 = '172.68.1.2';
        $v6 = '2400:cb00:1234::5';
        $worker = '2a06:98c0:3600::103';
        $local = ['127.0.0.1/32', '10.0.0.0/8'];
        $forged = ['X-Forwarded-For' => '9.9.9.9', 'X-Real-Ip' => '9.9.9.9', 'Cf-Connecting-Ip' => '9.9.9.9'];

        foreach ([
            // trusted_proxies, REMOTE_ADDR, headers, resolved, reportable
            'direct'                               => [$local, $me, [], $me, true],
            'direct, forged'                       => [$local, $me, $forged, $me, true],
            'direct, forged, no proxies'           => [[], $me, $forged, $me, true],
            'Cloudflare IPv4, empty list'          => [[], $v4, ['Cf-Connecting-Ip' => $me, 'X-Forwarded-For' => $me], $me, true],
            'Cloudflare IPv6, IPv4 list'           => [['172.64.0.0/13'], $v6, ['Cf-Connecting-Ip' => $me, 'X-Forwarded-For' => $me], $me, true],
            'Cloudflare, forged'                   => [$local, $v4, ['Cf-Connecting-Ip' => $me, 'X-Forwarded-For' => "9.9.9.9, {$me}", 'X-Real-Ip' => '9.9.9.9'], $me, true],
            'Cloudflare without any header'        => [[], $v4, [], $v4, false],
            'Cloudflare, local proxy'              => [$local, '127.0.0.1', ['Cf-Connecting-Ip' => $me, 'X-Forwarded-For' => "{$me}, {$v4}", 'X-Real-Ip' => $v4], $me, true],
            'Cloudflare IPv6, local proxy, forged' => [$local, '127.0.0.1', ['Cf-Connecting-Ip' => $me, 'X-Forwarded-For' => "9.9.9.9, {$me}, {$v6}", 'X-Real-Ip' => $v6], $me, true],
            'Cloudflare, proxy replaces the chain' => [$local, '127.0.0.1', ['Cf-Connecting-Ip' => $me, 'X-Forwarded-For' => $v4, 'X-Real-Ip' => $v4], $me, true],
            'Cloudflare, proxy sets X-Real-IP'     => [$local, '127.0.0.1', ['Cf-Connecting-Ip' => $me, 'X-Real-Ip' => $v4], $me, true],
            'local proxy'                          => [$local, '10.0.0.1', ['X-Forwarded-For' => $me, 'X-Real-Ip' => $me], $me, true],
            'local proxy, forged'                  => [$local, '10.0.0.1', ['X-Forwarded-For' => "9.9.9.9, {$me}", 'X-Real-Ip' => $me, 'Cf-Connecting-Ip' => '9.9.9.9'], $me, true],
            'local proxy, forged Cloudflare hop'   => [$local, '10.0.0.1', ['X-Forwarded-For' => "{$v4}, {$me}", 'Cf-Connecting-Ip' => '9.9.9.9'], $me, true],
            'X-Real-IP only'                       => [$local, '10.0.0.1', ['X-Real-Ip' => $me], $me, true],
            // The proxy vouches for one of the two, we cannot know for which
            'X-Real-IP only, forged Cloudflare'    => [$local, '10.0.0.1', ['X-Real-Ip' => $me, 'X-Forwarded-For' => $v4, 'Cf-Connecting-Ip' => '9.9.9.9'], $me, false],
            'X-Real-IP only, forged chain'         => [$local, '10.0.0.1', ['X-Real-Ip' => $me, 'X-Forwarded-For' => '9.9.9.9'], '9.9.9.9', false],
            'X-Real-IP only, both in the chain'    => [$local, '10.0.0.1', ['X-Real-Ip' => $me, 'X-Forwarded-For' => "{$me}, 9.9.9.9"], '9.9.9.9', false],
            'local proxy without headers'          => [$local, '10.0.0.1', [], '10.0.0.1', false],
            'public proxy without headers'         => [['45.9.20.1'], '45.9.20.1', [], '45.9.20.1', false],
            'everybody trusted'                    => [['0.0.0.0/0'], $me, [], $me, true],
            // The client is a Cloudflare Worker or a made-up address: nobody to report,
            // least of all the address it wrote into the header
            'Worker'                               => [[], $v4, ['Cf-Connecting-Ip' => $worker, 'X-Forwarded-For' => "9.9.9.9, {$worker}"], $worker, false],
            'Pseudo IPv4'                          => [[], $v4, ['Cf-Connecting-Ip' => '240.16.0.1', 'X-Forwarded-For' => '9.9.9.9, 240.16.0.1'], '240.16.0.1', false],
            'Worker, local proxy'                  => [$local, '127.0.0.1', ['Cf-Connecting-Ip' => $worker, 'X-Forwarded-For' => "9.9.9.9, {$worker}, {$v4}", 'X-Real-Ip' => $v4], $worker, false],
            'Worker, proxy sets X-Real-IP'         => [$local, '127.0.0.1', ['Cf-Connecting-Ip' => $worker, 'X-Forwarded-For' => "9.9.9.9, {$worker}", 'X-Real-Ip' => $v4], '9.9.9.9', false],
            'Worker, real_ip module'               => [$local, '127.0.0.1', ['Cf-Connecting-Ip' => $worker, 'X-Forwarded-For' => "9.9.9.9, {$worker}, {$worker}", 'X-Real-Ip' => $worker], $worker, false],
            'Worker calls the local proxy'         => [$local, '127.0.0.1', ['Cf-Connecting-Ip' => $worker, 'X-Forwarded-For' => "9.9.9.9, {$worker}"], '9.9.9.9', false],
            'Pseudo IPv4, local proxy'             => [$local, '127.0.0.1', ['Cf-Connecting-Ip' => '240.16.0.1', 'X-Forwarded-For' => "9.9.9.9, 240.16.0.1, {$v4}"], '240.16.0.1', false],
            'Pseudo IPv4, real_ip module'          => [$local, '127.0.0.1', ['Cf-Connecting-Ip' => '240.16.0.1', 'X-Forwarded-For' => '9.9.9.9, 240.16.0.1', 'X-Real-Ip' => '240.16.0.1'], '240.16.0.1', false],
            'proxy replaces the chain, forged'     => [$local, '127.0.0.1', ['Cf-Connecting-Ip' => $me, 'X-Forwarded-For' => $v4, 'X-Real-Ip' => '9.9.9.9'], '9.9.9.9', false],
            'own IPv6 proxy in long form'          => [['2A01:4F8:0001:0::1'], '2a01:4f8:1::1', ['X-Forwarded-For' => $me, 'X-Real-Ip' => $me], $me, true],
            'IPv6 in long form'                    => [$local, '10.0.0.1', ['X-Forwarded-For' => '2A01:4F8:0:0::7', 'X-Real-Ip' => '2a01:4f8::7'], '2a01:4f8::7', true],
        ] as $case => [$trusted, $remoteAddr, $headers, $expected, $reportable]) {
            $resolver = new IpResolver(new Config(['trusted_proxies' => $trusted]));
            $request = $this->createRequest(['ip' => $remoteAddr, 'headers' => $headers]);
            $request->setIp($resolver->resolve($request));
            $this->t->assertEquals([$expected, $reportable], [$request->getIp(), $resolver->isReportable($request)], $case);

            // What our own proxies add is no attempt to get around a limit
            if (!str_contains($case, 'forged') && $reportable) {
                $request = $this->createRequest(['ip' => $remoteAddr, 'headers' => $headers + ['Cf-Ray' => '8f-FRA', 'True-Client-Ip' => $expected]]);
                $request->setIp($expected);
                $this->t->assertEquals([], DetectionPipeline::createDefault()->analyze($request), $case);
            }
        }
    }

    public function testIpv4MappedAddressIsNormalised(): void
    {
        $this->t->assertEquals('45.134.26.7', $this->resolve('::ffff:45.134.26.7', ''));
        $this->t->assertEquals('45.134.26.7', $this->resolve('::ffff:10.0.0.1', '::ffff:45.134.26.7'));
    }

    private function resolve(string $remoteAddr, string $xForwardedFor): string
    {
        return (new IpResolver(new Config(['trusted_proxies' => ['10.0.0.0/8']])))->resolve($this->createRequest([
            'ip'      => $remoteAddr,
            'headers' => ['X-Forwarded-For' => $xForwardedFor],
        ]));
    }
}
