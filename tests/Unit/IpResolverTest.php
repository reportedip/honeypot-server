<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Tests\Unit;

use ReportedIp\Honeypot\Core\Config;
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

    public function testCloudflareIsOnlyTrustedWhenConfigured(): void
    {
        $resolver = new IpResolver(new Config(['trusted_proxies' => []]));
        $request = $this->createRequest([
            'ip'      => '172.68.10.10',
            'headers' => ['Cf-Connecting-Ip' => '8.8.4.4', 'X-Forwarded-For' => '8.8.4.4'],
        ]);
        $this->t->assertEquals('172.68.10.10', $resolver->resolve($request));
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
