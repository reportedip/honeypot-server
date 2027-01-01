<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Network;

use ReportedIp\Honeypot\Core\Config;
use ReportedIp\Honeypot\Core\Request;

/**
 * Resolves the real client IP address.
 *
 * Handles proxy headers (Cloudflare, X-Forwarded-For, X-Real-IP)
 * and validates that proxy headers are only trusted from known ranges.
 */
final class IpResolver
{
    /** @var string[] Cloudflare IPv4 + IPv6 ranges (https://www.cloudflare.com/ips/) */
    private const CLOUDFLARE_RANGES = [
        // IPv4
        '173.245.48.0/20',
        '103.21.244.0/22',
        '103.22.200.0/22',
        '103.31.4.0/22',
        '141.101.64.0/18',
        '108.162.192.0/18',
        '190.93.240.0/20',
        '188.114.96.0/20',
        '197.234.240.0/22',
        '198.41.128.0/17',
        '162.158.0.0/15',
        '104.16.0.0/13',
        '104.24.0.0/14',
        '172.64.0.0/13',
        '131.0.72.0/22',
        // IPv6
        '2400:cb00::/32',
        '2606:4700::/32',
        '2803:f800::/32',
        '2405:b500::/32',
        '2405:8100::/32',
        '2a06:98c0::/29',
        '2c0f:f248::/32',
    ];

    /** @var string[] */
    private readonly array $trustedProxies;

    public function __construct(private readonly Config $config)
    {
        $this->trustedProxies = $config->get('trusted_proxies', self::CLOUDFLARE_RANGES);
    }

    /**
     * Whether the address is globally routable, i.e. may be reported.
     */
    public static function isPublic(string $ip): bool
    {
        return filter_var(self::normalize($ip), FILTER_VALIDATE_IP, FILTER_FLAG_GLOBAL_RANGE) !== false;
    }

    /**
     * Turn an IPv4-mapped IPv6 address (dual-stack sockets) into plain IPv4.
     */
    public static function normalize(string $ip): string
    {
        return preg_replace('/^::ffff:(?=\d+\.)/i', '', trim($ip)) ?? $ip;
    }

    /**
     * Resolve the real client IP from the request.
     *
     * Proxy headers count only when the connection comes from trusted_proxies.
     */
    public function resolve(Request $request): string
    {
        $remoteAddr = self::normalize($request->getServerParam('REMOTE_ADDR') ?? '0.0.0.0');

        if ($this->isTrustedProxy($remoteAddr)) {
            // 1. Check CF-Connecting-IP (Cloudflare)
            $cfIp = self::normalize($request->getHeader('Cf-Connecting-Ip') ?? '');
            if ($this->isCloudflare($remoteAddr) && self::isPublic($cfIp)) {
                return $cfIp;
            }

            // 2. Check X-Forwarded-For. Every proxy appends the address it saw,
            // so only the right end is trustworthy: the first public address
            // from the right that is not one of our proxies is the client.
            $hops = explode(',', $request->getHeader('X-Forwarded-For') ?? '');
            foreach (array_reverse($hops) as $hop) {
                // Some proxies append "ip:port" or "[ipv6]:port"
                $hop = preg_replace('/^(?:\[(.+)\](?::\d+)?|(\d+\.\d+\.\d+\.\d+):\d+)$/', '$1$2', trim($hop)) ?? '';
                $hop = self::normalize($hop);
                if (!$this->isValidIp($hop)) {
                    // Unreadable hop: everything left of it may be made up
                    break;
                }
                if (self::isPublic($hop) && !$this->isTrustedProxy($hop)) {
                    return $hop;
                }
            }

            // 3. Check X-Real-IP
            $realIp = self::normalize($request->getHeader('X-Real-Ip') ?? '');
            if (self::isPublic($realIp)) {
                return $realIp;
            }
        }

        // 4. Fall back to REMOTE_ADDR
        if ($this->isValidIp($remoteAddr)) {
            return $remoteAddr;
        }

        return '0.0.0.0';
    }

    /**
     * Check if the given IP is in a Cloudflare range.
     */
    private function isCloudflare(string $ip): bool
    {
        return CidrMatcher::matchesAny($ip, self::CLOUDFLARE_RANGES);
    }

    /**
     * Check if the given IP is a trusted proxy.
     */
    private function isTrustedProxy(string $ip): bool
    {
        return CidrMatcher::matchesAny($ip, $this->trustedProxies);
    }

    /**
     * Validate an IP address format.
     */
    private function isValidIp(string $ip): bool
    {
        return filter_var($ip, FILTER_VALIDATE_IP) !== false;
    }
}
