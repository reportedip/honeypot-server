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
    public const CLOUDFLARE_RANGES = [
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

    /** Cloudflare can write IPv6 clients as made-up addresses of this range. */
    private const PSEUDO_IPV4 = '240.0.0.0/4';

    /** @var string[] */
    private readonly array $trustedProxies;

    /**
     * Cloudflare always counts as trusted, also when config.php lists other
     * proxies or none: it overwrites CF-Connecting-IP itself, so a connection
     * from its ranges cannot carry a forged one.
     */
    public function __construct(Config $config)
    {
        $this->trustedProxies = array_merge((array) $config->get('trusted_proxies', []), self::CLOUDFLARE_RANGES);
    }

    /**
     * Whether the address is globally routable.
     */
    public static function isPublic(string $ip): bool
    {
        return filter_var(self::normalize($ip), FILTER_VALIDATE_IP, FILTER_FLAG_GLOBAL_RANGE) !== false;
    }

    /**
     * Check if the given IP is in a Cloudflare range.
     */
    public static function isCloudflare(string $ip): bool
    {
        return CidrMatcher::matchesAny($ip, self::CLOUDFLARE_RANGES);
    }

    /**
     * One spelling per address: IPv6 in its short form, and an IPv4-mapped IPv6
     * address (dual-stack sockets) as plain IPv4.
     */
    public static function normalize(string $ip): string
    {
        $ip = trim($ip);
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            $ip = (string) inet_ntop((string) inet_pton($ip));
        }

        return preg_replace('/^::ffff:(?=\d+\.)/i', '', $ip) ?? $ip;
    }

    /**
     * The X-Forwarded-For chain, leftmost (claimed) client first. Entries that
     * are no address stay as they are.
     *
     * @return list<string>
     */
    public static function forwardedFor(Request $request): array
    {
        $header = $request->getHeader('X-Forwarded-For') ?? '';

        return $header === '' ? [] : array_map(
            // Some proxies append "ip:port" or "[ipv6]:port"
            static fn (string $hop): string => self::normalize(
                preg_replace('/^(?:\[(.+)\](?::\d+)?|(\d+\.\d+\.\d+\.\d+):\d+)$/', '$1$2', trim($hop)) ?? ''
            ),
            explode(',', $header)
        );
    }

    /**
     * Resolve the real client IP from the request.
     *
     * Proxy headers count only when the connection comes from a trusted proxy.
     */
    public function resolve(Request $request): string
    {
        $remoteAddr = self::normalize($request->getServerParam('REMOTE_ADDR') ?? '');

        if (!CidrMatcher::matchesAny($remoteAddr, $this->trustedProxies)) {
            return $this->isValidIp($remoteAddr) ? $remoteAddr : '0.0.0.0';
        }

        $cfIp = self::normalize($request->getHeader('Cf-Connecting-Ip') ?? '');
        if (self::isCloudflare($remoteAddr) && $this->isValidIp($cfIp)) {
            // Also when it cannot be reported (Workers, Pseudo IPv4): what else
            // the headers say was written by that client.
            return $cfIp;
        }

        // Every proxy appends the address it saw, so only the right end is
        // trustworthy: the first public address from the right that is not one
        // of our proxies is the client. Cloudflare wrote the hop before its own
        // address, so that one is the client in any case.
        $proxyHop = '';
        foreach (array_reverse(self::forwardedFor($request)) as $hop) {
            if (!$this->isValidIp($hop)) {
                // Unreadable hop: everything left of it may be made up
                break;
            }
            if ($this->isReportableAddress($hop) || self::isCloudflare($proxyHop) || CidrMatcher::matches($hop, self::PSEUDO_IPV4)) {
                return $hop;
            }
            if (self::isPublic($hop)) {
                $proxyHop = self::isCloudflare($hop) ? $hop : ($proxyHop ?: $hop);
            }
        }

        $realIp = self::normalize($request->getHeader('X-Real-Ip') ?? '');
        if ($this->isReportableAddress($realIp)) {
            return $realIp;
        }

        // The own proxy saw Cloudflare and passed on nothing but that address
        if (self::isCloudflare(self::isPublic($realIp) ? $realIp : $proxyHop) && self::isPublic($cfIp)) {
            return $cfIp;
        }

        return $remoteAddr;
    }

    /**
     * Whether the address may be reported: public, and neither one of our own
     * proxies nor a Cloudflare server. Those only pass on what others sent.
     */
    public function isReportableAddress(string $ip): bool
    {
        // "0.0.0.0/0" trusts the headers of everybody and names no proxy
        $proxies = array_filter($this->trustedProxies, static fn (string $range): bool => !str_ends_with($range, '/0'));

        return self::isPublic($ip) && !CidrMatcher::matchesAny(self::normalize($ip), $proxies);
    }

    /**
     * Whether the resolved address of a request may be reported.
     *
     * A proxy that sets X-Real-IP only hands X-Forwarded-For through as the
     * client made it up, and the other way round. When the two name different
     * clients, one of them may be an uninvolved third party. The same applies
     * when the request came through Cloudflare and its header names another one.
     */
    public function isReportable(Request $request): bool
    {
        $ip = self::normalize($request->getIp());
        if (!$this->isReportableAddress($ip)) {
            return false;
        }

        $remoteAddr = self::normalize($request->getServerParam('REMOTE_ADDR') ?? '');
        $realIp = self::normalize($request->getHeader('X-Real-Ip') ?? '');

        $cfIp = self::normalize($request->getHeader('Cf-Connecting-Ip') ?? '');
        if ($remoteAddr === $ip || (self::isCloudflare($remoteAddr) && $ip === $cfIp)) {
            return true;
        }
        if ($this->isValidIp($cfIp) && $cfIp !== $ip && $this->cameThroughCloudflare($request, $realIp, $ip)) {
            return false;
        }

        return $realIp === $ip || !$this->isReportableAddress($realIp);
    }

    /**
     * Whether a Cloudflare server stands between our own proxy and the client.
     */
    private function cameThroughCloudflare(Request $request, string $realIp, string $client): bool
    {
        if (self::isCloudflare($realIp)) {
            return true;
        }
        foreach (array_reverse(self::forwardedFor($request)) as $hop) {
            if ($hop === $client) {
                return false;
            }
            if (self::isCloudflare($hop)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Validate an IP address format.
     */
    private function isValidIp(string $ip): bool
    {
        return filter_var($ip, FILTER_VALIDATE_IP) !== false;
    }
}
