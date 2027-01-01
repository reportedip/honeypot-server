<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Admin;

use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Network\CidrMatcher;
use ReportedIp\Honeypot\Network\IpResolver;

/**
 * Finds a reverse proxy that is missing in trusted_proxies, from the request of
 * the operator. Without that entry every visitor has the address of the proxy,
 * and no attacker is recognised.
 */
final class ProxyCheck
{
    /** Returned instead of an address, because Cloudflare connects from many. */
    public const CLOUDFLARE = 'Cloudflare';

    /**
     * @param string[] $trusted Networks in trusted_proxies.
     * @return string|null Address to add, CLOUDFLARE, or null when all is well.
     */
    public static function missingProxy(Request $request, array $trusted): ?string
    {
        $forwarded = array_filter(array_map($request->getHeader(...), ['X-Forwarded-For', 'X-Real-Ip', 'Cf-Connecting-Ip']));
        if ($forwarded === []) {
            return null;
        }

        // A public address proves nothing: a browser behind a company proxy
        // sends these headers as well.
        $remote = IpResolver::normalize((string) $request->getServerParam('REMOTE_ADDR'));
        if (filter_var($remote, FILTER_VALIDATE_IP) !== false && !IpResolver::isPublic($remote) && !CidrMatcher::matchesAny($remote, $trusted)) {
            return $remote;
        }

        // The resolved visitor is a Cloudflare server although Cloudflare names
        // somebody else.
        $visitor = IpResolver::normalize((string) $request->getHeader('Cf-Connecting-Ip'));
        if ($visitor !== '' && $visitor !== $request->getIp() && CidrMatcher::matchesAny($request->getIp(), IpResolver::CLOUDFLARE_RANGES)) {
            return self::CLOUDFLARE;
        }

        return null;
    }
}
