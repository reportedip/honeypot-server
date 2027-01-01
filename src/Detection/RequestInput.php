<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Detection;

use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Network\IpResolver;

/**
 * Labelled request values, as the payload-scanning analyzers look at them.
 */
final class RequestInput
{
    /** Bytes of one value that the regex analyzers search; keeps a 1 MB form from taking 200 ms. */
    private const INSPECTED_BYTES = 16384;

    /** The same for all query and POST values together: a form may have a thousand fields. */
    private const INSPECTED_BYTES_TOTAL = 65536;

    /**
     * Traces of a payload that are looked for in the parts no regex sees. Plain
     * lowercase text, which takes milliseconds even for the largest request.
     */
    private const MARKERS = [
        '../', '..\\', '/etc/passwd', 'php://', '<?php', '<script', '<!entity', 'onerror=', '${jndi:', '__proto__',
        'information_schema', 'load_file(', 'sleep(', 'benchmark(', '/**/', 'eval(', 'system(', 'exec(', 'base64_decode(',
    ];
    private const UNION_SELECT = '/union\s{1,20}(?:all\s{1,20})?select/';
    private const MARKER_CONTEXT_BYTES = 600;

    /** @var \WeakMap<Request, array<string, string|array<string, string>>>|null What was cut already, per request. */
    private static ?\WeakMap $cut = null;

    /**
     * Start and end of a long value, and the surroundings of every marker in
     * between. Padding around a payload is the usual way around a size limit.
     */
    public static function excerpt(string $value): string
    {
        $half = intdiv(self::INSPECTED_BYTES, 2);

        return strlen($value) <= self::INSPECTED_BYTES
            ? $value
            : substr($value, 0, $half) . "\n" . self::aroundMarkers(substr($value, $half, -$half)) . substr($value, -$half);
    }

    /**
     * The raw body, cut like a long value.
     */
    public static function body(Request $request): string
    {
        return self::once($request, 'body', static fn (): string => self::excerpt($request->getBody()));
    }

    /**
     * Query values as the analyzers search them.
     *
     * @return array<string, string>
     */
    public static function query(Request $request): array
    {
        return self::once($request, 'query', static fn (): array => self::cutAll($request->getFlatQuery()));
    }

    /**
     * POST values as the analyzers search them.
     *
     * @return array<string, string>
     */
    public static function post(Request $request): array
    {
        return self::once($request, 'post', static fn (): array => self::cutAll($request->getFlatPost()));
    }

    /**
     * Every query and POST value, nested arrays included.
     *
     * @return array<string, string> Label for the report comment => value.
     */
    public static function parameters(Request $request): array
    {
        $targets = [];
        foreach (self::query($request) as $key => $value) {
            $targets["query param '{$key}'"] = $value;
        }
        foreach (self::post($request) as $key => $value) {
            $targets["POST field '{$key}'"] = $value;
        }

        return $targets;
    }

    /**
     * Cut every value, and all of them together. Short values come first, so a
     * payload cannot hide behind a few large fields. What exceeds the total is
     * searched for markers only.
     *
     * @param array<string, string> $values
     * @return array<string, string>
     */
    private static function cutAll(array $values): array
    {
        $lengths = array_map('strlen', $values);
        asort($lengths);
        $total = 0;
        foreach (array_keys($lengths) as $name) {
            if ($total < self::INSPECTED_BYTES_TOTAL) {
                $values[$name] = self::excerpt($values[$name]);
            } else {
                $values[$name] = $total < 2 * self::INSPECTED_BYTES_TOTAL ? self::aroundMarkers($values[$name]) : '';
            }
            $total += strlen($values[$name]);
        }

        return $values;
    }

    /**
     * The surroundings of the first occurrence of every marker, one per line.
     */
    private static function aroundMarkers(string $value): string
    {
        $lower = strtolower($value);
        $found = [];
        foreach (self::MARKERS as $marker) {
            $found[] = strpos($lower, $marker);
        }
        if (preg_match(self::UNION_SELECT, $lower, $match, PREG_OFFSET_CAPTURE) === 1) {
            $found[] = $match[0][1];
        }
        $found = array_filter($found, 'is_int');
        sort($found);

        $text = '';
        $end = 0;
        foreach ($found as $offset) {
            $start = max($end, $offset - intdiv(self::MARKER_CONTEXT_BYTES, 4));
            $end = max($end, $offset + self::MARKER_CONTEXT_BYTES);
            $text .= substr($value, $start, $end - $start) . "\n";
        }

        return $text;
    }

    /**
     * @template T of string|array<string, string>
     * @param \Closure(): T $cut
     * @return T
     */
    private static function once(Request $request, string $part, \Closure $cut): string|array
    {
        self::$cut ??= new \WeakMap();
        $parts = self::$cut[$request] ?? [];
        $parts[$part] ??= $cut();
        self::$cut[$request] = $parts;

        return $parts[$part];
    }

    /**
     * The given headers, as far as the client sent them.
     *
     * A Referer on our own host is left out: it only repeats the URL of the
     * previous request, which was analyzed when it was made.
     *
     * @param string[] $names
     * @return array<string, string> Label for the report comment => value.
     */
    public static function headers(Request $request, array $names): array
    {
        $targets = [];
        foreach ($names as $name) {
            $value = $request->getHeader($name);
            if ($value === null || $value === '' || ($name === 'Referer' && self::hasOwnReferer($request))) {
                continue;
            }
            $targets["header '{$name}'"] = $value;
        }

        return $targets;
    }

    /**
     * The part of X-Forwarded-For that the client sent itself. Behind a proxy
     * everything from the client's address on was appended on the way here.
     *
     * @return list<string>
     */
    public static function claimedHops(Request $request): array
    {
        $hops = IpResolver::forwardedFor($request);
        $client = self::clientPosition($request, $hops);

        return $client !== null
            ? array_slice($hops, 0, $client)
            : array_values(array_filter($hops, static fn (string $hop): bool => !self::isSetByProxy($request, $hop)));
    }

    /**
     * Whether an address in a header can come from a proxy in front of us: it
     * names the client, or the previous proxy as the next one saw it.
     */
    public static function isSetByProxy(Request $request, string $address): bool
    {
        $address = IpResolver::normalize($address);
        if ($address === IpResolver::normalize($request->getIp())) {
            return true;
        }

        // Cloudflare itself sends nothing but the address of the client
        if (!self::isProxied($request) || filter_var($address, FILTER_VALIDATE_IP) === false
            || IpResolver::isCloudflare(IpResolver::normalize($request->getServerParam('REMOTE_ADDR') ?? ''))) {
            return false;
        }
        if (!IpResolver::isPublic($address) || IpResolver::isCloudflare($address)) {
            return true;
        }
        $hops = IpResolver::forwardedFor($request);
        $client = self::clientPosition($request, $hops);

        return $client !== null && in_array($address, array_slice($hops, $client), true);
    }

    /**
     * Where a proxy put the client's address into the chain.
     *
     * @param list<string> $hops
     */
    private static function clientPosition(Request $request, array $hops): ?int
    {
        $found = self::isProxied($request) ? array_keys($hops, IpResolver::normalize($request->getIp()), true) : [];

        return $found === [] ? null : end($found);
    }

    /**
     * Whether the client address was taken from the headers of a trusted proxy.
     */
    private static function isProxied(Request $request): bool
    {
        return IpResolver::normalize($request->getServerParam('REMOTE_ADDR') ?? '') !== IpResolver::normalize($request->getIp());
    }

    /**
     * Whether another website made the visitor's browser send this request.
     *
     * Everything such a page can choose (URL and form body) says nothing about
     * the visitor. Cookies and the Authorization header stay out of its reach.
     */
    public static function isForeignInitiated(Request $request): bool
    {
        $own = self::host($request->getHeader('Host') ?? '');
        foreach (['Origin', 'Referer'] as $name) {
            $host = parse_url($request->getHeader($name) ?? '', PHP_URL_HOST);
            if (is_string($host) && strcasecmp($host, $own) !== 0) {
                return true;
            }
        }

        return $request->isCrossSite();
    }

    /**
     * Whether a fake login may set a cookie. Another website must not be able to
     * give its visitors one, they would be reported for it. Browsers send the
     * origin "null" for a form in a sandboxed frame or without a referrer.
     */
    public static function maySignIn(Request $request): bool
    {
        return !self::isForeignInitiated($request) && $request->getHeader('Origin') !== 'null';
    }

    /**
     * Whether the Referer (or the Origin) points to the host this request was sent to.
     */
    public static function hasOwnReferer(Request $request, string $header = 'Referer'): bool
    {
        $referer = parse_url($request->getHeader($header) ?? '', PHP_URL_HOST);

        return is_string($referer) && strcasecmp($referer, self::host($request->getHeader('Host') ?? '')) === 0;
    }

    /**
     * Host name without the port.
     */
    private static function host(string $header): string
    {
        return preg_replace('/:\d+$/', '', $header) ?? $header;
    }
}
