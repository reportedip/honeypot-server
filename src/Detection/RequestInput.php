<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Detection;

use ReportedIp\Honeypot\Core\Request;

/**
 * Labelled request values, as the payload-scanning analyzers look at them.
 */
final class RequestInput
{
    /** Bytes of one value that the regex analyzers search; keeps a 1 MB form from taking 200 ms. */
    private const INSPECTED_BYTES = 16384;

    /**
     * Start and end of a long value. Both, because padding in front of a payload
     * is the usual way around a size limit.
     */
    public static function excerpt(string $value): string
    {
        $half = intdiv(self::INSPECTED_BYTES, 2);

        return strlen($value) <= self::INSPECTED_BYTES
            ? $value
            : substr($value, 0, $half) . "\n" . substr($value, -$half);
    }

    /**
     * Every query and POST value, nested arrays included.
     *
     * @return array<string, string> Label for the report comment => value.
     */
    public static function parameters(Request $request): array
    {
        $targets = [];
        foreach ($request->getFlatQuery() as $key => $value) {
            $targets["query param '{$key}'"] = self::excerpt($value);
        }
        foreach ($request->getFlatPost() as $key => $value) {
            $targets["POST field '{$key}'"] = self::excerpt($value);
        }

        return $targets;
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
     * Whether the Referer points to the host this request was sent to.
     */
    public static function hasOwnReferer(Request $request): bool
    {
        $referer = parse_url($request->getHeader('Referer') ?? '', PHP_URL_HOST);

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
