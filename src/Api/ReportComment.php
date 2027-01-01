<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Api;

/**
 * Builds the public comment of a report from queued log rows.
 *
 * A row's comment holds one text per detection, most severe first, joined by
 * " | ". Older versions wrote "[Analyzer] text | [Analyzer] text"; such
 * rows may still be queued after an update and are read as well.
 *
 * Comments are published, so everything an attacker or the honeypot put into
 * them is cleaned here: credentials, tokens, e-mail addresses and the
 * honeypot's own host name never leave the server.
 */
final class ReportComment
{
    /** The API accepts at most this many bytes. */
    public const MAX_BYTES = 1000;

    private const SEPARATOR = ' | ';
    private const MAX_CVES = 10;
    private const MAX_REQUESTS = 3;
    private const MAX_REQUEST_BYTES = 120;

    /** Words and schemes that make the API reject the whole report. */
    private const BLOCKED_WORDS = '/viagra|cialis|casino|poker|buy now|click here|free money/i';

    /** @var array<string, string> Pattern => replacement, applied in this order. */
    private const REDACTIONS = [
        // Credentials in a URL: scheme://user:pass@host
        '#://[^/\s@]+@#' => '://',
        // password=..., "token":"...", Authorization: Bearer ...
        '/((?:passw(?:or)?d|pwd|secret|token|api[_-]?key|authorization|cookie|sess(?:ion)?[_-]?id|nonce|wordpress_)[\w-]{0,64}'
            . '|(?<![a-z])pass(?![a-z]))(["\'\]]*\s*[=:]\s*)'
            . '(?:"[^"]*"?|\'[^\']*\'?|(?:(?:Basic|Bearer)\s+)?[^\s&;,"\')]+)/i' => '$1$2[redacted]',
        '/[\w.+%-]{1,64}(?:@|%40)[\w-]{1,63}(?:\.[\w-]{1,63}){1,8}/u' => '[email]',
        // JWT, honeytokens, AWS keys, hashes, other long random strings
        '/\beyJ[\w-]+\.[\w-]+(?:\.[\w-]*)?/' => '[redacted]',
        '/[g-z]{3}[0-9a-f]{16}|AKIA[0-9A-Z]{16}|[0-9a-f]{32,}/i' => '[redacted]',
        '/(?<![\w+])(?=\w*[a-z])(?=\w*[A-Z])(?=\w*\d)[\w+]{32,}=*/' => '[redacted]',
    ];

    /**
     * Join the detection texts of one request for storage in a log row.
     *
     * @param string[] $texts Most severe first.
     */
    public static function join(array $texts): string
    {
        return implode(self::SEPARATOR, array_unique(array_map(
            static fn (string $text): string => str_replace(self::SEPARATOR, ' / ', $text),
            $texts
        )));
    }

    /**
     * Build one comment for all queued rows of an IP.
     *
     * @param array<int, array<string, mixed>> $rows Rows of honeypot_logs, at least one.
     * @param string $fallbackHost Own host name for rows that did not record one.
     * @param string[] $ownHosts Names of this honeypot, whatever Host the client sent.
     */
    public static function build(array $rows, string $fallbackHost = '', array $ownHosts = []): string
    {
        usort($rows, static fn (array $a, array $b): int => (int) ($b['severity'] ?? 0) <=> (int) ($a['severity'] ?? 0));

        $cves = [];
        $requests = [];
        $texts = [];
        foreach ($rows as $row) {
            $hosts = [...$ownHosts, (string) ($row['host'] ?? '') ?: $fallbackHost];

            if (preg_match_all('/CVE-\d{4}-\d{4,}/', (string) ($row['cve'] ?? ''), $matches)) {
                $cves += array_flip($matches[0]);
            }

            $request = self::clean(
                strtoupper((string) ($row['request_method'] ?? 'GET')) . ' '
                    . rawurldecode(preg_split('/[?#]/', (string) ($row['request_uri'] ?? '/'), 2)[0] ?? '/'),
                $hosts
            );
            $requests[self::cut($request, self::MAX_REQUEST_BYTES)] = true;

            $texts[] = array_map(
                // The CVE IDs already open the comment.
                static fn (string $text): string => self::clean(preg_replace('/^(?:CVE-\d{4}-\d{4,}(?:, |: ))+/', '', $text) ?? $text, $hosts),
                self::split((string) ($row['comment'] ?? ''))
            );
        }

        $tail = sprintf(
            '%s%s%s.',
            count($rows) === 1 ? 'Request: ' : count($rows) . ' requests: ',
            implode(', ', array_slice(array_keys($requests), 0, self::MAX_REQUESTS)),
            count($requests) > self::MAX_REQUESTS ? ' and others' : ''
        );

        $head = implode(', ', array_slice(array_keys($cves), 0, self::MAX_CVES));
        if (count($cves) > self::MAX_CVES) {
            $head .= sprintf(' and %d more', count($cves) - self::MAX_CVES);
        }
        if ($head !== '') {
            $head .= ': ';
        }

        $findings = self::mergeFindings($texts);
        if ($findings !== '') {
            $findings = self::cut($findings, self::MAX_BYTES - strlen($head) - strlen($tail) - 2) . '. ';
        }

        return self::neutralise($head . $findings . $tail);
    }

    /**
     * Merge texts that share a headline ("Headline: detail; detail"), so ten
     * login attempts read as one sentence listing what differed.
     *
     * @param array<int, string[]> $texts One list per row, most severe first.
     */
    private static function mergeFindings(array $texts): string
    {
        $details = [];
        // The worst detection of every row comes before the second of any row.
        for ($i = 0; $i < max(array_map('count', $texts)); $i++) {
            foreach (array_column($texts, $i) as $text) {
                // The path is listed once with the requests.
                $text = rtrim(preg_replace('/ \(path: .*\)$/', '', $text) ?? $text, '. ');
                [$headline, $detail] = explode(': ', $text, 2) + [1 => ''];
                $details[$headline] ??= [];
                foreach (array_filter(explode('; ', $detail), 'strlen') as $item) {
                    $details[$headline][$item] = true;
                }
            }
        }

        $sentences = [];
        foreach ($details as $headline => $items) {
            if ($headline !== '') {
                $sentences[] = $headline . ($items === [] ? '' : ': ' . implode('; ', array_keys($items)));
            }
        }

        return implode('. ', $sentences);
    }

    /**
     * Split a stored row comment into the texts of the single detections.
     *
     * @return string[]
     */
    private static function split(string $comment): array
    {
        if (preg_match('/^\[\w+\] /', $comment) !== 1) {
            return explode(self::SEPARATOR, $comment);
        }

        return array_map(
            static fn (string $text): string => preg_replace('/^\[\w+\] /', '', $text) ?? $text,
            preg_split('/ \| (?=\[\w+\] )/', $comment) ?: []
        );
    }

    /**
     * Remove secrets, personal data and the honeypot's own host names.
     *
     * @param string[] $hosts
     */
    private static function clean(string $text, array $hosts): string
    {
        $text = preg_replace('/[\p{C}\s]+/u', ' ', mb_scrub($text, 'UTF-8')) ?? '';
        $text = preg_replace(array_keys(self::REDACTIONS), array_values(self::REDACTIONS), $text) ?? '';

        foreach ($hosts as $host) {
            $text = self::hideHost($text, $host);
        }

        return trim($text);
    }

    private static function hideHost(string $text, string $host): string
    {
        $host = strtolower(trim(preg_replace('/:\d+$/', '', $host) ?? '', '[].'));
        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            $text = str_ireplace($host, '[host]', $text);
        } elseif (str_contains($host, '.') && filter_var($host, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME) !== false) {
            // shop.example.com also matches example.com and example_com.zip
            $labels = explode('.', $host);
            $names = [];
            for ($i = 0; $i < count($labels) - 1; $i++) {
                $names[] = str_replace('\.', '[._-]', preg_quote(implode('.', array_slice($labels, $i)), '/'));
            }
            $text = preg_replace('/(?<![a-z0-9])(?:' . implode('|', $names) . ')(?![a-z0-9])/i', '[host]', $text) ?? '';
        }

        return $text;
    }

    /**
     * Disarm what the API refuses. Keeps the byte length.
     */
    private static function neutralise(string $text): string
    {
        $text = preg_replace('#http(s?://)#i', 'hxxp$1', $text) ?? '';

        return preg_replace_callback(
            self::BLOCKED_WORDS,
            static fn (array $m): string => substr_replace($m[0], '*', 1, 1),
            $text
        ) ?? '';
    }

    /**
     * Shorten to a byte length without splitting a UTF-8 character.
     */
    private static function cut(string $text, int $bytes): string
    {
        return strlen($text) <= $bytes ? $text : mb_strcut($text, 0, $bytes - 3, 'UTF-8') . '...';
    }
}
