<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Detection\Analyzers;

use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Detection\AnalyzerInterface;
use ReportedIp\Honeypot\Detection\DetectionResult;
use ReportedIp\Honeypot\Detection\RequestInput;

/**
 * Detects Unicode and encoding-based attack techniques.
 *
 * Checks for overlong UTF-8 encoding, fullwidth character bypass,
 * Unicode normalization attacks (RTL override, zero-width space),
 * BOM injection, null byte variants, and mixed encoding bypass attempts.
 */
final class UnicodeEncodingAttackAnalyzer implements AnalyzerInterface
{
    /** Overlong UTF-8 encoding patterns (used to bypass security filters). */
    private const OVERLONG_PATTERNS = [
        '/%c0%af/i',           // Overlong encoding of /
        '/%c0%ae/i',           // Overlong encoding of .
        '/%c1%9c/i',           // Overlong encoding of \
        '/%c0%2f/i',           // Overlong variant of /
        '/%c0%5c/i',           // Overlong variant of \
        '/%c0%a0/i',           // Overlong space
        '/%e0%80%af/i',        // Three-byte overlong /
        '/%e0%80%ae/i',        // Three-byte overlong .
        '/%f0%80%80%af/i',     // Four-byte overlong /
    ];

    /**
     * Fullwidth . / \ < > and : standing in for their ASCII twins to get past a
     * filter. Between other non-ASCII characters they are ordinary punctuation of
     * Chinese and Japanese text.
     */
    private const FULLWIDTH_PATTERN = '/(?<!%[89a-f][0-9a-f])(?:%ef%bc%(?:8e|8f|bc|9c|9e))++(?!%[89a-f][0-9a-f])|%ef%bc%9a(?:%2f|\/|%ef%bc%8f)/i';

    /**
     * Invisible characters hidden in ASCII text: direction overrides, zero-width
     * space and joiners, word joiner, BOM. Persian text and many emojis need the
     * joiners, so next to other non-ASCII characters they are ordinary.
     */
    private const UNICODE_CONTROL_PATTERN = '/(?<!%[89a-f][0-9a-f])(?:%e2%80%(?:8[b-d]|a[de])|%e2%81%a0|%ef%bb%bf)++(?!%[89a-f][0-9a-f])/i';

    /** Null byte encoding variants. */
    private const NULL_BYTE_PATTERNS = [
        '/%00/',               // Standard null byte
        '/%u0000/i',           // Unicode null byte
        '/%25%30%30/i',        // Double-encoded null byte
        '/\\\\x00/',           // Escaped null byte
        '/\\\\0/',             // Escaped zero
    ];

    public function getName(): string
    {
        return 'UnicodeEncodingAttack';
    }

    public function analyze(Request $request): ?DetectionResult
    {
        $findings = [];
        $maxScore = 0;

        // Collect all targets to check (raw URI, path, query params, POST data, body)
        $targets = $this->collectTargets($request);

        foreach ($targets as $label => $value) {
            if ($value === '' || mb_strlen($value) < 3) {
                continue;
            }

            // Check for overlong UTF-8 encoding
            foreach (self::OVERLONG_PATTERNS as $pattern) {
                if (preg_match($pattern, $value)) {
                    $findings[] = sprintf('Overlong UTF-8 encoding in %s', $label);
                    $maxScore = max($maxScore, 70);
                    break;
                }
            }

            // Check for fullwidth character bypass
            if (preg_match(self::FULLWIDTH_PATTERN, $value)) {
                $findings[] = sprintf('Fullwidth Unicode character bypass in %s', $label);
                $maxScore = max($maxScore, 65);
            }

            // Check for Unicode control characters; pasted text brings them into forms
            if ($label !== 'request body' && preg_match(self::UNICODE_CONTROL_PATTERN, $value)) {
                $findings[] = sprintf('Unicode control character injection in %s', $label);
                $maxScore = max($maxScore, 60);
            }

            // Check for null bytes in various encodings
            foreach (self::NULL_BYTE_PATTERNS as $pattern) {
                if (preg_match($pattern, $value)) {
                    $findings[] = sprintf('Null byte injection in %s', $label);
                    $maxScore = max($maxScore, 70);
                    break;
                }
            }

            // Check for mixed encoding suggesting bypass attempts
            if ($this->hasMixedEncoding($value)) {
                $findings[] = sprintf('Mixed encoding bypass attempt in %s', $label);
                $maxScore = max($maxScore, 55);
            }
        }

        // Check raw URI for BOM injection specifically
        $rawUri = $request->getUri();
        if (preg_match('/%ef%bb%bf/i', $rawUri)) {
            $findings[] = 'Byte Order Mark (BOM) injection in URI';
            $maxScore = max($maxScore, 60);
        }

        // Check for IRI/Unicode in hostname parts via Host header
        $host = $request->getHeader('Host');
        if ($host !== null && $host !== '') {
            // Punycode (xn--) is the normal spelling of an internationalized domain.
            if (preg_match('/[^\x20-\x7E]/', $host) ||
                preg_match('/%[cC][0-9a-fA-F]%[0-9a-fA-F]{2}/', $host)) {
                $findings[] = sprintf('IRI/Unicode in hostname: %s', substr($host, 0, 80));
                $maxScore = max($maxScore, 60);
            }
        }

        // Multiple encoding attack indicators increase severity
        if (count($findings) >= 3) {
            $maxScore = max($maxScore, 75);
        }

        if (empty($findings)) {
            return null;
        }

        $comment = sprintf(
            'Unicode/encoding attack detected: %s',
            implode('; ', array_slice($findings, 0, 3))
        );

        return new DetectionResult([15, 21], $comment, $maxScore, $this->getName());
    }

    /**
     * Collect all string targets to analyze from the request.
     *
     * @return array<string, string>
     */
    private function collectTargets(Request $request): array
    {
        $targets = [];

        $targets['URI'] = $request->getUri();
        $targets['path'] = $request->getPath();

        $targets += RequestInput::parameters($request);
        // Also check parameter names
        foreach ($request->getFlatQuery() as $key => $val) {
            $targets["query key '{$key}'"] = (string) $key;
        }

        $body = RequestInput::excerpt($request->getBody());
        if ($body !== '') {
            $targets['request body'] = $body;
        }

        return $targets;
    }

    /**
     * Detect mixed encoding patterns suggesting bypass attempts.
     *
     * Mixed encoding is when the same string uses multiple encoding schemes
     * (e.g., combining URL encoding, HTML entities, and raw characters).
     */
    private function hasMixedEncoding(string $value): bool
    {
        $encodingTypes = 0;

        // Standard URL encoding
        if (preg_match('/%[0-9a-fA-F]{2}/', $value)) {
            $encodingTypes++;
        }

        // Double URL encoding
        if (preg_match('/%25[0-9a-fA-F]{2}/', $value)) {
            $encodingTypes++;
        }

        // Unicode escape encoding (%uXXXX)
        if (preg_match('/%u[0-9a-fA-F]{4}/i', $value)) {
            $encodingTypes++;
        }

        // HTML entity encoding
        if (preg_match('/&#x?[0-9a-fA-F]+;/', $value)) {
            $encodingTypes++;
        }

        // Backslash Unicode encoding (\uXXXX)
        if (preg_match('/\\\\u[0-9a-fA-F]{4}/', $value)) {
            $encodingTypes++;
        }

        // At least 3 different encoding types in the same value is suspicious
        return $encodingTypes >= 3;
    }
}
