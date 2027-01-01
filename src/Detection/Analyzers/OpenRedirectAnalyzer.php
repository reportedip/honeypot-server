<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Detection\Analyzers;

use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Detection\AnalyzerInterface;
use ReportedIp\Honeypot\Detection\DetectionResult;
use ReportedIp\Honeypot\Detection\RequestInput;

/**
 * Detects open redirect attack attempts.
 *
 * Checks for query parameters commonly used for redirects that contain
 * external URLs, JavaScript protocol handlers, data URIs, and encoded
 * redirect payloads. Covers WordPress, Drupal, and Joomla redirect patterns.
 */
final class OpenRedirectAnalyzer implements AnalyzerInterface
{
    /** Query parameter names commonly used for redirects. */
    private const REDIRECT_PARAMS = [
        'redirect',
        'redirect_to',
        'return',
        'returnto',
        'next',
        'url',
        'goto',
        'destination',
        'continue',
        'rurl',
        'return_url',
        'redirect_url',
        'forward',
        'forward_to',
        'target',
        'redir',
    ];

    public function getName(): string
    {
        return 'OpenRedirect';
    }

    public function analyze(Request $request): ?DetectionResult
    {
        $findings = [];
        $maxScore = 0;

        // Only the URL can be handed to a victim. In a form body the one field that
        // works is redirect_to of the login form; a comment's "url" is a website.
        $allParams = RequestInput::query($request);
        $isLogin = (bool) preg_match('/\/wp-login\.php/i', $request->getPath());
        $postedRedirect = RequestInput::post($request)['redirect_to'] ?? null;
        if ($isLogin && $postedRedirect !== null) {
            $allParams += ['redirect_to' => $postedRedirect];
        }

        foreach ($allParams as $paramName => $paramValue) {
            if ($paramValue === '') {
                continue;
            }

            $paramNameLower = strtolower((string) $paramName);
            $isRedirectParam = in_array($paramNameLower, self::REDIRECT_PARAMS, true);

            if (!$isRedirectParam) {
                continue;
            }

            $decoded = $this->deepDecode($paramValue);

            // Check for external URLs (http:// or https:// pointing to a different domain)
            if ($this->containsExternalUrl($decoded, $request)) {
                $findings[] = sprintf(
                    'External URL in redirect param "%s": %s',
                    $paramName,
                    substr($decoded, 0, 100)
                );
                $maxScore = max($maxScore, $isLogin ? 75 : 70);
            }

            // Check for JavaScript protocol
            if (preg_match('/^\s*javascript\s*:/i', $decoded)) {
                $findings[] = sprintf('JavaScript protocol in redirect param "%s"', $paramName);
                $maxScore = max($maxScore, 80);
            }

            // Check for data: protocol
            if (preg_match('/^\s*data\s*:/i', $decoded)) {
                $findings[] = sprintf('Data URI in redirect param "%s"', $paramName);
                $maxScore = max($maxScore, 75);
            }

            // Check for encoded redirect URLs: %68%74%74%70 = "http"
            if (preg_match('/%68%74%74%70/i', $paramValue)) {
                $findings[] = sprintf('URL-encoded HTTP protocol in redirect param "%s"', $paramName);
                $maxScore = max($maxScore, 70);
            }

            // Check for double-encoded patterns
            if (preg_match('/%25[0-9a-fA-F]{2}%25[0-9a-fA-F]{2}/i', $paramValue)) {
                $findings[] = sprintf('Double-encoded redirect in param "%s"', $paramName);
                $maxScore = max($maxScore, 75);
            }

            // Protocol-relative URL (//evil.com)
            if (preg_match('#^\s*//[^/]#', $decoded)) {
                $findings[] = sprintf('Protocol-relative URL in redirect param "%s"', $paramName);
                $maxScore = max($maxScore, 65);
            }
        }

        if (empty($findings)) {
            return null;
        }

        $comment = sprintf(
            'Open redirect attempt detected: %s',
            implode('; ', array_slice($findings, 0, 3))
        );

        return new DetectionResult([50, 21], $comment, $maxScore, $this->getName());
    }

    /**
     * Check if a value contains an external URL (not relative or same-origin).
     */
    private function containsExternalUrl(string $value, Request $request): bool
    {
        // Match http:// or https:// URLs
        if (!preg_match('#https?://#i', $value)) {
            return false;
        }

        // Extract the hostname from the redirect target
        $parsed = parse_url($value);
        if ($parsed === false || !isset($parsed['host'])) {
            return false;
        }

        // Compare with current Host header
        $hostHeader = $request->getHeader('Host');
        if ($hostHeader === null || $hostHeader === '') {
            // No Host header means any external URL is suspicious
            return true;
        }

        // Strip port from Host header for comparison
        $currentHost = strtolower(explode(':', $hostHeader)[0]);
        $targetHost = strtolower($parsed['host']);

        return $currentHost !== $targetHost;
    }

    /**
     * Decode URL-encoded and HTML-entity-encoded values iteratively.
     */
    private function deepDecode(string $value, int $depth = 3): string
    {
        $decoded = $value;
        for ($i = 0; $i < $depth; $i++) {
            $next = rawurldecode(html_entity_decode($decoded, ENT_QUOTES | ENT_HTML5, 'UTF-8'));
            if ($next === $decoded) {
                break;
            }
            $decoded = $next;
        }
        return $decoded;
    }
}
