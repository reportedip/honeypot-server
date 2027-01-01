<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Detection\Analyzers;

use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Detection\AnalyzerInterface;
use ReportedIp\Honeypot\Detection\DetectionResult;

/**
 * Detects WordPress user enumeration attempts.
 *
 * Covers author query parameter probing, REST API user endpoint access,
 * rest_route parameter enumeration, and oEmbed author info probing. Author
 * archives are linked from every post and author sitemaps are read by search
 * engines, so neither is reported.
 */
final class UserEnumerationAnalyzer implements AnalyzerInterface
{
    public function getName(): string
    {
        return 'UserEnumeration';
    }

    public function analyze(Request $request): ?DetectionResult
    {
        $path = $request->getPath();
        $uri = $request->getUri();

        $findings = [];
        $maxScore = 0;

        // Check author query parameter with numeric value
        $this->checkAuthorParam($request, $findings, $maxScore);

        // Check REST API users endpoint
        $this->checkRestApiUsers($path, $findings, $maxScore);

        // Check /?rest_route=/wp/v2/users
        $this->checkRestRoute($request, $findings, $maxScore);

        // Author names read from posts or comments instead of the users route.
        // A list of posts on another website asks for titles and links as well.
        $query = rawurldecode(explode('?', $uri, 2)[1] ?? '');
        if (preg_match('#/wp-json/wp/v2/|(?<![^?&])rest_route=/*wp/v2/#i', rawurldecode($uri))
            && preg_match('/(?<![^&])_fields(?:\[\d*\])?=[\s+,]*(?:(?:author(?:_name|_url)?|_embedded)[\s+,]*)+(?:&|$)/i', $query)) {
            $findings[] = 'Author names requested from the WordPress REST API';
            $maxScore = max($maxScore, 60);
        }

        // Check /wp-json/oembed with author info
        $this->checkOembedAuthor($path, $uri, $findings, $maxScore);

        if (empty($findings)) {
            return null;
        }

        $comment = sprintf(
            'User enumeration attempt: %s (path: %s)',
            implode('; ', array_slice(array_unique($findings), 0, 3)),
            substr($uri, 0, 200)
        );

        return new DetectionResult([55, 15], $comment, $maxScore, $this->getName());
    }

    private function checkAuthorParam(Request $request, array &$findings, int &$maxScore): void
    {
        $authorParam = $request->getQueryParam('author');
        if ($authorParam !== null && preg_match('/^\d+$/', $authorParam)) {
            $findings[] = sprintf('Author ID enumeration via query parameter (author=%s)', $authorParam);
            $maxScore = max($maxScore, 65);
        }
    }

    private function checkRestApiUsers(string $path, array &$findings, int &$maxScore): void
    {
        if (preg_match('#/wp-json/(?:wp/v2|[\w-]+/v\d+)/users(?![\w-])#i', $path)) {
            $findings[] = 'WordPress REST API user enumeration';
            $maxScore = max($maxScore, 80);
        }
    }

    private function checkRestRoute(Request $request, array &$findings, int &$maxScore): void
    {
        $restRoute = $request->getQueryParam('rest_route');
        if ($restRoute !== null && preg_match('#^/*(?:wp/v2|[\w-]+/v\d+)/users(?![\w-])#i', $restRoute)) {
            $findings[] = 'WordPress REST API user enumeration via rest_route parameter';
            $maxScore = max($maxScore, 80);
        }
    }

    private function checkOembedAuthor(string $path, string $uri, array &$findings, int &$maxScore): void
    {
        if (preg_match('#/wp-json/oembed#i', $path)) {
            // Every page links its own oEmbed URL, so only the author lookup counts.
            if (preg_match('/author/i', $uri)) {
                $findings[] = 'oEmbed author info probing';
                $maxScore = max($maxScore, 60);
            }
        }
    }
}
