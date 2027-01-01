<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Detection\Analyzers;

use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Detection\AnalyzerInterface;
use ReportedIp\Honeypot\Detection\DetectionResult;
use ReportedIp\Honeypot\Detection\SpiderTrap;

/**
 * Detects hits on the spider-trap bait paths.
 *
 * Every bait path is disallowed in robots.txt; some are also listed in the
 * sitemap or behind a hidden home-page link. Requesting one means the client
 * ignores robots.txt or harvested it for targets. Humans do not see the links
 * and crawlers that follow the rules stay away.
 */
final class SpiderTrapAnalyzer implements AnalyzerInterface
{
    public function getName(): string
    {
        return 'SpiderTrap';
    }

    public function analyze(Request $request): ?DetectionResult
    {
        if (!SpiderTrap::matches($request->getPath())) {
            return null;
        }

        $comment = sprintf(
            'Spider trap: request for a hidden bait path that robots.txt disallows (path: %s)',
            substr($request->getPath(), 0, 200)
        );

        // Bad web bot + content scraping + spider-trap category.
        return new DetectionResult([19, 48, 63], $comment, 55, $this->getName());
    }
}
