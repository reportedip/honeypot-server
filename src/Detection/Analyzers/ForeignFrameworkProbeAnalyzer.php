<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Detection\Analyzers;

use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Detection\AnalyzerInterface;
use ReportedIp\Honeypot\Detection\DetectionResult;
use ReportedIp\Honeypot\Detection\PatternLibrary;

/**
 * Detects probes for non-CMS frameworks and appliances.
 *
 * The honeypot advertises itself as WordPress/Drupal/Joomla, so requests for
 * Tomcat Manager, Solr, Jenkins, WebLogic, Telerik, Fortinet/Cisco VPN
 * endpoints and similar only come from indiscriminate mass scanners spraying
 * every known exploit path at every host. That alone is a reliable signal.
 */
final class ForeignFrameworkProbeAnalyzer implements AnalyzerInterface
{
    public function getName(): string
    {
        return 'ForeignFrameworkProbe';
    }

    public function analyze(Request $request): ?DetectionResult
    {
        if (PatternLibrary::isMailClientLookup($request->getUri())) {
            return null;
        }

        $query = explode('?', $request->getUri(), 2)[1] ?? '';

        foreach ([
            [rawurldecode($request->getPath()), PatternLibrary::foreignFrameworkPaths()],
            [rawurldecode($query), PatternLibrary::foreignFrameworkQueries()],
        ] as [$subject, $patterns]) {
            foreach ($patterns as $pattern => $target) {
                if (!preg_match($pattern, $subject)) {
                    continue;
                }

                $comment = sprintf(
                    'Indiscriminate scan: probe for %s on a CMS honeypot (path: %s)',
                    $target,
                    substr($request->getUri(), 0, 200)
                );

                // Web app attack + hacking + indiscriminate-scan category.
                return new DetectionResult([21, 15, 61], $comment, 60, $this->getName());
            }
        }

        return null;
    }
}
