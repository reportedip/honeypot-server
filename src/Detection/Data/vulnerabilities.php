<?php

declare(strict_types=1);

/**
 * Catalogue of the vulnerabilities this honeypot advertises and recognises.
 *
 * Read through ReportedIp\Honeypot\Detection\VulnerabilityCatalog, which also
 * documents the entry format. Facts only (identifiers, versions, request
 * indicators from public advisories), never exploit payloads.
 */

return [
    [
        'cve' => 'CVE-2026-0740', 'type' => 'wp-plugin', 'product' => 'Ninja Forms File Uploads',
        'slug' => 'ninja-forms-uploads', 'author' => 'Saturday Drive',
        'version' => '3.3.26', 'fixed' => '3.3.27',
        'title' => 'unauthenticated file upload', 'impact' => 'upload', 'score' => 95, 'exploited' => true,
        'signals' => [
            ['uri' => '/wp-admin/admin-ajax\.php', 'body' => '\bnf_fu_upload\b'],
            ['uri' => '/wp-admin/admin-ajax\.php\?.*\baction=nf_fu_upload\b'],
        ],
    ],
    [
        'cve' => 'CVE-2024-36401', 'type' => 'app', 'product' => 'GeoServer',
        'slug' => '', 'author' => 'OSGeo',
        'version' => '2.25.1', 'fixed' => '2.25.2',
        'title' => 'property name expression evaluation', 'impact' => 'rce', 'score' => 90, 'exploited' => true,
        'signals' => [
            ['uri' => '/geoserver/(?:wfs|wms|ows|web)\b'],
        ],
    ],
];
