<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Tests\Unit;

use ReportedIp\Honeypot\Detection\CategoryRegistry;
use ReportedIp\Honeypot\Detection\DetectionPipeline;
use ReportedIp\Honeypot\Tests\TestCase;

/**
 * Pins the local category registry to the reportedip.com API catalogue.
 *
 * The API validates every reported category ID against its own table and
 * rejects the WHOLE report with HTTP 400 (`rest_invalid_param`) as soon as one
 * ID is unknown to it. A registry that drifts from the API therefore does two
 * kinds of damage: unknown IDs lose reports outright, and IDs whose meaning
 * differs get filed under the wrong threat (and the wrong severity) upstream.
 *
 * Source of truth: GET /wp-json/reportedip/v2/categories on reportedip.com.
 * When the API adds or renames a category, update this expectation list
 * together with the registry - never the registry alone.
 */
final class CategoryRegistryTest extends TestCase
{
    /**
     * Category ID => [API name, API severity level].
     *
     * @var array<int, array{string, int}>
     */
    private const API_CATALOGUE = [
         1 => ['DNS Compromise', 8],
         2 => ['DNS Poisoning', 9],
         3 => ['Fraud Orders', 6],
         4 => ['DDoS Attack', 9],
         5 => ['FTP Brute-Force', 7],
         6 => ['Ping of Death', 8],
         7 => ['Phishing', 9],
         8 => ['Fraud VoIP', 6],
         9 => ['Open Proxy', 5],
        10 => ['Web Spam', 4],
        11 => ['Email Spam', 4],
        12 => ['Blog Spam', 3],
        13 => ['VPN IP', 2],
        14 => ['Port Scan', 6],
        15 => ['Hacking', 8],
        16 => ['SQL Injection', 9],
        17 => ['Spoofing', 7],
        18 => ['Brute-Force', 7],
        19 => ['Bad Web Bot', 5],
        20 => ['Exploited Host', 8],
        21 => ['Web App Attack', 8],
        22 => ['SSH', 7],
        23 => ['IoT Targeted', 8],
        24 => ['Cryptocurrency Mining', 6],
        25 => ['Ransomware C&C', 10],
        26 => ['Banking Trojan', 10],
        27 => ['Mobile Malware', 8],
        28 => ['Supply Chain Attack', 10],
        29 => ['Zero-Day Exploit', 10],
        30 => ['Nation State', 10],
        31 => ['WP Login Brute Force', 7],
        32 => ['WP Admin Brute Force', 8],
        33 => ['WP XML-RPC Brute Force', 8],
        34 => ['WP REST API Abuse', 7],
        35 => ['WP Plugin Exploit', 8],
        36 => ['WP Theme Exploit', 8],
        37 => ['WP Core Exploit', 9],
        38 => ['WP Zero-Day Exploit', 10],
        39 => ['WP Comment Spam', 3],
        40 => ['WP Contact Form Spam', 4],
        41 => ['WP Registration Spam', 5],
        42 => ['WP Trackback Spam', 6],
        43 => ['WP File Upload Malware', 9],
        44 => ['WP Code Injection', 9],
        45 => ['WP Database Injection', 10],
        46 => ['WP Backdoor Installation', 10],
        47 => ['WP SEO Spam', 6],
        48 => ['WP Content Scraping', 5],
        49 => ['WP Fake SEO Bot', 6],
        50 => ['WP Redirect Hijacking', 7],
        51 => ['WP Resource Exhaustion', 7],
        52 => ['WP Media Library Abuse', 5],
        53 => ['WP Search Abuse', 4],
        54 => ['WP Cron Abuse', 6],
        55 => ['WP User Enumeration', 6],
        56 => ['WP Version Scanning', 7],
        57 => ['WP Plugin Scanning', 7],
        58 => ['WP Config Exposure', 8],
        59 => ['Honeytoken Triggered', 10],
        60 => ['Webshell Access', 9],
        61 => ['Indiscriminate Scan', 6],
        62 => ['Source Code Disclosure', 8],
        63 => ['Spider Trap', 5],
    ];

    public function testRegistryMatchesApiCatalogue(): void
    {
        $all = CategoryRegistry::getAll();

        foreach (self::API_CATALOGUE as $id => [$name, $severity]) {
            $this->t->assertTrue(
                isset($all[$id]),
                sprintf('Category %d (%s) is missing from the registry', $id, $name)
            );
            $this->t->assertEquals(
                $name,
                CategoryRegistry::getName($id),
                sprintf('Category %d name differs from the API catalogue', $id)
            );
            $this->t->assertEquals(
                $severity,
                CategoryRegistry::getSeverity($id),
                sprintf('Category %d severity differs from the API catalogue', $id)
            );
        }
    }

    public function testRegistryHasNoCategoriesUnknownToTheApi(): void
    {
        foreach (array_keys(CategoryRegistry::getAll()) as $id) {
            $this->t->assertTrue(
                isset(self::API_CATALOGUE[$id]),
                sprintf('Category %d is unknown to the API and would reject every report using it', $id)
            );
        }
    }

    public function testCategoryCountMatches(): void
    {
        $this->t->assertEquals(count(self::API_CATALOGUE), count(CategoryRegistry::getAll()));
    }

    public function testUnknownIdFallsBackGracefully(): void
    {
        $this->t->assertEquals('Unknown (999)', CategoryRegistry::getName(999));
        $this->t->assertEquals(5, CategoryRegistry::getSeverity(999));
    }

    public function testFormatBadgesWithoutUrlPrefix(): void
    {
        $html = CategoryRegistry::formatBadges('14,15');
        $this->t->assertStringContains('<span class="rip-badge', $html);
        $this->t->assertStringContains('Port Scan (14)', $html);
        $this->t->assertStringContains('Hacking (15)', $html);
    }

    public function testFormatBadgesWithUrlPrefix(): void
    {
        $html = CategoryRegistry::formatBadges('14', '/_hp_admin/logs?category=');
        $this->t->assertStringContains('<a href="/_hp_admin/logs?category=14"', $html);
        $this->t->assertStringContains('Port Scan (14)</a>', $html);
    }

    public function testGetCategoriesBySeverityClass(): void
    {
        $critical = CategoryRegistry::getCategoriesBySeverityClass('critical');
        $this->t->assertTrue(in_array(15, $critical, true));
        $this->t->assertTrue(in_array(16, $critical, true));

        $high = CategoryRegistry::getCategoriesBySeverityClass('high');
        $this->t->assertTrue(in_array(14, $high, true));
        $this->t->assertFalse(in_array(15, $high, true));
    }

    /**
     * The reported category must name what was seen: WordPress categories only for
     * WordPress, nothing a web server cannot see, no success nobody observed.
     */
    public function testAnalyzersReportFittingCategories(): void
    {
        $form = static fn (string $uri, array $post): array => ['uri' => $uri, 'method' => 'POST', 'postData' => $post];
        $pipeline = DetectionPipeline::createDefault();
        foreach ([
            ['XSS', [44, 21], ['uri' => '/?q=<script>alert(1)</script>']],
            ['WebshellAccess', [60, 15], ['uri' => '/c99.php']],
            ['ForeignFrameworkProbe', [21, 15, 61], ['uri' => '/manager/html']],
            ['ConfigAccess', [58, 15], ['uri' => '/wp-config.php.bak']],
            ['ConfigAccess', [62, 15], ['uri' => '/sites/default/settings.php']],
            ['BruteForce', [18, 31], $form('/wp-login.php', ['log' => 'admin', 'pwd' => 'admin'])],
            ['BruteForce', [18], $form('/user/login', ['name' => 'admin', 'pass' => 'admin'])],
            ['WpCronAbuse', [54], ['uri' => '/wp-cron.php?doing_wp_cron', 'method' => 'POST']],
            ['VersionFingerprinting', [56], ['uri' => '/readme.html']],
        ] as [$analyzer, $categories, $request]) {
            $found = [];
            foreach ($pipeline->analyze($this->createRequest($request)) as $result) {
                $found[$result->getAnalyzerName()] = $result->getCategories();
            }
            $this->t->assertEquals($categories, $found[$analyzer] ?? null, $analyzer . ' ' . $request['uri']);
        }
    }
}
