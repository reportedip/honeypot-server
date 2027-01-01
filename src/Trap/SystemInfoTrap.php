<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Trap;

use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Core\Response;
use ReportedIp\Honeypot\Core\SiteSeed;
use ReportedIp\Honeypot\Profile\CmsProfile;

/**
 * Fake server-info disclosure trap.
 *
 * Serves plausible fake output for the info-leak endpoints scanners love:
 * Apache mod_status (/server-status, /server-info) and Spring Boot Actuator
 * (/actuator, /actuator/env, /actuator/health). Keeps the scanner reading
 * instead of moving on with a bare 404.
 */
final class SystemInfoTrap implements TrapInterface
{
    public function getName(): string
    {
        return 'system_info';
    }

    public function handle(Request $request, Response $response, CmsProfile $profile): Response
    {
        // Match the profile's Server header to avoid a fingerprintable mismatch.
        $serverHeader = $profile->getDefaultHeaders()['Server'] ?? null;
        if ($serverHeader !== null) {
            $response->setHeader('Server', $serverHeader);
        }
        $path = $request->getPath();
        if (CmsProfile::runsOnNginx() && preg_match('#/server-(?:info|status)$#i', $path)) {
            return (new NotFoundTrap())->handle($request, $response, $profile); // pages of Apache
        }
        $response->setStatusCode(200);
        $response->setHeader('X-Content-Type-Options', 'nosniff');

        if (preg_match('#/actuator/health$#i', $path)) {
            $response->setContentType('application/vnd.spring-boot.actuator.v3+json');
            $response->setBody('{"status":"UP","groups":["liveness","readiness"]}');
            return $response;
        }

        if (preg_match('#/actuator/env$#i', $path)) {
            $response->setContentType('application/vnd.spring-boot.actuator.v3+json');
            $response->setBody($this->actuatorEnv($profile->getSystemName()));
            return $response;
        }

        if (preg_match('#/actuator/?$#i', $path)) {
            $response->setContentType('application/vnd.spring-boot.actuator.v3+json');
            $response->setBody($this->actuatorIndex($request->getBaseUrl()));
            return $response;
        }

        if (preg_match('#/server-info$#i', $path)) {
            $response->setContentType('text/html; charset=UTF-8');
            $response->setBody($this->serverInfo($profile));
            return $response;
        }

        // Default: /server-status
        $response->setContentType('text/html; charset=UTF-8');
        $response->setBody($this->serverStatus($profile));
        return $response;
    }

    private function serverStatus(CmsProfile $profile): string
    {
        // Restarted every two to eight weeks, with the traffic of a small site
        $period = SiteSeed::int('uptime', 14, 56) * 86400;
        $uptime = (time() + SiteSeed::int('restart', 0, $period)) % $period + 60;
        $now = gmdate('l, d-M-Y H:i:s') . ' UTC';
        $restart = gmdate('l, d-M-Y H:i:s', time() - $uptime) . ' UTC';
        $accesses = intdiv($uptime, SiteSeed::int('request-rate', 5, 90)) + 1;
        $traffic = number_format($accesses * SiteSeed::int('request-size', 9000, 40000) / 1048576, 1, '.', '');
        $host = htmlspecialchars((string) parse_url($profile->getSiteUrl(), PHP_URL_HOST), ENT_QUOTES, 'UTF-8');
        $address = ServerPage::address($profile);
        $busy = random_int(1, 4);
        $idle = 10 - $busy;
        $slots = str_pad(str_repeat('W', $busy) . str_repeat('_', 10 - $busy), 64, '.');

        return <<<HTML
        <!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN">
        <html><head><title>Apache Status</title></head><body>
        <h1>Apache Server Status for {$host} (via 127.0.0.1)</h1>
        <dl>
        <dt>Server Version: Apache/2.4.58 (Ubuntu)</dt>
        <dt>Server MPM: event</dt>
        <dt>Current Time: {$now}</dt>
        <dt>Restart Time: {$restart}</dt>
        <dt>Total accesses: {$accesses} - Total Traffic: {$traffic} MB</dt>
        <dt>{$busy} requests currently being processed, {$idle} idle workers</dt>
        </dl>
        <pre>{$slots}</pre>
        <hr>
        {$address}
        </body></html>
        HTML;
    }

    private function serverInfo(CmsProfile $profile): string
    {
        $address = ServerPage::address($profile);

        return <<<HTML
        <!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN">
        <html><head><title>Apache Server Information</title></head><body>
        <h1>Apache Server Information</h1>
        <dl><dt><strong>Server Version: Apache/2.4.58 (Ubuntu)</strong></dt>
        <dt>Server Built: 2024-04-04</dt></dl>
        <hr>
        <h2>Loaded Modules</h2>
        <p>core.c, mod_so.c, http_core.c, mod_php.c, mod_ssl.c, mod_rewrite.c, mod_headers.c</p>
        <hr>
        {$address}
        </body></html>
        HTML;
    }

    private function actuatorIndex(string $base): string
    {
        $b = rtrim($base, '/') . '/actuator';
        return '{"_links":{"self":{"href":"' . $b . '","templated":false},'
            . '"health":{"href":"' . $b . '/health","templated":false},'
            . '"env":{"href":"' . $b . '/env","templated":false},'
            . '"info":{"href":"' . $b . '/info","templated":false}}}';
    }

    private function actuatorEnv(string $name): string
    {
        return '{"activeProfiles":["production"],"propertySources":['
            . '{"name":"systemProperties","properties":{"java.version":{"value":"17.0.10"},'
            . '"user.timezone":{"value":"UTC"}}},'
            . '{"name":"applicationConfig","properties":{'
            . '"spring.datasource.url":{"value":"jdbc:mysql://localhost:3306/' . $name . '"},'
            . '"spring.datasource.username":{"value":"' . $name . '_prod"},'
            . '"server.port":{"value":"8080"}}}]}';
    }
}
