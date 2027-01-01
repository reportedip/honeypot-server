<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Profile;

/**
 * Versions the emulated systems advertise, in one place.
 *
 * Every template, trap and header takes its version from here, so a scanner
 * never sees two different versions of the same site. Each one is the newest
 * release that is still open to the recently exploited core vulnerabilities
 * in the catalogue.
 */
final class CmsVersion
{
    public const WORDPRESS = '7.0.1';
    public const DRUPAL = '11.4.12';
    public const JOOMLA = '6.2.1';
}
