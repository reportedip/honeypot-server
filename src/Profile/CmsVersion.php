<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Profile;

/**
 * Versions the emulated systems advertise, in one place.
 *
 * Every template, trap and header takes its version from here, so a scanner
 * never sees two different versions of the same site.
 */
final class CmsVersion
{
    public const WORDPRESS = '7.1.1';
    public const DRUPAL = '11.2.0';
    public const JOOMLA = '5.3.0';
}
