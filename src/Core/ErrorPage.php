<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Core;

/**
 * Last-resort error page that looks like the emulated CMS failing.
 *
 * A bare 500, a PHP error message or a class name would tell a scanner that it
 * is talking to a honeypot.
 */
final class ErrorPage
{
    /**
     * Log the exception and answer with a neutral 500 page, unless a response
     * is already on its way.
     */
    public static function handle(\Throwable $e, string $cmsProfile): void
    {
        error_log(sprintf(
            'reportedip-honeypot-server: %s: %s in %s:%d',
            get_class($e),
            $e->getMessage(),
            $e->getFile(),
            $e->getLine()
        ));

        self::send($cmsProfile);
    }

    public static function send(string $cmsProfile): void
    {
        while (ob_get_level() > 0) {
            ob_end_clean();
        }

        if (headers_sent()) {
            return;
        }

        // Keep the server fingerprint of the regular pages.
        header_remove();
        try {
            $class = match (strtolower(trim($cmsProfile))) {
                'drupal' => \ReportedIp\Honeypot\Profile\DrupalProfile::class,
                'joomla' => \ReportedIp\Honeypot\Profile\JoomlaProfile::class,
                default  => \ReportedIp\Honeypot\Profile\WordPressProfile::class,
            };
            foreach (array_intersect_key((new $class())->getDefaultHeaders(), ['Server' => 1, 'X-Powered-By' => 1]) as $name => $value) {
                header($name . ': ' . $value);
            }
        } catch (\Throwable) {
            // The profile itself may be what is broken.
        }

        http_response_code(500);
        header('Content-Type: text/html; charset=UTF-8');
        header('Cache-Control: no-cache, must-revalidate, max-age=0');

        echo self::body($cmsProfile);
    }

    private static function body(string $cmsProfile): string
    {
        return match (strtolower(trim($cmsProfile))) {
            'drupal' => 'The website encountered an unexpected error. Try again later.<br />',
            'joomla' => <<<'HTML'
                <!DOCTYPE html>
                <html lang="en-gb" dir="ltr">
                <head>
                <meta charset="utf-8">
                <meta name="viewport" content="width=device-width, initial-scale=1">
                <title>Error: 500</title>
                </head>
                <body>
                <h1>The requested page can't be found.</h1>
                <p>An error has occurred while processing your request.</p>
                <p><a href="/">Home Page</a></p>
                <blockquote><span>500</span> Internal Server Error</blockquote>
                </body>
                </html>
                HTML,
            default => <<<'HTML'
                <!DOCTYPE html>
                <html lang="en-US">
                <head>
                <meta http-equiv="Content-Type" content="text/html; charset=UTF-8" />
                <meta name="viewport" content="width=device-width">
                <meta name='robots' content='max-image-preview:large, noindex, follow' />
                <title>WordPress &rsaquo; Error</title>
                <style type="text/css">
                html { background: #f1f1f1; }
                body { background: #fff; border: 1px solid #ccd0d4; color: #444; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Oxygen-Sans, Ubuntu, Cantarell, "Helvetica Neue", sans-serif; margin: 2em auto; padding: 1em 2em; max-width: 700px; }
                #error-page { margin-top: 50px; }
                #error-page p { font-size: 14px; line-height: 1.5; margin: 25px 0 20px; }
                a { color: #2271b1; }
                </style>
                </head>
                <body id="error-page">
                <div class="wp-die-message"><p>There has been a critical error on this website.</p><p><a href="https://wordpress.org/documentation/article/faq-troubleshooting/">Learn more about troubleshooting WordPress.</a></p></div></body>
                </html>
                HTML,
        };
    }
}
