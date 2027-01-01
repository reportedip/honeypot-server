<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Trap;

use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Core\Response;
use ReportedIp\Honeypot\Core\SiteSeed;
use ReportedIp\Honeypot\Detection\Honeytoken;
use ReportedIp\Honeypot\Persistence\Database;
use ReportedIp\Honeypot\Profile\CmsProfile;
use ReportedIp\Honeypot\Profile\WordPressProfile;
use ReportedIp\Honeypot\Trap\Data\WordPressPluginRegistry;
use ReportedIp\Honeypot\Trap\Data\WordPressThemeRegistry;

/**
 * Fake vulnerability response trap.
 *
 * Returns convincing fake vulnerable content for known vulnerability
 * and enumeration paths to lure and identify attackers.
 */
class FakeVulnTrap implements TrapInterface, DatabaseAwareInterface
{
    /** wp_generate_password() without the quotes and the backslash. */
    private const SALT_CHARACTERS = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_ []{}<>~`+=,.;:/?|';

    private ?Database $db = null;

    public function setDatabase(Database $db): void
    {
        $this->db = $db;
    }

    public function getName(): string
    {
        return 'fake_vuln';
    }

    public function handle(Request $request, Response $response, CmsProfile $profile): Response
    {
        foreach ($profile->getDefaultHeaders() as $name => $value) {
            $response->setHeader($name, $value);
        }

        $path = $request->getPath();

        // A second "?" means a crawler appended a sort link of the fake
        // directory listing to the URL it had (?C=N;O=D?C=N;O=D...). Serving
        // the listing again feeds that loop forever: one client sent 200,000
        // such requests in four hours. A 404 ends it after one step.
        if (substr_count($request->getUri(), '?') > 1) {
            return (new NotFoundTrap())->handle($request, $response, $profile);
        }

        return match ($profile->getName()) {
            'wordpress' => $this->handleWordPress($path, $request, $response, $profile),
            'drupal'    => $this->handleDrupal($path, $request, $response, $profile),
            'joomla'    => $this->handleJoomla($path, $request, $response, $profile),
            default     => $this->handleWordPress($path, $request, $response, $profile),
        };
    }

    /**
     * Handle WordPress vulnerability paths.
     */
    private function handleWordPress(
        string $path,
        Request $request,
        Response $response,
        CmsProfile $profile
    ): Response {
        // Copies of wp-config.php - Fake config with dummy DB credentials
        if (in_array($path, WordPressProfile::configCopies(), true)) {
            $config = $this->getFakeWpConfig($profile, $this->password($request));
            $response->setStatusCode(200);
            $response->setContentType('application/octet-stream');
            $response->setHeader('Content-Disposition', 'attachment; filename="' . basename($path) . '"');
            $response->setBody($config);
            return $response;
        }

        // readme.html - WordPress readme with the advertised version
        if ($path === '/readme.html') {
            $response->setStatusCode(200);
            $response->setContentType('text/html; charset=UTF-8');
            $response->setBody($this->getFakeReadmeHtml($profile->getVersion()));
            return $response;
        }

        // debug.log - Fake debug log with DB errors
        if ($path === '/wp-content/debug.log') {
            $response->setStatusCode(200);
            $response->setContentType('text/plain; charset=UTF-8');
            $response->setBody($this->getFakeDebugLog($profile->getSystemName()));
            return $response;
        }

        // /wp-json/wp/v2/users - Handled by RestApiTrap, but provide fallback
        if (str_starts_with($path, '/wp-json/wp/v2/users')) {
            $restApi = new RestApiTrap();
            return $restApi->handle($request, $response, $profile);
        }

        // ?author=1 - User enumeration redirect (must use absolute URL like real WordPress)
        if (str_contains($path, '?author=') || str_contains($request->getUri(), 'author=')) {
            $authorId = $request->getQueryParam('author');
            if ($authorId === '1') {
                $response->redirect($profile->getSiteUrl() . '/author/admin/', 301);
            } elseif ($authorId === '2') {
                $response->redirect($profile->getSiteUrl() . '/author/' . $profile->getSecondUser() . '/', 301);
            } else {
                $notFound = new NotFoundTrap();
                return $notFound->handle($request, $response, $profile);
            }
            return $response;
        }

        // /author/{slug}/ - Author page
        if (str_starts_with($path, '/author/')) {
            $slug = trim(explode('/', ltrim($path, '/'), 3)[1] ?? '');
            $data = $profile->getTemplateData();
            if (!in_array($slug, ['admin', $profile->getSecondUser(), ...array_column($data['site_content'], 'author')], true)) {
                return (new NotFoundTrap())->handle($request, $response, $profile);
            }
            $data['author_name'] = $slug;
            $data['is_author_page'] = true;
            $response->setStatusCode(200);
            $response->setContentType('text/html; charset=UTF-8');
            $response->renderTemplate(__DIR__ . '/../../templates/' . $profile->getTemplatePath() . '/home.php', $data);
            return $response;
        }

        // Plugin readme.txt - WPScan checks these for Stable tag
        if (preg_match('#^/wp-content/plugins/([\w-]+)/readme\.txt$#i', $path, $m)) {
            $readme = WordPressPluginRegistry::generateReadmeTxt($m[1]);
            if ($readme !== null) {
                $response->setStatusCode(200);
                $response->setContentType('text/plain; charset=UTF-8');
                $response->setBody($readme);
                return $response;
            }
            $notFound = new NotFoundTrap();
            return $notFound->handle($request, $response, $profile);
        }

        // Plugin changelog.txt - some scanners check this too
        if (preg_match('#^/wp-content/plugins/([\w-]+)/changelog\.txt$#i', $path, $m)) {
            $readme = WordPressPluginRegistry::generateReadmeTxt($m[1]);
            if ($readme !== null) {
                // Extract changelog section from readme
                $changelogStart = strpos($readme, '== Changelog ==');
                $changelog = $changelogStart !== false ? substr($readme, $changelogStart) : '';
                $response->setStatusCode(200);
                $response->setContentType('text/plain; charset=UTF-8');
                $response->setBody($changelog);
                return $response;
            }
            $notFound = new NotFoundTrap();
            return $notFound->handle($request, $response, $profile);
        }

        // Everything else below a plugin directory. Unknown slugs get the same 404
        // as any missing page: scanners ask for an invented one to spot honeypots.
        if (preg_match('#^/wp-content/plugins/([\w-]+)(?:/(.*))?$#i', $path, $m)) {
            $slug = $m[1];
            if (!WordPressPluginRegistry::hasPlugin($slug)) {
                return (new NotFoundTrap())->handle($request, $response, $profile);
            }
            if (preg_match('/\.(?!php$|css$|js$)\w+$/i', $path) === 1) {
                return (new NotFoundTrap())->handle($request, $response, $profile);
            }
            [$contentType, $body] = match (true) {
                ($m[2] ?? '') === $slug . '.php'        => ['text/plain', WordPressPluginRegistry::generateMainFileHeader($slug)],
                str_ends_with(strtolower($path), '.css') => ['text/css', WordPressPluginRegistry::generateMinimalCss($slug)],
                str_ends_with(strtolower($path), '.js')  => ['application/javascript', WordPressPluginRegistry::generateMinimalJs($slug)],
                default                                  => ['text/html', ''],
            };
            $response->setStatusCode(200);
            $response->setContentType($contentType . '; charset=UTF-8');
            $response->setBody($body ?? '');
            return $response;
        }

        // Theme style.css - WPScan checks for Version: header
        if (preg_match('#^/wp-content/themes/([\w-]+)/style\.css$#i', $path, $m)) {
            $styleCss = WordPressThemeRegistry::generateStyleCss($m[1]);
            if ($styleCss !== null) {
                $response->setStatusCode(200);
                $response->setContentType('text/css; charset=UTF-8');
                $response->setBody($styleCss);
                return $response;
            }
            $notFound = new NotFoundTrap();
            return $notFound->handle($request, $response, $profile);
        }

        if (preg_match('#^/wp-content/themes/([\w-]+)/readme\.txt$#i', $path, $m) === 1) {
            $readme = WordPressThemeRegistry::generateReadmeTxt($m[1]);
            return $readme !== null
                ? $response->setContentType('text/plain; charset=UTF-8')->setBody($readme)
                : (new NotFoundTrap())->handle($request, $response, $profile);
        }

        // Theme directory and subdirectories (known themes)
        if (preg_match('#^/wp-content/themes/([\w-]+)(?:/(.*))?$#i', $path, $m)) {
            $themeSlug = $m[1];
            $subpath = $m[2] ?? '';
            $dirResponse = WordPressThemeRegistry::getThemeDirectoryResponse($themeSlug, $subpath, $profile);
            if ($dirResponse !== null) {
                $response->setStatusCode($dirResponse['status']);
                $response->setContentType($dirResponse['content_type']);
                $response->setBody($dirResponse['body']);
                return $response;
            }
            if (!WordPressThemeRegistry::hasTheme($themeSlug)) {
                return (new NotFoundTrap())->handle($request, $response, $profile);
            }
        }

        // A file nobody knows. PHP files of plugins and themes print nothing when
        // they are called, everything else would be sent or not found.
        if (preg_match('#^/wp-content/.*\.(?!php$)\w+$#i', $path) === 1) {
            return (new NotFoundTrap())->handle($request, $response, $profile);
        }

        // /wp-content/uploads/ - Fake directory listing
        if (str_starts_with($path, '/wp-content/uploads/')) {
            $directories = $this->uploadDirectories(rtrim($path, '/') . '/');
            if ($directories === null) {
                return (new NotFoundTrap())->handle($request, $response, $profile);
            }
            $response->setStatusCode(200);
            $response->setContentType('text/html; charset=UTF-8');
            $response->setBody(ServerPage::listing($profile, rtrim($path, '/') . '/', $directories));
            return $response;
        }

        // /wp-includes/ - Fake forbidden
        if ($path === '/wp-includes' || str_starts_with($path, '/wp-includes/')) {
            $response->setStatusCode(403);
            $response->setContentType('text/html; charset=UTF-8');
            $response->setBody(ServerPage::forbidden($profile));
            return $response;
        }

        // /wp-content/ and subdirectories - WordPress default blank index.php ("Silence is golden.")
        if ($path === '/wp-content' || $path === '/wp-content/' || str_starts_with($path, '/wp-content/')) {
            $response->setStatusCode(200);
            $response->setContentType('text/html; charset=UTF-8');
            $response->setBody('');
            return $response;
        }

        // Fallback: 404
        $notFound = new NotFoundTrap();
        return $notFound->handle($request, $response, $profile);
    }

    /**
     * Handle Drupal vulnerability paths.
     */
    private function handleDrupal(
        string $path,
        Request $request,
        Response $response,
        CmsProfile $profile
    ): Response {
        // CHANGELOG.txt - scanners take the version from the first line
        if ($path === '/CHANGELOG.txt' || $path === '/core/CHANGELOG.txt') {
            $response->setStatusCode(200);
            $response->setContentType('text/plain; charset=UTF-8');
            $response->setBody($this->getFakeDrupalChangelog($profile->getVersion()));
            return $response;
        }

        // /sites/default/settings.php - Forbidden but leaks path info
        if ($path === '/sites/default/settings.php') {
            $response->setStatusCode(403);
            $response->setContentType('text/html; charset=UTF-8');
            $response->setBody(ServerPage::forbidden($profile));
            return $response;
        }

        // /user/1 - Fake admin user profile
        if (preg_match('#^/user/([12])$#', $path, $matches)) {
            $data = $profile->getTemplateData();
            $data['user_id'] = (int) $matches[1];
            $data['user_name'] = $matches[1] === '1' ? 'admin' : $profile->getSecondUser();
            $data['is_user_profile'] = true;
            $response->setStatusCode(200);
            $response->setContentType('text/html; charset=UTF-8');
            $response->renderTemplate(__DIR__ . '/../../templates/' . $profile->getTemplatePath() . '/home.php', $data);
            return $response;
        }

        // What the installer says on an installed site
        if ($path === '/core/install.php') {
            $response->setContentType('text/html; charset=UTF-8');
            return $response->setBody($this->getDrupalMaintenancePage(
                'Drupal already installed',
                '<ul><li>To start over, you must empty your existing database and copy <em>default.settings.php</em> over <em>settings.php</em>.</li>'
                    . '<li>To upgrade an existing installation, proceed to the <a href="/update.php">update script</a>.</li>'
                    . '<li>View your <a href="' . htmlspecialchars($profile->getSiteUrl(), ENT_QUOTES, 'UTF-8') . '">existing site</a>.</li></ul>'
            ));
        }

        // /update.php, /install.php - Access denied
        if (in_array($path, ['/update.php', '/install.php'], true)) {
            $response->setStatusCode(403);
            $response->setContentType('text/html; charset=UTF-8');
            $response->setBody($this->getDrupalMaintenancePage('Access denied', '<p>You are not authorized to access this page.</p>'));
            return $response;
        }

        // /sites/all/modules/ - Directory listing
        if (str_starts_with($path, '/sites/all/modules/')) {
            $response->setStatusCode(403);
            $response->setContentType('text/html; charset=UTF-8');
            $response->setBody(ServerPage::forbidden($profile));
            return $response;
        }

        $notFound = new NotFoundTrap();
        return $notFound->handle($request, $response, $profile);
    }

    /**
     * Handle Joomla vulnerability paths.
     */
    private function handleJoomla(
        string $path,
        Request $request,
        Response $response,
        CmsProfile $profile
    ): Response {
        // /administrator/manifests/files/joomla.xml - Version info
        if ($path === '/administrator/manifests/files/joomla.xml') {
            $response->setStatusCode(200);
            $response->setContentType('application/xml; charset=UTF-8');
            $response->setBody($this->getFakeJoomlaManifest($profile->getVersion()));
            return $response;
        }

        // /configuration.php.bak - Fake Joomla config
        if ($path === '/configuration.php.bak') {
            $response->setStatusCode(200);
            $response->setContentType('application/octet-stream');
            $response->setHeader('Content-Disposition', 'attachment; filename="configuration.php.bak"');
            $response->setBody($this->getFakeJoomlaConfig($profile, $this->password($request)));
            return $response;
        }

        // /components/... and /plugins/... - Directory listing. PHP files there
        // print nothing when they are called, other files do not exist.
        if (str_starts_with($path, '/components/') || str_starts_with($path, '/plugins/')) {
            if (preg_match('/\.(?!php$)\w+$/i', $path) === 1) {
                return (new NotFoundTrap())->handle($request, $response, $profile);
            }
            $directories = match (true) {
                $path === '/plugins/'           => ['authentication', 'content', 'editors', 'system', 'user'],
                substr_count($path, '/') < 5    => ['forms', 'language', 'services', 'src', 'tmpl'],
                default                         => [],
            };
            $response->setStatusCode(200);
            $response->setContentType('text/html; charset=UTF-8');
            $response->setBody(str_ends_with(strtolower($path), '.php') ? '' : ServerPage::listing($profile, rtrim($path, '/') . '/', $directories));
            return $response;
        }

        // /libraries/joomla/ - Directory listing
        if (str_starts_with($path, '/libraries/')) {
            $response->setStatusCode(403);
            $response->setContentType('text/html; charset=UTF-8');
            $response->setBody(ServerPage::forbidden($profile));
            return $response;
        }

        $notFound = new NotFoundTrap();
        return $notFound->handle($request, $response, $profile);
    }

    // ---------------------------------------------------------------
    // WordPress fake content generators
    // ---------------------------------------------------------------

    private function getFakeWpConfig(CmsProfile $profile, string $password): string
    {
        $name = $profile->getSystemName();
        $keys = '';
        foreach (['AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT'] as $key) {
            $value = SiteSeed::text($key, 64, self::SALT_CHARACTERS);
            $keys .= sprintf("define( %-19s'%s' );\n", "'{$key}',", $value);
        }

        return <<<PHP
<?php
/**
 * The base configuration for WordPress
 *
 * @package WordPress
 */

// ** Database settings - You can get this info from your web host ** //
/** The name of the database for WordPress */
define( 'DB_NAME', '{$name}_wp' );

/** Database username */
define( 'DB_USER', '{$name}_wp' );

/** Database password */
define( 'DB_PASSWORD', '{$password}' );

/** Database hostname */
define( 'DB_HOST', 'localhost' );

/** Database charset to use in creating database tables. */
define( 'DB_CHARSET', 'utf8mb4' );

/** The database collate type. */
define( 'DB_COLLATE', '' );

/**#@+
 * Authentication unique keys and salts.
 */
{$keys}
/**#@-*/

/**
 * WordPress database table prefix.
 */
\$table_prefix = 'wp_';

/**
 * For developers: WordPress debugging mode.
 */
define( 'WP_DEBUG', true );
define( 'WP_DEBUG_LOG', true );
define( 'WP_DEBUG_DISPLAY', false );

/** Absolute path to the WordPress directory. */
if ( ! defined( 'ABSPATH' ) ) {
    define( 'ABSPATH', __DIR__ . '/' );
}

/** Sets up WordPress vars and included files. */
require_once ABSPATH . 'wp-settings.php';
PHP;
    }

    private function getFakeReadmeHtml(string $version): string
    {
        return <<<HTML
<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>WordPress &rsaquo; ReadMe</title>
<style type="text/css">body{font-family:"Open Sans",sans-serif;font-size:14px;line-height:1.5;color:#444;margin:2em auto;max-width:700px;padding:0 20px}h1{color:#0073aa;font-size:36px;font-weight:400;margin-bottom:0}h1 img{margin-right:12px;vertical-align:middle}h2{font-size:20px;color:#23282d}a{color:#0073aa;text-decoration:none}a:hover{color:#00a0d2}</style>
</head>
<body>
<h1><img src="/wp-admin/images/wordpress-logo.png" alt="WordPress" width="140"> WordPress</h1>
<p>Semantic Personal Publishing Platform</p>
<h2>Version {$version}</h2>
<p>Welcome. WordPress is a very special project to me. Every developer and contributor adds something unique to the mix, and together we create something beautiful that I am proud to be a part of. Thousands of hours have gone into WordPress, and we are dedicated to making it better every day.</p>
<h2>Installation: Famous 5-minute install</h2>
<ol>
<li>Unzip the package in an empty directory and upload everything.</li>
<li>Open <code>wp-admin/install.php</code> in your browser.</li>
<li>Follow the instructions and set up your site.</li>
</ol>
<h2>System Requirements</h2>
<ul>
<li>PHP version 7.4 or greater.</li>
<li>MySQL version 5.7 or greater OR MariaDB version 10.4 or greater.</li>
</ul>
</body>
</html>
HTML;
    }

    private function getFakeDebugLog(string $name): string
    {
        $lines = explode("\n", <<<LOG
PHP Warning:  mysqli_real_connect(): (HY000/1045): Access denied for user '{$name}_wp'@'localhost' (using password: YES) in /var/www/html/wp-includes/class-wpdb.php on line 1987
PHP Notice:  Trying to get property 'post_type' of non-object in /var/www/html/wp-includes/post.php on line 243
PHP Warning:  Cannot modify header information - headers already sent by (output started at /var/www/html/wp-content/plugins/revslider/includes/slider.class.php:47) in /var/www/html/wp-includes/pluggable.php on line 1435
PHP Fatal error:  Allowed memory size of 268435456 bytes exhausted (tried to allocate 4096 bytes) in /var/www/html/wp-includes/wp-db.php on line 2056
PHP Warning:  file_get_contents(/var/www/html/wp-content/uploads/2024/01/backup.sql): failed to open stream: No such file or directory in /var/www/html/wp-content/plugins/backup-plugin/backup.php on line 112
PHP Notice:  Undefined index: user_login in /var/www/html/wp-includes/user.php on line 237
PHP Warning:  Invalid argument supplied for foreach() in /var/www/html/wp-content/themes/Avada/includes/lib/inc/class-fusion-dynamic-css.php on line 89
PHP Warning:  mysqli_real_connect(): (HY000/2002): Connection refused in /var/www/html/wp-includes/class-wpdb.php on line 1987
WordPress database error Table '{$name}_wp.wp_options' doesn't exist for query SELECT option_value FROM wp_options WHERE option_name = 'siteurl' LIMIT 1
PHP Notice:  Trying to access array offset on value of type bool in /var/www/html/wp-content/plugins/woocommerce/includes/class-wc-session-handler.php on line 73
PHP Warning:  call_user_func_array() expects parameter 1 to be a valid callback in /var/www/html/wp-includes/class-wp-hook.php on line 324
PHP Fatal error:  Uncaught Error: Class 'RevSliderFront' not found in /var/www/html/wp-content/plugins/revslider/revslider.php:75
PHP Warning:  session_start(): Cannot start session when headers already sent in /var/www/html/wp-content/plugins/contact-form-7/includes/controller.php on line 15
PHP Notice:  wp_enqueue_script was called incorrectly. Scripts and styles should not be registered or enqueued until the wp_enqueue_scripts hook. in /var/www/html/wp-includes/functions.php on line 5865
WordPress database error Got error 28 from storage engine for query SELECT * FROM wp_posts WHERE post_status = 'publish' ORDER BY post_date DESC LIMIT 10
LOG);
        $time = gmmktime(0, 0, 0) - 2 * 86400;
        $log = '';
        foreach (SiteSeed::shuffle('debug-log', $lines) as $line) {
            $time += SiteSeed::int('debug-log-' . $line, 600, 10000);
            $log .= gmdate('[d-M-Y H:i:s \U\T\C] ', $time) . $line . "\n";
        }

        return $log;
    }

    /**
     * Years in the upload directory and the months of each year.
     *
     * @return list<string>|null Null for a directory that does not exist.
     */
    private function uploadDirectories(string $path): ?array
    {
        $years = range((int) gmdate('Y') - 2, (int) gmdate('Y'));
        if ($path === '/wp-content/uploads/') {
            return array_map(strval(...), $years);
        }
        if (preg_match('#^/wp-content/uploads/(\d{4})/(?:(\d\d)/)?$#', $path, $match) !== 1 || !in_array((int) $match[1], $years, true)) {
            return null;
        }
        $months = range(1, (int) $match[1] === end($years) ? (int) gmdate('n') : 12);
        if (!isset($match[2])) {
            return array_map(static fn (int $month): string => sprintf('%02d', $month), $months);
        }

        return in_array((int) $match[2], $months, true) ? [] : null;
    }

    /**
     * Database password in a leaked configuration file, recognised when used.
     */
    private function password(Request $request): string
    {
        return Honeytoken::issueOrRandom($this->db, 'db_password', $request->getIp(), $request->getPath());
    }

    // ---------------------------------------------------------------
    // Drupal fake content generators
    // ---------------------------------------------------------------

    private function getFakeDrupalChangelog(string $version): string
    {
        [$major, $minor, $patch] = array_map('intval', explode('.', $version . '.0.0'));

        $changelog = '';
        for (; $patch >= 0; $patch--) {
            $heading = "Drupal {$major}.{$minor}.{$patch}";
            $changelog .= "\n{$heading}\n" . str_repeat('-', strlen($heading)) . "\n"
                . ($patch === 0 ? "- New minor release.\n" : "- Fixed security issues and bugs.\n");
        }

        return $changelog;
    }

    /**
     * A page outside the site, as the installer and the update script show it.
     */
    private function getDrupalMaintenancePage(string $title, string $html): string
    {
        return <<<HTML
<!DOCTYPE html>
<html lang="en" dir="ltr">
<head>
<meta charset="utf-8" />
<meta name="robots" content="noindex, nofollow" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>{$title} | Drupal</title>
<style>body{background:#f3f4f9;color:#232429;font-family:BlinkMacSystemFont,-apple-system,"Segoe UI",Roboto,sans-serif;line-height:1.5;margin:0;padding:3em 1em}main{background:#fff;border:1px solid #d3d4d9;margin:0 auto;max-width:48rem;padding:2em}h1{font-size:1.8em;line-height:1.3;margin:0 0 .6em}a{color:#003ecc}</style>
</head>
<body class="maintenance-page">
<main role="main">
<h1>{$title}</h1>
{$html}
</main>
</body>
</html>
HTML;
    }

    // ---------------------------------------------------------------
    // Joomla fake content generators
    // ---------------------------------------------------------------

    private function getFakeJoomlaManifest(string $version): string
    {
        $branch = implode('.', array_slice(explode('.', $version), 0, 2));

        return <<<XML
<?xml version="1.0" encoding="UTF-8"?>
<extension version="{$branch}" type="file" method="upgrade">
    <name>files_joomla</name>
    <author>Joomla! Project</author>
    <copyright>(C) 2019 Open Source Matters, Inc.</copyright>
    <license>GNU General Public License version 2 or later; see LICENSE.txt</license>
    <authorEmail>admin@joomla.org</authorEmail>
    <authorUrl>www.joomla.org</authorUrl>
    <version>{$version}</version>
    <description>FILES_JOOMLA_XML_DESCRIPTION</description>
    <scriptfile>administrator/components/com_admin/script.php</scriptfile>
    <update>
        <schemas>
            <schemapath type="mysql">administrator/components/com_admin/sql/updates/mysql</schemapath>
            <schemapath type="postgresql">administrator/components/com_admin/sql/updates/postgresql</schemapath>
        </schemas>
    </update>
    <fileset>
        <files>
            <folder>administrator</folder>
            <folder>api</folder>
            <folder>cache</folder>
            <folder>cli</folder>
            <folder>components</folder>
            <folder>images</folder>
            <folder>includes</folder>
            <folder>language</folder>
            <folder>layouts</folder>
            <folder>libraries</folder>
            <folder>media</folder>
            <folder>modules</folder>
            <folder>plugins</folder>
            <folder>templates</folder>
            <folder>tmp</folder>
            <file>htaccess.txt</file>
            <file>web.config.txt</file>
            <file>LICENSE.txt</file>
            <file>README.txt</file>
            <file>index.php</file>
        </files>
    </fileset>
</extension>
XML;
    }

    private function getFakeJoomlaConfig(CmsProfile $profile, string $password): string
    {
        $name = $profile->getSystemName();
        $domain = $profile->getDomain();
        $siteName = addcslashes($profile->getSiteName(), "'\\");
        $prefix = SiteSeed::text('table-prefix', 5, 'abcdefghijklmnopqrstuvwxyz0123456789');
        $secret = SiteSeed::text('joomla-secret', 16, 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789');

        return <<<PHP
<?php
class JConfig {
    public \$offline = false;
    public \$offline_message = 'This site is down for maintenance.<br>Please check back again soon.';
    public \$display_offline_message = 1;
    public \$offline_image = '';
    public \$sitename = '{$siteName}';
    public \$editor = 'tinymce';
    public \$captcha = '0';
    public \$list_limit = 20;
    public \$access = 1;
    public \$debug = false;
    public \$debug_lang = false;
    public \$debug_lang_const = true;
    public \$dbtype = 'mysqli';
    public \$host = 'localhost';
    public \$user = '{$name}_web';
    public \$password = '{$password}';
    public \$db = '{$name}_web';
    public \$dbprefix = '{$prefix}_';
    public \$dbencryption = 0;
    public \$dbsslverifyservercert = false;
    public \$dbsslkey = '';
    public \$dbsslcert = '';
    public \$dbsslca = '';
    public \$dbsslcipher = '';
    public \$force_ssl = 0;
    public \$live_site = '';
    public \$secret = '{$secret}';
    public \$gzip = false;
    public \$error_reporting = 'default';
    public \$helpurl = 'https://help.joomla.org/proxy?keyref=Help{major}{minor}:{keyref}&lang={langcode}';
    public \$offset = 'UTC';
    public \$mailer = 'mail';
    public \$mailfrom = 'web@mail.{$domain}';
    public \$fromname = '{$siteName}';
    public \$sendmail = '/usr/sbin/sendmail';
    public \$smtpauth = false;
    public \$smtpuser = '';
    public \$smtppass = '';
    public \$smtphost = 'localhost';
    public \$smtpsecure = 'none';
    public \$smtpport = 25;
    public \$caching = 0;
    public \$cache_handler = 'file';
    public \$cachetime = 15;
    public \$cache_platformprefix = false;
    public \$MetaDesc = '';
    public \$MetaAuthor = true;
    public \$MetaVersion = false;
    public \$robots = '';
    public \$sef = true;
    public \$sef_rewrite = false;
    public \$sef_suffix = false;
    public \$unicodeslugs = false;
    public \$feed_limit = 10;
    public \$feed_email = 'none';
    public \$log_path = '/var/www/html/administrator/logs';
    public \$tmp_path = '/var/www/html/tmp';
    public \$lifetime = 15;
    public \$session_handler = 'database';
    public \$shared_session = false;
    public \$session_metadata = true;
}
PHP;
    }
}
