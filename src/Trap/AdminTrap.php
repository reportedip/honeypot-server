<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Trap;

use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Core\Response;
use ReportedIp\Honeypot\Persistence\Database;
use ReportedIp\Honeypot\Persistence\PayloadCapture;
use ReportedIp\Honeypot\Profile\CmsProfile;

/**
 * Fake CMS admin dashboard trap.
 *
 * Shows a convincing admin interface to waste attacker time, or redirects to
 * login if the attacker has not "authenticated". Attackers who slipped in via
 * the sticky-admin path (see {@see LoginTrap}) can try to upload plugins or
 * themes; those payloads are captured for intel and the install always "fails".
 */
class AdminTrap implements TrapInterface, DatabaseAwareInterface
{
    /** WordPress screens the template can render; all others are refused. */
    private const WORDPRESS_SCREENS = [
        'index.php', 'edit.php', 'plugins.php', 'users.php', 'plugin-install.php', 'theme-install.php',
    ];

    /** Every other PHP file in /wp-admin/. Anything else is not found, as on a real site. */
    private const WORDPRESS_FILES = [
        'about.php', 'admin-ajax.php', 'admin-post.php', 'admin.php', 'async-upload.php', 'authorize-application.php',
        'comment.php', 'contribute.php', 'credits.php', 'custom-background.php', 'custom-header.php', 'customize.php',
        'edit-comments.php', 'edit-tags.php', 'erase-personal-data.php', 'export-personal-data.php', 'export.php',
        'freedoms.php', 'import.php', 'install.php', 'link-add.php', 'link-manager.php', 'link.php', 'media-new.php',
        'media-upload.php', 'media.php', 'moderation.php', 'ms-admin.php', 'ms-delete-site.php', 'ms-edit.php',
        'ms-options.php', 'ms-sites.php', 'ms-themes.php', 'ms-upgrade-network.php', 'ms-users.php', 'my-sites.php',
        'nav-menus.php', 'network.php', 'options-discussion.php', 'options-general.php', 'options-media.php',
        'options-permalink.php', 'options-privacy.php', 'options-reading.php', 'options-writing.php', 'options.php',
        'plugin-editor.php', 'post-new.php', 'post.php', 'press-this.php', 'privacy-policy-guide.php', 'privacy.php',
        'profile.php', 'revision.php', 'setup-config.php', 'site-editor.php', 'site-health.php', 'term.php',
        'theme-editor.php', 'themes.php', 'tools.php', 'update-core.php', 'update.php', 'upgrade.php', 'upload.php',
        'user-edit.php', 'user-new.php', 'widgets.php',
    ];

    private ?Database $db = null;

    public function getName(): string
    {
        return 'admin';
    }

    public function setDatabase(Database $db): void
    {
        $this->db = $db;
    }

    public function handle(Request $request, Response $response, CmsProfile $profile): Response
    {
        foreach ($profile->getDefaultHeaders() as $name => $value) {
            $response->setHeader($name, $value);
        }

        // Check for a fake auth cookie to decide whether to show admin or redirect
        $cookies = $request->getHeader('Cookie') ?? '';
        $isAuthenticated = preg_match('/(?:^|;\s*)(?:wordpress_logged_in|S?SESS\w*=|joomla_user_state)/', $cookies) === 1;
        $isUpload = $isAuthenticated && $request->isPost() && $this->isUploadRequest($request);

        // Joomla shows the login form at the requested address instead of redirecting.
        if (!$isAuthenticated && $request->getPath() === '/administrator/index.php') {
            $login = new LoginTrap();
            if ($this->db !== null) {
                $login->setDatabase($this->db);
            }

            return $login->handle($request, $response, $profile);
        }

        if ($profile->getName() === 'wordpress' && !$isUpload) {
            $answer = $this->answerWithoutLogin($request, $response, $profile);
            if ($answer !== null) {
                return $answer;
            }
        }

        if (!$isAuthenticated) {
            return match ($profile->getName()) {
                'wordpress' => $response->redirect($profile->getLoginPath()
                    . '?redirect_to=' . urlencode($profile->getSiteUrl() . $request->getUri()) . '&reauth=1'),
                'drupal'    => (new NotFoundTrap())->deny($request, $response, $profile),
                default     => (new NotFoundTrap())->handle($request, $response, $profile),
            };
        }

        // Authenticated (fake) session: capture plugin/theme upload payloads.
        if ($isUpload) {
            if ($this->db !== null) {
                self::captureUpload($this->db, $request, 'admin_upload');
            }
            $uploadFailed = str_contains($request->getUri(), 'upload-theme') ? 'theme' : 'plugin';
        }

        $data = $profile->getTemplateData();
        $data['request_path'] = $request->getPath();
        $data['current_user'] = LoginTrap::userOfSession($cookies, $profile);
        $data['request_query'] = $request->getQueryParams();
        $data['upload_failed'] = $uploadFailed ?? null;
        $response->setStatusCode(200);

        if ($profile->getName() === 'wordpress' && !isset($uploadFailed)
            && !in_array($this->wordPressFile($request), self::WORDPRESS_SCREENS, true)) {
            $data['die_message'] = $data['content_language'] === 'de'
                ? '<p>Du bist leider nicht berechtigt, auf diese Seite zuzugreifen.</p>'
                : '<p>Sorry, you are not allowed to access this page.</p>';
            $response->setStatusCode(403);
        }
        $templatePath = __DIR__ . '/../../templates/' . $profile->getTemplatePath() . '/admin.php';

        $response->setContentType('text/html; charset=UTF-8');
        $response->renderTemplate($templatePath, $data);

        return $response;
    }

    /**
     * Name of the requested file in /wp-admin/, or null for a path that leads nowhere.
     */
    private function wordPressFile(Request $request): ?string
    {
        return preg_match('#^/wp-admin/(?:(?:network|user)/)?([\w-]+\.php)?$#', $request->getPath(), $match) === 1
            ? ($match[1] ?? 'index.php')
            : null;
    }

    /**
     * What WordPress answers before it asks for a login, or null if it asks.
     */
    private function answerWithoutLogin(Request $request, Response $response, CmsProfile $profile): ?Response
    {
        if ($request->getPath() === '/wp-admin') {
            return $response->redirect('/wp-admin/', 301);
        }

        $file = $this->wordPressFile($request);
        if (!in_array($file, [...self::WORDPRESS_SCREENS, ...self::WORDPRESS_FILES], true)) {
            return (new NotFoundTrap())->handle($request, $response, $profile);
        }

        $response->setContentType('text/html; charset=UTF-8');
        if ($file === 'admin-ajax.php') {
            return $response->setStatusCode(400)->setHeader('X-Robots-Tag', 'noindex')->setBody('0');
        }
        if ($file === 'admin-post.php') {
            return $response->setBody('');
        }

        $data = $profile->getTemplateData();
        $isGerman = $data['content_language'] === 'de';
        $login = '<p><a href="' . htmlspecialchars($profile->getSiteUrl(), ENT_QUOTES, 'UTF-8') . '/wp-login.php">' . ($isGerman ? 'Anmelden' : 'Log In') . '</a></p>';
        $message = match ($file) {
            'install.php'      => ($isGerman
                ? '<h1>Bereits installiert</h1><p>Du hast WordPress offenbar bereits installiert. Um es neu zu installieren, leere bitte zuerst die alten Datenbanktabellen.</p>'
                : '<h1>Already Installed</h1><p>You appear to have already installed WordPress. To reinstall please clear your old database tables first.</p>') . $login,
            'setup-config.php' => $isGerman
                ? '<p>Die Datei <code>wp-config.php</code> existiert bereits. Wenn du Konfigurationswerte in dieser Datei zurücksetzen musst, lösche sie bitte zuerst. Du kannst versuchen, <a href="install.php">jetzt zu installieren</a>.</p>'
                : '<p>The file <code>wp-config.php</code> already exists. If you need to reset any of the configuration items in this file, please delete it first. You may try <a href="install.php">installing now</a>.</p>',
            default            => null,
        };
        if ($message === null) {
            return null;
        }

        return $response->setStatusCode($file === 'install.php' ? 200 : 409)
            ->renderTemplate(__DIR__ . '/../../templates/wordpress/admin.php', $data + ['die_message' => $message]);
    }

    /**
     * Whether the request targets a plugin/theme/media upload endpoint or
     * carries uploaded files.
     */
    private function isUploadRequest(Request $request): bool
    {
        $uri = $request->getUri();

        if (preg_match('#/wp-admin/(update|async-upload|media-new)\.php#i', $uri)
            || preg_match('#action=(upload-plugin|upload-theme|upload-attachment)#i', $uri)
            || preg_match('#/administrator/index\.php\?option=com_installer#i', $uri)) {
            return true;
        }

        // Multipart upload with attached files.
        return $request->getFiles() !== [];
    }

    /**
     * Persist uploaded file contents (multipart) or the raw body for intel.
     */
    public static function captureUpload(Database $db, Request $request, string $type): void
    {
        $capture = new PayloadCapture($db);
        $captured = false;

        foreach ($request->getFiles() as $file) {
            $content = $file['tmp_name'] === '' ? '' : (string) @file_get_contents($file['tmp_name']);
            if ($content === '') {
                continue;
            }
            $capture->store($request, $type, $content, $file['name'], $file['type']);
            $captured = true;
        }

        // Fall back to the raw body (e.g. base64 / raw-POST uploads).
        $body = $request->getBody();
        if (!$captured && $body !== '') {
            $capture->store($request, $type . '_body', $body, basename($request->getPath()));
        }
    }
}
