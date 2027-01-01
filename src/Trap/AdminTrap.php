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
        $isAuthenticated = str_contains($cookies, 'wordpress_logged_in')
            || str_contains($cookies, 'SESS')
            || str_contains($cookies, 'joomla_user_state');

        // Joomla shows the login form at the requested address instead of redirecting.
        if (!$isAuthenticated && $request->getPath() === '/administrator/index.php') {
            return (new LoginTrap())->handle($request, $response, $profile);
        }

        if (!$isAuthenticated) {
            // Redirect to login page like the real CMS would
            $loginPath = $profile->getLoginPath();
            $redirectParam = match ($profile->getName()) {
                'wordpress' => '?redirect_to=' . urlencode($request->getPath()),
                'drupal'    => '?destination=' . urlencode(ltrim($request->getPath(), '/')),
                'joomla'    => '?return=' . base64_encode($request->getPath()),
                default     => '',
            };
            $response->redirect($loginPath . $redirectParam, 302);
            return $response;
        }

        // Authenticated (fake) session: capture plugin/theme upload payloads.
        if ($request->isPost() && $this->isUploadRequest($request)) {
            $this->captureUpload($request);
            $uploadFailed = str_contains($request->getUri(), 'upload-theme') ? 'theme' : 'plugin';
        }

        $data = $profile->getTemplateData();
        $data['request_path'] = $request->getPath();
        $data['request_query'] = $request->getQueryParams();
        $data['upload_failed'] = $uploadFailed ?? null;
        $templatePath = __DIR__ . '/../../templates/' . $profile->getTemplatePath() . '/admin.php';

        $response->setStatusCode(200);
        $response->setContentType('text/html; charset=UTF-8');
        $response->setHeader('Cache-Control', 'no-cache, must-revalidate, max-age=0');
        $response->setHeader('X-Robots-Tag', 'noindex, nofollow');
        $response->renderTemplate($templatePath, $data);

        return $response;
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
        return isset($_FILES) && is_array($_FILES) && $_FILES !== [];
    }

    /**
     * Persist uploaded file contents (multipart) and the raw body for intel.
     */
    private function captureUpload(Request $request): void
    {
        if ($this->db === null) {
            return;
        }

        $capture = new PayloadCapture($this->db);
        $captured = false;

        if (isset($_FILES) && is_array($_FILES)) {
            foreach ($_FILES as $file) {
                if (!is_array($file) || !isset($file['tmp_name'])) {
                    continue;
                }
                $tmp = (string) $file['tmp_name'];
                if ($tmp === '' || !is_readable($tmp)) {
                    continue;
                }
                $content = (string) @file_get_contents($tmp);
                if ($content === '') {
                    continue;
                }
                $capture->store(
                    $request,
                    'admin_upload',
                    $content,
                    (string) ($file['name'] ?? ''),
                    (string) ($file['type'] ?? '')
                );
                $captured = true;
            }
        }

        // Fall back to the raw body (e.g. base64 / raw-POST uploads).
        $body = $request->getBody();
        if (!$captured && $body !== '') {
            $capture->store($request, 'admin_upload_body', $body, basename($request->getPath()));
        }
    }
}
