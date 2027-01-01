<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Trap;

use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Core\Response;
use ReportedIp\Honeypot\Profile\CmsProfile;

/**
 * Fake CMS login page trap.
 *
 * GET  - renders the login form with proper field names for each CMS.
 * POST - accepts any credentials, shows username-specific error messages
 *        (emulating real WordPress username enumeration), and adds a
 *        random delay to simulate real authentication.
 */
class LoginTrap implements TrapInterface
{
    /** Usernames that the honeypot pretends exist (triggers "incorrect password"). */
    private const KNOWN_USERNAMES = ['admin', 'editor', 'administrator', 'webmaster'];

    /**
     * Percent chance that a login attempt for a known username is "accepted",
     * dropping the attacker into the inert fake admin so their follow-up
     * actions (plugin/theme upload) can be captured. Set to 0 to disable.
     */
    private const STICKY_ADMIN_CHANCE = 8;

    public function getName(): string
    {
        return 'login';
    }

    public function handle(Request $request, Response $response, CmsProfile $profile): Response
    {
        foreach ($profile->getDefaultHeaders() as $name => $value) {
            $response->setHeader($name, $value);
        }

        // WordPress sets a test cookie on the login page
        if ($profile->getName() === 'wordpress') {
            $response->setHeader('Set-Cookie', 'wordpress_test_cookie=WP%20Cookie%20check; path=/; HttpOnly');
        }

        // Handle ?action=lostpassword for WordPress
        if ($profile->getName() === 'wordpress' && $this->isLostPasswordAction($request)) {
            return $this->handleLostPassword($request, $response, $profile);
        }

        $data = $profile->getTemplateData();
        $data['error'] = '';
        $data['username_value'] = '';

        if ($request->isPost()) {
            // Simulate authentication delay (100-500ms)
            usleep(random_int(100000, 500000));

            $postData = $request->getPostData();
            $username = $this->extractUsername($postData, $profile->getName());

            // Occasionally "accept" the login for a known username and hand the
            // attacker a fake, inert admin session (sticky admin).
            if ($this->isAdminLogin($request, $profile) && $this->shouldGrantStickyAdmin($username)) {
                return $this->grantStickyAdmin($response, $profile, $username);
            }

            $data['error'] = $this->getErrorMessage($profile->getName(), $username);
            $data['username_value'] = $username;
        }

        $data['request_path'] = $request->getPath();
        $data['request_query'] = $request->getQueryParams();
        $templatePath = __DIR__ . '/../../templates/' . $profile->getTemplatePath() . '/login.php';

        $response->setStatusCode(200);
        $response->setContentType('text/html; charset=UTF-8');
        $response->renderTemplate($templatePath, $data);

        return $response;
    }

    /**
     * Whether the form leads into the admin area (not a password reset or the
     * member login of a Joomla site).
     */
    private function isAdminLogin(Request $request, CmsProfile $profile): bool
    {
        return match ($profile->getName()) {
            'drupal' => !str_starts_with($request->getPath(), '/user/password'),
            'joomla' => str_starts_with($request->getPath(), '/administrator'),
            default  => true,
        };
    }

    /**
     * Decide whether this login attempt should be granted a sticky admin session.
     */
    private function shouldGrantStickyAdmin(string $username): bool
    {
        if (self::STICKY_ADMIN_CHANCE <= 0) {
            return false;
        }
        $lower = strtolower(trim($username));
        if ($lower === '' || !in_array($lower, self::KNOWN_USERNAMES, true)) {
            return false;
        }
        return random_int(1, 100) <= self::STICKY_ADMIN_CHANCE;
    }

    /**
     * Issue a fake auth cookie and redirect to the admin dashboard.
     *
     * The cookie name matches what {@see AdminTrap} looks for; the session is
     * entirely fake and grants no real capability.
     */
    private function grantStickyAdmin(Response $response, CmsProfile $profile, string $username): Response
    {
        $hash = bin2hex(random_bytes(16));

        [$cookie, $target] = match ($profile->getName()) {
            'drupal' => [
                'SESS' . $hash . '=' . bin2hex(random_bytes(16)) . '; path=/; HttpOnly',
                '/admin',
            ],
            'joomla' => [
                'joomla_user_state=logged_in; path=/; HttpOnly',
                '/administrator/index.php?option=com_cpanel',
            ],
            default => [
                'wordpress_logged_in_' . $hash . '='
                    . rawurlencode($username) . '%7C' . (time() + 172800) . '%7C' . bin2hex(random_bytes(21))
                    . '%7C' . bin2hex(random_bytes(32)) . '; path=/; HttpOnly',
                '/wp-admin/',
            ],
        };

        $response->setHeader('Set-Cookie', $cookie);
        $response->redirect($target, 302);
        return $response;
    }

    /**
     * Check if the request is for the lost-password action.
     */
    private function isLostPasswordAction(Request $request): bool
    {
        $action = $request->getQueryParam('action');
        return $action === 'lostpassword';
    }

    /**
     * Render a fake password-reset form.
     */
    private function handleLostPassword(Request $request, Response $response, CmsProfile $profile): Response
    {
        $data = $profile->getTemplateData();
        $data['error'] = '';
        $data['username_value'] = '';

        if ($request->isPost()) {
            usleep(random_int(100000, 300000));
            $data['lost_password_sent'] = true;
        }

        $data['is_lost_password'] = true;

        $response->setStatusCode(200);
        $response->setContentType('text/html; charset=UTF-8');
        $response->renderTemplate(__DIR__ . '/../../templates/' . $profile->getTemplatePath() . '/login.php', $data);

        return $response;
    }

    /**
     * Get a CMS-appropriate login error message.
     *
     * For WordPress, this emulates real username enumeration behaviour:
     * known usernames get "incorrect password", unknown get "invalid username".
     */
    private function getErrorMessage(string $cms, string $username = ''): string
    {
        if ($cms === 'wordpress') {
            $lowerUsername = strtolower(trim($username));
            if ($lowerUsername !== '' && in_array($lowerUsername, self::KNOWN_USERNAMES, true)) {
                return '<strong>Error:</strong> The password you entered for the username <strong>'
                    . htmlspecialchars($username, ENT_QUOTES, 'UTF-8')
                    . '</strong> is incorrect. <a href="/wp-login.php?action=lostpassword">Lost your password?</a>';
            }
            return '<strong>Error:</strong> The username <strong>'
                . htmlspecialchars($username, ENT_QUOTES, 'UTF-8')
                . '</strong> is not registered on this site. If you are unsure of your username, try your email address instead.';
        }

        return match ($cms) {
            'drupal'  => 'Unrecognized username or password. <a href="/user/password">Have you forgotten your password?</a>',
            'joomla'  => 'Username and password do not match or you do not have an account yet.',
            default   => 'Invalid credentials.',
        };
    }

    /**
     * Extract the submitted username using CMS-specific field names.
     */
    private function extractUsername(array $postData, string $cms): string
    {
        $field = match ($cms) {
            'wordpress' => 'log',
            'drupal'    => 'name',
            'joomla'    => 'username',
            default     => 'username',
        };

        return (string) ($postData[$field] ?? '');
    }
}
