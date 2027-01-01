<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Trap;

use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Core\Response;
use ReportedIp\Honeypot\Core\SiteSeed;
use ReportedIp\Honeypot\Detection\Honeytoken;
use ReportedIp\Honeypot\Detection\RequestInput;
use ReportedIp\Honeypot\Persistence\Database;
use ReportedIp\Honeypot\Profile\CmsProfile;

/**
 * Fake CMS login page trap.
 *
 * GET  - renders the login form with proper field names for each CMS.
 * POST - accepts any credentials, shows username-specific error messages
 *        (emulating real WordPress username enumeration), and adds a
 *        random delay to simulate real authentication.
 */
class LoginTrap implements TrapInterface, DatabaseAwareInterface
{
    /** Form fields of username and password. */
    private const FIELDS = [
        'wordpress' => ['log', 'pwd'],
        'drupal'    => ['name', 'pass'],
        'joomla'    => ['username', 'passwd'],
    ];

    /** Usernames that the honeypot pretends exist (triggers "incorrect password"). */
    private const KNOWN_USERNAMES = ['admin', 'editor', 'administrator', 'webmaster'];

    /**
     * Percent chance that a login attempt for a known username is "accepted",
     * dropping the attacker into the inert fake admin so their follow-up
     * actions (plugin/theme upload) can be captured. Set to 0 to disable.
     */
    private const STICKY_ADMIN_CHANCE = 8;

    private ?Database $db = null;

    public function getName(): string
    {
        return 'login';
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

        // Handle ?action=lostpassword for WordPress
        if ($profile->getName() === 'wordpress' && $this->isLostPasswordAction($request)) {
            return $this->handleLostPassword($request, $response, $profile);
        }

        $data = $profile->getTemplateData();
        $data['errors'] = [];
        $data['username_value'] = '';

        if ($request->isPost()) {
            // Simulate authentication delay (100-500ms)
            usleep(random_int(100000, 500000));

            [$userField, $passwordField] = self::FIELDS[$profile->getName()] ?? self::FIELDS['joomla'];
            $username = $request->getPostParam($userField) ?? '';
            $password = $request->getPostParam($passwordField) ?? '';

            // Occasionally "accept" the login for a known username and hand the
            // attacker a fake, inert admin session (sticky admin). A password
            // that one of the traps has leaked always works.
            if ($password !== '' && RequestInput::maySignIn($request) && $this->isAdminLogin($request, $profile) && $this->shouldGrantStickyAdmin($username, $password, $profile)) {
                return $this->grantStickyAdmin($response, $profile, $username);
            }

            $data['errors'] = $this->getErrors($username, $password, $profile);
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
    private function shouldGrantStickyAdmin(string $username, string $password, CmsProfile $profile): bool
    {
        return $this->isKnownUser($username, $profile)
            && (($this->db !== null && (new Honeytoken($this->db))->isIssued($password)) || random_int(1, 100) <= self::STICKY_ADMIN_CHANCE);
    }

    private function isKnownUser(string $username, CmsProfile $profile): bool
    {
        return in_array(strtolower(trim($username)), [...self::KNOWN_USERNAMES, $profile->getSecondUser()], true);
    }

    /**
     * Issue a fake auth cookie and redirect to the admin dashboard.
     *
     * The cookie name matches what {@see AdminTrap} looks for and is built from
     * the site address like in the real systems. The session is entirely fake
     * and grants no real capability.
     */
    private function grantStickyAdmin(Response $response, CmsProfile $profile, string $username): Response
    {
        $site = $profile->getSiteUrl();
        $host = (string) parse_url($site, PHP_URL_HOST);
        $isHttps = str_starts_with($site, 'https:');
        $secure = $isHttps ? ' secure;' : '';

        switch ($profile->getName()) {
            case 'drupal':
                $response->setHeader('Set-Cookie', ($isHttps ? 'SSESS' : 'SESS') . substr(hash('sha256', $host), 0, 32)
                    . '=' . self::drupalSession($username, $profile) . '; expires=' . gmdate('D, d M Y H:i:s', time() + 2000000)
                    . ' GMT; Max-Age=2000000; path=/;' . $secure . ' HttpOnly; SameSite=Lax');
                return $response->redirect('/admin', 303);

            case 'joomla':
                $response->setHeader('Set-Cookie', 'joomla_user_state=logged_in; path=/;' . $secure . ' HttpOnly');
                return $response->redirect('/administrator/index.php?option=com_cpanel', 303);

            default:
                $value = rawurlencode($username) . '%7C' . (time() + 172800) . '%7C' . bin2hex(random_bytes(21)) . '%7C';
                $auth = ($isHttps ? 'wordpress_sec_' : 'wordpress_') . md5($site) . '=' . $value . bin2hex(random_bytes(32));
                foreach (['/wp-content/plugins', '/wp-admin'] as $path) {
                    $response->addHeader('Set-Cookie', $auth . '; path=' . $path . ';' . $secure . ' HttpOnly');
                }
                $response->addHeader('Set-Cookie', 'wordpress_logged_in_' . md5($site) . '=' . $value
                    . bin2hex(random_bytes(32)) . '; path=/;' . $secure . ' HttpOnly');
                return $response->redirect('/wp-admin/');
        }
    }

    /**
     * Name of the account a fake session belongs to, as the admin area shows it.
     */
    public static function userOfSession(string $cookies, CmsProfile $profile): string
    {
        $second = $profile->getSecondUser();
        $isSecond = preg_match('/wordpress_logged_in_\w+=' . preg_quote($second, '/') . '(?:%7C|\|)/i', $cookies) === 1
            || (preg_match('/SESS\w+=([0-9a-f]{16})([0-9a-f]{16})/', $cookies, $match) === 1 && $match[2] === SiteSeed::hex('second-session' . $match[1], 16));

        return $isSecond ? $second : 'admin';
    }

    /**
     * Random like the original, but it tells us the second account.
     */
    private static function drupalSession(string $username, CmsProfile $profile): string
    {
        $random = bin2hex(random_bytes(8));

        return $random . (strtolower(trim($username)) === $profile->getSecondUser() ? SiteSeed::hex('second-session' . $random, 16) : bin2hex(random_bytes(8)));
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
     * Render a fake password-reset form. WordPress tells whether the account
     * exists, and so do we, with the same usernames as the login.
     */
    private function handleLostPassword(Request $request, Response $response, CmsProfile $profile): Response
    {
        $data = $profile->getTemplateData();
        $data['errors'] = [];
        $data['username_value'] = '';

        if ($request->isPost()) {
            usleep(random_int(100000, 300000));
            $username = $request->getPostParam('user_login') ?? '';
            if ($this->isKnownUser($username, $profile)) {
                return $response->redirect('/wp-login.php?checkemail=confirm');
            }
            $data['errors'] = [trim($username) === '' ? 'empty_reset' : 'unknown_reset'];
            $data['username_value'] = $username;
        }

        $data['is_lost_password'] = true;

        $response->setStatusCode(200);
        $response->setContentType('text/html; charset=UTF-8');
        $response->renderTemplate(__DIR__ . '/../../templates/' . $profile->getTemplatePath() . '/login.php', $data);

        return $response;
    }

    /**
     * Get the codes of the login errors; the templates turn them into text.
     *
     * WordPress tells unknown usernames from wrong passwords, which is what
     * username enumeration relies on.
     *
     * @return list<string>
     */
    private function getErrors(string $username, string $password, CmsProfile $profile): array
    {
        $errors = [];
        if (trim($username) === '') {
            $errors[] = 'empty_username';
        }
        if ($password === '') {
            $errors[] = 'empty_password';
        }

        return $errors ?: [match (true) {
            $this->isKnownUser($username, $profile) => 'incorrect_password',
            str_contains($username, '@')  => 'invalid_email',
            default                       => 'invalid_username',
        }];
    }
}
