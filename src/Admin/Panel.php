<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Admin;

use ReportedIp\Honeypot\Core\Config;
use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Core\Response;
use ReportedIp\Honeypot\Update\UpdateChecker;

/**
 * What every panel page shares: rendering, flash messages, CSRF token and
 * security headers.
 */
final class Panel
{
    private const TEMPLATE_DIR = __DIR__ . '/../../templates/admin/';

    public readonly string $adminPath;

    public function __construct(private readonly Config $config)
    {
        $this->adminPath = (string) $config->get('admin_path', '/_hp_admin');
    }

    /**
     * Send a page.
     *
     * @param array<string, mixed> $vars Variables available inside the template.
     */
    public function render(string $template, array $vars = [], int $status = 200): void
    {
        $this->startSession();
        $message = (string) ($_SESSION['flash_message'] ?? '');
        $messageType = (string) ($_SESSION['flash_type'] ?? 'success');
        unset($_SESSION['flash_message'], $_SESSION['flash_type']);

        $nonce = base64_encode(random_bytes(16));
        $response = new Response();
        $response->setStatusCode($status)->setContentType('text/html; charset=utf-8');
        foreach (self::securityHeaders($nonce) as $name => $value) {
            $response->setHeader($name, $value);
        }
        $response->renderTemplate(self::TEMPLATE_DIR . $template . '.php', $vars + [
            'admin_path'       => $this->adminPath,
            'csrf_token'       => $this->csrfToken(),
            'nonce'            => $nonce,
            'message'          => $message,
            'message_type'     => $messageType,
            'retention_days'   => (int) $this->config->get('log_retention_days', 90),
            'update_available' => (bool) ((new UpdateChecker($this->config))->loadStatus()['update_available'] ?? false),
        ]);
        $response->send();
    }

    public function notFound(string $what, string $backPath, string $backLabel): void
    {
        $this->render('not_found', ['what' => $what, 'back_path' => $backPath, 'back_label' => $backLabel], 404);
    }

    /**
     * Redirect to a panel page, optionally with a message shown there once.
     */
    public function redirect(string $subPath, string $message = '', string $type = 'success'): void
    {
        if ($message !== '') {
            $this->startSession();
            $_SESSION['flash_message'] = $message;
            $_SESSION['flash_type'] = $type;
        }

        (new Response())->redirect($this->adminPath . $subPath)->send();
    }

    /**
     * @param array<string, mixed> $data
     */
    public function json(array $data, int $status = 200): void
    {
        (new Response())->json($data, $status)->setHeader('Cache-Control', 'no-store')->send();
    }

    /**
     * The CSRF token of this session. It stays the same for the whole session,
     * so forms in several open tabs keep working.
     */
    public function csrfToken(): string
    {
        $this->startSession();

        return $_SESSION['csrf_token'] ??= bin2hex(random_bytes(32));
    }

    public function hasValidCsrfToken(Request $request): bool
    {
        $this->startSession();
        $known = $_SESSION['csrf_token'] ?? '';

        return is_string($known) && $known !== '' && hash_equals($known, (string) $request->getPostParam('csrf_token'));
    }

    /**
     * Headers of every panel page. Styles and scripts are inline and carry the
     * nonce; nothing is loaded from another host.
     *
     * @return array<string, string>
     */
    public static function securityHeaders(string $nonce): array
    {
        return [
            'Content-Security-Policy' => "default-src 'none'; style-src 'nonce-$nonce'; script-src 'nonce-$nonce'; "
                . "font-src data:; img-src data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
            'X-Frame-Options'         => 'DENY',
            'X-Content-Type-Options'  => 'nosniff',
            'X-Robots-Tag'            => 'noindex, nofollow',
            'Referrer-Policy'         => 'same-origin',
            'Permissions-Policy'      => 'camera=(), microphone=(), geolocation=()',
            'Cache-Control'           => 'no-store',
        ];
    }

    private function startSession(): void
    {
        if (session_status() === PHP_SESSION_NONE) {
            session_start();
        }
    }
}
