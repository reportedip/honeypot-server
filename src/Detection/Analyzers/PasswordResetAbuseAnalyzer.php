<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Detection\Analyzers;

use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Detection\AnalyzerInterface;
use ReportedIp\Honeypot\Detection\DetectionResult;
use ReportedIp\Honeypot\Detection\PatternLibrary;

/**
 * Detects password reset abuse attempts.
 *
 * Looks at submitted password reset forms of WordPress, Drupal and Joomla and
 * reports common username targeting and Host header injection. A plain reset
 * request is not an attack.
 */
final class PasswordResetAbuseAnalyzer implements AnalyzerInterface
{
    /** WordPress password reset action values. */
    private const WP_RESET_ACTIONS = ['lostpassword', 'retrievepassword', 'resetpass', 'rp'];

    /** Form field names for username/email in password reset forms. */
    private const USERNAME_FIELDS = ['user_login', 'log', 'username', 'user', 'email', 'name', 'login'];

    public function getName(): string
    {
        return 'PasswordResetAbuse';
    }

    public function analyze(Request $request): ?DetectionResult
    {
        // Opening the form, or asking for a mail once, is what users do.
        $target = $request->isPost() ? $this->resetTarget($request) : null;
        if ($target === null) {
            return null;
        }

        $findings = [];
        $maxScore = 0;

        $username = $this->extractUsername($request->getFlatPost());
        if ($username !== null && in_array(strtolower($username), PatternLibrary::commonUsernames(), true)) {
            $findings[] = sprintf('Password reset for common username: %s', $username);
            $maxScore = max($maxScore, 65);
        }

        // Host header injection detection
        $hostHeader = $request->getHeader('Host');
        if ($hostHeader !== null) {
            // Multiple Host values or unusual characters
            if (preg_match('/,/', $hostHeader) ||
                preg_match('/\s/', $hostHeader) ||
                preg_match('/@/', $hostHeader)) {
                $findings[] = sprintf('Suspicious Host header in password reset: %s', substr($hostHeader, 0, 80));
                $maxScore = max($maxScore, 70);
            }

            // Host header containing an IP address or unusual port
            if (preg_match('/:\d{5,}/', $hostHeader) ||
                preg_match('/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/', $hostHeader)) {
                $findings[] = 'Host header with IP or unusual port in password reset';
                $maxScore = max($maxScore, 60);
            }
        }

        // X-Forwarded-Host injection (commonly used for Host header injection)
        $xForwardedHost = $request->getHeader('X-Forwarded-Host');
        if ($xForwardedHost !== null && $xForwardedHost !== ''
            && strcasecmp(trim($xForwardedHost), (string) $hostHeader) !== 0) {
            $findings[] = sprintf('X-Forwarded-Host present in password reset: %s', substr($xForwardedHost, 0, 80));
            $maxScore = max($maxScore, 65);
        }

        if (empty($findings)) {
            return null;
        }

        $comment = sprintf(
            'Password reset abuse detected (%s): %s',
            $target,
            implode('; ', array_slice($findings, 0, 3))
        );

        return new DetectionResult([18, 15], $comment, $maxScore, $this->getName());
    }

    /**
     * Name of the CMS whose password reset form this request submits, or null.
     */
    private function resetTarget(Request $request): ?string
    {
        $action = $request->getPostParam('action') ?? $request->getQueryParam('action') ?? '';
        if (preg_match('/\/wp-login\.php/i', $request->getPath())
            && in_array(strtolower($action), self::WP_RESET_ACTIONS, true)) {
            return 'WordPress';
        }
        if (preg_match('/\/user\/password\/?$/i', $request->getPath())) {
            return 'Drupal';
        }
        if (preg_match('/option=com_users/i', $request->getUri())
            && preg_match('/task=(?:user\.remind|reset\.request)/i', $request->getUri())) {
            return 'Joomla';
        }

        return null;
    }

    /**
     * Extract the username from POST data by checking multiple possible field names.
     *
     * @param array<string, mixed> $postData
     */
    private function extractUsername(array $postData): ?string
    {
        foreach (self::USERNAME_FIELDS as $field) {
            if (isset($postData[$field]) && is_string($postData[$field]) && $postData[$field] !== '') {
                return $postData[$field];
            }
        }
        return null;
    }
}
