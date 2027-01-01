<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Trap;

use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Core\Response;
use ReportedIp\Honeypot\Profile\CmsProfile;

/**
 * CMS-appropriate 404 page trap.
 *
 * Returns a realistic 404 error page styled for the active CMS profile.
 */
class NotFoundTrap implements TrapInterface
{
    public function getName(): string
    {
        return 'not_found';
    }

    public function handle(Request $request, Response $response, CmsProfile $profile): Response
    {
        return $this->render(404, $request, $response, $profile);
    }

    /**
     * "Access denied" in the layout of the "not found" page, as Drupal does it.
     */
    public function deny(Request $request, Response $response, CmsProfile $profile): Response
    {
        return $this->render(403, $request, $response, $profile);
    }

    private function render(int $status, Request $request, Response $response, CmsProfile $profile): Response
    {
        foreach ($profile->getDefaultHeaders() as $name => $value) {
            $response->setHeader($name, $value);
        }

        $data = $profile->getTemplateData();
        $data['request_path'] = htmlspecialchars($request->getPath(), ENT_QUOTES, 'UTF-8');

        $data['is_denied'] = $status === 403;

        $templatePath = __DIR__ . '/../../templates/' . $profile->getTemplatePath() . '/404.php';

        $response->setStatusCode($status);
        $response->setContentType('text/html; charset=UTF-8');
        $response->renderTemplate($templatePath, $data);

        return $response;
    }
}
