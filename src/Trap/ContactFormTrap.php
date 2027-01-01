<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Trap;

use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Core\Response;
use ReportedIp\Honeypot\Profile\CmsProfile;

/**
 * Contact form submission trap.
 *
 * Accepts all form data, shows a thank-you message, and logs everything.
 */
class ContactFormTrap implements TrapInterface
{
    public function getName(): string
    {
        return 'contact';
    }

    public function handle(Request $request, Response $response, CmsProfile $profile): Response
    {
        foreach ($profile->getDefaultHeaders() as $name => $value) {
            $response->setHeader($name, $value);
        }

        $data = $profile->getTemplateData();

        $data['contact_success'] = $request->isPost();

        $data['show_contact_form'] = !$request->isPost();

        $templatePath = __DIR__ . '/../../templates/' . $profile->getTemplatePath() . '/home.php';
        $data['is_contact_page'] = true;

        $response->setStatusCode(200);
        $response->setContentType('text/html; charset=UTF-8');
        $response->renderTemplate($templatePath, $data);

        return $response;
    }
}
