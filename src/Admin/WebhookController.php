<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Admin;

use ReportedIp\Honeypot\Api\WebhookDispatcher;
use ReportedIp\Honeypot\Core\Config;
use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Detection\CategoryRegistry;
use ReportedIp\Honeypot\Detection\DetectionPipeline;
use ReportedIp\Honeypot\Persistence\Database;
use ReportedIp\Honeypot\Persistence\WebhookRepository;

/**
 * Webhooks page: external targets that receive every detection.
 */
final class WebhookController
{
    private const INVALID = 'Not saved: a name and a complete http:// or https:// address are required.';

    private WebhookRepository $repository;

    public function __construct(
        private readonly Config $config,
        Database $db,
        private readonly Panel $panel
    ) {
        $this->repository = new WebhookRepository($db);
    }

    public function handle(Request $request, string $subPath): void
    {
        $webhook = null;
        $action = '';
        if (preg_match('#^/webhooks/(edit|delete|toggle|test)/(\d+)$#', $subPath, $m)) {
            $action = $m[1];
            $webhook = $this->repository->getById((int) $m[2]);
            if ($webhook === null) {
                $this->panel->redirect('/webhooks', 'This webhook no longer exists.', 'error');
                return;
            }
        }

        if (!$request->isPost()) {
            $this->panel->render('webhooks', [
                'webhooks'       => $this->repository->getAll(),
                'edit_webhook'   => $action === 'edit' ? $webhook : null,
                'all_categories' => CategoryRegistry::getAll(),
                'all_analyzers'  => DetectionPipeline::createDefault()->getAnalyzerNames(),
            ]);
            return;
        }

        if ($webhook === null) {
            $data = $this->validate($request);
            if ($data === null) {
                $this->panel->redirect('/webhooks', self::INVALID, 'error');
                return;
            }
            $this->repository->add($data);
            $this->panel->redirect('/webhooks', 'Webhook "' . $data['name'] . '" added. Send a test to check it.');
            return;
        }

        $this->change($request, $action, $webhook);
    }

    /**
     * @param array<string, mixed> $webhook
     */
    private function change(Request $request, string $action, array $webhook): void
    {
        $id = (int) $webhook['id'];
        $name = '"' . $webhook['name'] . '"';

        switch ($action) {
            case 'edit':
                $data = $this->validate($request);
                if ($data === null) {
                    $this->panel->redirect('/webhooks/edit/' . $id, self::INVALID, 'error');
                    return;
                }
                $this->repository->update($id, $data);
                $this->panel->redirect('/webhooks', 'Webhook "' . $data['name'] . '" saved.');
                return;

            case 'delete':
                $this->repository->delete($id);
                $this->panel->redirect('/webhooks', 'Webhook ' . $name . ' deleted.');
                return;

            case 'toggle':
                $enable = (int) $webhook['enabled'] !== 1;
                $this->repository->setEnabled($id, $enable);
                $this->panel->redirect('/webhooks', 'Webhook ' . $name . ($enable ? ' enabled.' : ' disabled.'));
                return;

            case 'test':
                $result = (new WebhookDispatcher($this->repository, $this->config))->sendTest($webhook);
                $this->panel->redirect(
                    '/webhooks',
                    'Test delivery to ' . $name . ': ' . $result['status'],
                    $result['success'] ? 'success' : 'error'
                );
        }
    }

    /**
     * Validate and normalize the webhook form.
     *
     * @return array<string, string>|null Null when name or URL are invalid.
     */
    private function validate(Request $request): ?array
    {
        $name = trim((string) $request->getPostParam('name'));
        $url = trim((string) $request->getPostParam('url'));

        // Placeholders such as {{ip_url}} are allowed in the URL; replace them
        // with a dummy value for the validation.
        $checkUrl = (string) preg_replace('/\{\{[a-z0-9_]+\}\}/i', 'x', $url);
        $scheme = strtolower((string) parse_url($checkUrl, PHP_URL_SCHEME));
        if ($name === '' || filter_var($checkUrl, FILTER_VALIDATE_URL) === false || !in_array($scheme, ['http', 'https'], true)) {
            return null;
        }

        // Selected values become CSV; only known values are kept.
        $post = $request->getPostData();
        $categories = array_intersect(array_keys(CategoryRegistry::getAll()), (array) ($post['categories'] ?? []));
        $analyzers = array_intersect(DetectionPipeline::createDefault()->getAnalyzerNames(), (array) ($post['analyzers'] ?? []));
        sort($categories);
        sort($analyzers);

        $method = strtoupper((string) $request->getPostParam('method'));
        $format = (string) $request->getPostParam('body_format');

        return [
            'name'          => $name,
            'url'           => $url,
            'secret'        => trim((string) $request->getPostParam('secret')),
            'categories'    => implode(',', $categories),
            'analyzers'     => implode(',', $analyzers),
            'method'        => in_array($method, ['POST', 'PUT', 'PATCH', 'GET'], true) ? $method : 'POST',
            // Only valid "Name: Value" lines are kept (safe against CRLF injection).
            'headers'       => implode("\n", WebhookDispatcher::parseHeaderLines((string) $request->getPostParam('headers'))),
            'body_format'   => in_array($format, ['json', 'form', 'custom'], true) ? $format : 'json',
            'body_template' => (string) $request->getPostParam('body_template'),
        ];
    }
}
