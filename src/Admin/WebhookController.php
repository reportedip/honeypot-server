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
            $this->render($action === 'edit' ? $webhook : null);
            return;
        }

        if ($webhook === null) {
            $data = $this->read($request);
            if (!self::isValid($data)) {
                $this->render(null, $data);
                return;
            }
            $this->repository->add(self::withSafeHeaders($data));
            $this->panel->redirect('/webhooks', 'Webhook "' . $data['name'] . '" added. Send a test to check it.');
            return;
        }

        $this->change($request, $action, $webhook);
    }

    /**
     * @param array<string, mixed>|null  $webhook Webhook to edit, null for the list with the form for a new one.
     * @param array<string, string>|null $refused What was typed, when it could not be saved.
     */
    private function render(?array $webhook, ?array $refused = null): void
    {
        $this->panel->render('webhooks', [
            'webhooks'       => $this->repository->getAll(),
            'edit_webhook'   => $webhook,
            'form'           => $refused ?? $webhook ?? [],
            'all_categories' => CategoryRegistry::getAll(),
            'all_analyzers'  => DetectionPipeline::createDefault()->getAnalyzerNames(),
        ] + ($refused === null ? [] : ['message' => self::INVALID, 'message_type' => 'error']), $refused === null ? 200 : 422);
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
                $data = $this->read($request);
                if (!self::isValid($data)) {
                    $this->render($webhook, $data);
                    return;
                }
                $this->repository->update($id, self::withSafeHeaders($data));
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

    /** @param array<string, string> $data */
    private static function isValid(array $data): bool
    {
        // Placeholders such as {{ip_url}} are allowed in the URL; replace them
        // with a dummy value for the validation.
        $url = (string) preg_replace('/\{\{[a-z0-9_]+\}\}/i', 'x', $data['url']);
        $scheme = strtolower((string) parse_url($url, PHP_URL_SCHEME));

        return $data['name'] !== '' && filter_var($url, FILTER_VALIDATE_URL) !== false && in_array($scheme, ['http', 'https'], true);
    }

    /**
     * Keep only valid "Name: Value" lines (safe against CRLF injection).
     *
     * @param array<string, string> $data
     * @return array<string, string>
     */
    private static function withSafeHeaders(array $data): array
    {
        return ['headers' => implode("\n", WebhookDispatcher::parseHeaderLines($data['headers']))] + $data;
    }

    /**
     * Read the webhook form.
     *
     * @return array<string, string>
     */
    private function read(Request $request): array
    {
        // Selected values become CSV; only known values are kept.
        $post = $request->getPostData();
        $categories = array_intersect(array_keys(CategoryRegistry::getAll()), (array) ($post['categories'] ?? []));
        $analyzers = array_intersect(DetectionPipeline::createDefault()->getAnalyzerNames(), (array) ($post['analyzers'] ?? []));
        sort($categories);
        sort($analyzers);

        $method = strtoupper((string) $request->getPostParam('method'));
        $format = (string) $request->getPostParam('body_format');

        return [
            'name'          => trim((string) $request->getPostParam('name')),
            'url'           => trim((string) $request->getPostParam('url')),
            'secret'        => trim((string) $request->getPostParam('secret')),
            'categories'    => implode(',', $categories),
            'analyzers'     => implode(',', $analyzers),
            'method'        => in_array($method, ['POST', 'PUT', 'PATCH', 'GET'], true) ? $method : 'POST',
            'headers'       => (string) $request->getPostParam('headers'),
            'body_format'   => in_array($format, ['json', 'form', 'custom'], true) ? $format : 'json',
            'body_template' => (string) $request->getPostParam('body_template'),
        ];
    }
}
