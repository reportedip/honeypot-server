<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Admin;

use ReportedIp\Honeypot\Content\ContentGenerator;
use ReportedIp\Honeypot\Content\ContentRepository;
use ReportedIp\Honeypot\Core\Config;
use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Persistence\Database;

/**
 * Content pages: the posts that the emulated website shows.
 */
final class ContentController
{
    /** What ContentUrlGenerator::extractSlug() finds again; other posts would answer 404. */
    private const SLUG = '/^[a-z0-9][\w-]*$/iD';

    private ContentRepository $repository;
    private ContentGenerator $generator;
    private string $profile;

    public function __construct(
        private readonly Config $config,
        Database $db,
        private readonly Panel $panel
    ) {
        $this->repository = new ContentRepository($db);
        $this->generator = new ContentGenerator($config);
        $this->profile = (string) $config->get('cms_profile', 'wordpress');
    }

    public function handle(Request $request, string $subPath): void
    {
        $id = preg_match('#^/content/(?:edit|delete)/(\d+)$#', $subPath, $m) ? (int) $m[1] : 0;

        if ($request->isPost()) {
            match (true) {
                $subPath === '/content/api/generate-one'  => $this->generateOne($request),
                $subPath === '/content/api/reset-preview' => $this->resetPreview(),
                $subPath === '/content/save'              => $this->savePreview($request),
                str_starts_with($subPath, '/content/edit/') && $id > 0   => $this->update($request, $id),
                str_starts_with($subPath, '/content/delete/') && $id > 0 => $this->delete($id),
                default => $this->panel->redirect('/content'),
            };
            return;
        }

        if ($subPath === '/content/generate') {
            $this->panel->render('content_generate', [
                'cms_profile' => $this->profile,
                'configured'  => $this->generator->isConfigured(),
                'language'    => (string) $this->config->get('content_language', 'en'),
            ]);
            return;
        }

        if ($id > 0 && str_starts_with($subPath, '/content/edit/')) {
            $entry = $this->repository->getById($id);
            if ($entry === null) {
                $this->postNotFound();
                return;
            }
            $this->panel->render('content_edit', ['entry' => $entry]);
            return;
        }

        $this->panel->render('content', $this->repository->getPaginated($this->profile, (int) $request->getQueryParam('page')) + [
            'cms_profile' => $this->profile,
        ]);
    }

    /** Generate a single post and keep it in the session until it is saved. */
    private function generateOne(Request $request): void
    {
        $language = (string) $request->getPostParam('language');
        try {
            $post = $this->generator->generate(
                $this->profile,
                trim((string) $request->getPostParam('topic')),
                trim((string) $request->getPostParam('style')),
                in_array($language, ['de', 'en'], true) ? $language : ''
            );
        } catch (\Throwable $e) {
            error_log('[honeypot] content generation error: ' . $e->getMessage());
            $this->panel->json(['error' => $e->getMessage()], 500);
            return;
        }

        // Spread the dates so the site does not look freshly filled.
        $post['published_date'] = date('Y-m-d H:i:s', strtotime('-' . random_int(30, 365) . ' days'));
        $_SESSION['generated_preview'][] = $post;

        $this->panel->json(['post' => $post, 'index' => array_key_last($_SESSION['generated_preview'])]);
    }

    private function resetPreview(): void
    {
        $_SESSION['generated_preview'] = [];
        $this->panel->json(['success' => true]);
    }

    /** Save one generated post or all of them. Saved posts leave the preview. */
    private function savePreview(Request $request): void
    {
        $all = $request->getPostParam('save_all') === '1';
        $indices = (array) ($request->getPostData()['save_indices'] ?? []);

        $saved = 0;
        $skipped = 0;
        foreach ($_SESSION['generated_preview'] ?? [] as $i => $post) {
            if (!$all && !in_array((string) $i, $indices, true)) {
                continue;
            }
            try {
                $this->repository->insert($post);
                $saved++;
            } catch (\PDOException) {
                $skipped++; // slug already in use
            }
            unset($_SESSION['generated_preview'][$i]);
        }

        $message = sprintf('%d post%s saved.', $saved, $saved === 1 ? '' : 's');
        if ($skipped > 0) {
            $message .= sprintf(' %d not saved because the address (slug) is already in use.', $skipped);
        }
        $this->panel->redirect('/content', $message, $skipped > 0 ? 'error' : 'success');
    }

    private function update(Request $request, int $id): void
    {
        if ($this->repository->getById($id) === null) {
            $this->postNotFound();
            return;
        }

        $data = [];
        foreach (['title', 'slug', 'content', 'excerpt', 'author', 'category', 'published_date', 'meta_description'] as $field) {
            $data[$field] = trim((string) $request->getPostParam($field));
        }
        $data['status'] = $request->getPostParam('status') === 'draft' ? 'draft' : 'published';

        $error = match (true) {
            $data['title'] === ''                          => 'a title is required.',
            !preg_match(self::SLUG, $data['slug'])         => 'the address (slug) may only contain the letters a to z, digits, hyphens and underscores, for example my-first-post.',
            strtotime($data['published_date']) === false   => 'the date is not valid. Enter it like 2026-05-31 09:30:00.',
            default                                        => '',
        };
        if ($error === '') {
            $data['published_date'] = date('Y-m-d H:i:s', strtotime($data['published_date']));
            try {
                $this->repository->update($id, $data);
            } catch (\PDOException) {
                $error = 'another post already uses this address (slug).';
            }
        }
        if ($error !== '') {
            // Shown again with everything that was typed.
            $this->panel->render('content_edit', [
                'entry' => ['id' => $id] + $data, 'message' => 'Not saved: ' . $error, 'message_type' => 'error',
            ], 422);
            return;
        }
        $this->panel->redirect('/content', 'Post "' . $data['title'] . '" saved.');
    }

    private function postNotFound(): void
    {
        $this->panel->notFound('This post does not exist. It may have been deleted.', '/content', 'Content');
    }

    private function delete(int $id): void
    {
        $this->repository->delete($id);
        $this->panel->redirect('/content', 'Post deleted.');
    }
}
