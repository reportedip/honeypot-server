<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Admin;

use ReportedIp\Honeypot\Core\Config;
use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Update\UpdateChecker;
use ReportedIp\Honeypot\Update\UpdateManager;

/**
 * Updates page: check, install, roll back, switch automatic updates.
 */
final class UpdateController
{
    private UpdateChecker $checker;
    private UpdateManager $manager;

    public function __construct(private readonly Config $config, private readonly Panel $panel)
    {
        $this->checker = new UpdateChecker($config);
        $this->manager = new UpdateManager($config);
    }

    public function handle(Request $request, string $subPath): void
    {
        if (!$request->isPost()) {
            $this->panel->render('updates', [
                'status'          => $this->status(),
                'auto_update'     => $this->isAutoUpdateOn(),
                'current_version' => $this->checker->getCurrentVersion(),
                'preflight'       => $this->manager->preflightCheck(),
                'backups'         => $this->manager->getBackups(),
            ]);
            return;
        }

        try {
            [$message, $success] = match ($subPath) {
                '/updates/check'       => $this->check(),
                '/updates/apply'       => $this->apply(),
                '/updates/toggle-auto' => $this->toggleAutoUpdate(),
                '/updates/rollback'    => $this->rollback((string) $request->getPostParam('backup_name')),
                default                => ['Unknown action.', false],
            };
        } catch (\Throwable $e) {
            [$message, $success] = ['That did not work: ' . $e->getMessage(), false];
        }
        $this->panel->redirect('/updates', $message, $success ? 'success' : 'error');
    }

    /** @return array{string, bool} */
    private function check(): array
    {
        $result = $this->checker->forceCheck();
        if (($result['error'] ?? '') !== '') {
            return ['The check failed: ' . rtrim($result['error'], '. ') . '. Try again later.', false];
        }

        return [
            $result['available']
                ? 'Version ' . $result['latest_version'] . ' is available.'
                : 'No newer version found.',
            true,
        ];
    }

    /** @return array{string, bool} */
    private function apply(): array
    {
        $status = $this->status();
        $url = (string) ($status['latest_download_url'] ?? '');
        $version = (string) ($status['latest_version'] ?? '');
        if ($url === '' || $version === '') {
            return ['There is no update to install. Check for updates first.', false];
        }

        $result = $this->manager->update($version, $url);

        return [$result['message'], $result['success']];
    }

    /** @return array{string, bool} */
    private function toggleAutoUpdate(): array
    {
        $on = !$this->isAutoUpdateOn();
        $this->checker->saveStatus(['auto_update_enabled' => $on] + $this->checker->loadStatus());

        return [$on ? 'Automatic updates are on.' : 'Automatic updates are off.', true];
    }

    /** @return array{string, bool} */
    private function rollback(string $name): array
    {
        // Only a directory name that getBackups() lists is ever used as a path.
        foreach ($this->manager->getBackups() as $backup) {
            if ($backup['name'] === $name) {
                $result = $this->manager->rollback($backup['path']);

                return [$result['message'], $result['success']];
            }
        }

        return ['This backup no longer exists.', false];
    }

    /**
     * Status for the page. The file may come from an older version: lists that
     * are missing or hold something else count as empty.
     *
     * @return array<string, mixed>
     */
    private function status(): array
    {
        $status = array_filter($this->checker->loadStatus(), static fn (mixed $value, string|int $key): bool
            => in_array($key, ['history', 'errors'], true) ? is_array($value) : is_scalar($value), ARRAY_FILTER_USE_BOTH);

        $rows = static fn (array $list): array => array_map(
            static fn (array $row): array => array_filter($row, 'is_scalar'),
            array_filter($list, 'is_array')
        );

        return ['history' => $rows($status['history'] ?? []), 'errors' => $rows($status['errors'] ?? [])] + $status;
    }

    private function isAutoUpdateOn(): bool
    {
        return (bool) ($this->checker->loadStatus()['auto_update_enabled'] ?? $this->config->get('auto_update', true));
    }
}
