<?php
/**
 * Updates.
 *
 * Variables: $status (update_status.json), $auto_update, $current_version, $preflight, $backups
 */

use ReportedIp\Honeypot\Admin\Html;

$page_title = 'Updates';
$active_tab = 'updates';
$latest = (string) ($status['latest_version'] ?? '');
$available = ($status['update_available'] ?? false) && $latest !== '';
// A run that was killed leaves the flag behind; it counts for ten minutes only.
$running = ($status['update_in_progress'] ?? false) && (int) ($status['update_in_progress_since'] ?? 0) > time() - 600;
$notes = (string) ($status['latest_release_notes'] ?? '');

ob_start();
?>
<div class="rip-box">
    <div class="rip-box__head">
        <h2><?= match (true) {
            $running   => 'An update is being installed',
            $available => 'Version ' . Html::e($latest) . ' is available',
            default    => 'No newer version known',
        } ?></h2>
    </div>
    <div class="rip-box__body">
        <dl class="rip-figures rip-figures--text">
            <div><dt>Installed version</dt><dd><?= Html::e($current_version) ?></dd></div>
            <div><dt>Last check (server time)</dt><dd><?= Html::e($status['last_check_time'] ?? 'never') ?></dd></div>
            <div><dt>Automatic updates</dt><dd><?= $auto_update ? 'On' : 'Off' ?></dd></div>
        </dl>
    </div>
    <div class="rip-box__body">
        <div class="rip-actions">
            <?php if ($available && !$running): ?>
                <form method="post" action="<?= Html::e($admin_path) ?>/updates/apply" data-confirm="Install version <?= Html::e($latest) ?>? A backup is created first."><?= Html::token($csrf_token) ?>
                    <button type="submit" class="rip-btn rip-btn--primary">Install version <?= Html::e($latest) ?></button></form>
            <?php endif; ?>
            <form method="post" action="<?= Html::e($admin_path) ?>/updates/check"><?= Html::token($csrf_token) ?>
                <button type="submit" class="rip-btn">Check for updates</button></form>
            <form method="post" action="<?= Html::e($admin_path) ?>/updates/toggle-auto"><?= Html::token($csrf_token) ?>
                <button type="submit" class="rip-btn">Turn automatic updates <?= $auto_update ? 'off' : 'on' ?></button></form>
        </div>
    </div>
    <?php if ($available && $notes !== ''): ?>
        <details class="rip-more" open>
            <summary>What is new in <?= Html::e($latest) ?><?= ($status['latest_published_at'] ?? '') !== '' ? ', released ' . Html::e(substr($status['latest_published_at'], 0, 10)) : '' ?></summary>
            <div class="rip-box__body"><pre class="rip-pre rip-pre--wrap" tabindex="0" aria-label="Release notes"><?= Html::e($notes) ?></pre></div>
        </details>
    <?php endif; ?>
</div>

<div class="rip-box">
    <div class="rip-box__head"><h2>Requirements</h2><?= $preflight['ok'] ? Html::badge('All met', 'ok') : Html::badge('Updates are blocked', 'danger') ?></div>
    <table class="rip-table">
        <caption class="rip-sr">Requirements for an update</caption>
        <thead><tr><th scope="col">Check</th><th scope="col">Result</th></tr></thead>
        <tbody>
        <?php foreach ($preflight['checks'] as $check): ?>
            <tr><td class="rip-break"><?= Html::e($check['message']) ?></td><td><?= $check['ok'] ? Html::badge('Met', 'ok') : Html::badge('Not met', 'danger') ?></td></tr>
        <?php endforeach; ?>
        </tbody>
    </table>
</div>

<div class="rip-box">
    <div class="rip-box__head"><h2>Backups</h2></div>
    <?php if ($backups === []): ?>
        <?= Html::empty('No backups yet', 'One is created before each update, so you can go back.') ?>
    <?php else: ?>
        <div class="rip-scroll" role="region" aria-label="Backups" tabindex="0">
            <table class="rip-table">
                <caption class="rip-sr">Backups, times of the server</caption>
                <thead><tr><th scope="col">Version</th><th scope="col">Created (server time)</th><th scope="col">Size</th><th scope="col"><span class="rip-sr">Actions</span></th></tr></thead>
                <tbody>
                <?php foreach ($backups as $backup): ?>
                    <tr>
                        <th scope="row"><?= Html::e($backup['version']) ?></th>
                        <td class="rip-nowrap"><?= Html::e($backup['timestamp']) ?></td>
                        <td><?= Html::e($backup['size']) ?></td>
                        <td><form method="post" action="<?= Html::e($admin_path) ?>/updates/rollback" data-confirm="Go back to version <?= Html::e($backup['version']) ?>? The current program files are replaced, your data stays.">
                            <?= Html::token($csrf_token) ?><input type="hidden" name="backup_name" value="<?= Html::e($backup['name']) ?>">
                            <button type="submit" class="rip-btn rip-btn--sm">Restore<span class="rip-sr"> version <?= Html::e($backup['version']) ?> from <?= Html::e($backup['timestamp']) ?></span></button></form></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php endif; ?>
</div>

<?php if (($status['history'] ?? []) !== [] || ($status['errors'] ?? []) !== []): ?>
<div class="rip-box">
    <div class="rip-box__head"><h2>History</h2></div>
    <div class="rip-scroll" role="region" aria-label="History" tabindex="0">
        <table class="rip-table">
            <caption class="rip-sr">Installed updates and errors, times of the server</caption>
            <thead><tr><th scope="col">Time (server)</th><th scope="col">Result</th><th scope="col">Message</th></tr></thead>
            <tbody>
            <?php foreach (array_slice($status['history'] ?? [], 0, 20) as $run): ?>
                <tr><td class="rip-nowrap"><?= Html::e($run['time'] ?? '') ?></td>
                    <td><?= ($run['success'] ?? false) ? Html::badge('Installed', 'ok') : Html::badge('Failed', 'danger') ?></td>
                    <td class="rip-break"><?= Html::e($run['message'] ?? '') ?></td></tr>
            <?php endforeach; ?>
            <?php foreach (array_slice($status['errors'] ?? [], 0, 10) as $error): ?>
                <tr><td class="rip-nowrap"><?= Html::e($error['time'] ?? '') ?></td><td><?= Html::badge('Error', 'danger') ?></td><td class="rip-break"><?= Html::e($error['message'] ?? '') ?></td></tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>
<?php endif; ?>
<?php
$content = ob_get_clean();
require __DIR__ . '/layout.php';
