<?php
/**
 * One captured payload. It may be real malware, so it is only ever shown as
 * escaped text.
 *
 * Variables: $capture
 */

use ReportedIp\Honeypot\Admin\Html;

$page_title = 'Captured payload ' . (int) $capture['id'];
$active_tab = 'intel';
$limit = 20000;

// Control characters become dots; binary data is not valid UTF-8 and falls
// back to the printable ASCII characters.
$preview = substr((string) $capture['content'], 0, $limit);
$preview = preg_replace('/[^\P{C}\t\r\n]/u', '.', $preview) ?? preg_replace('/[^\x09\x0A\x0D\x20-\x7E]/', '.', $preview);

ob_start();
?>
<a class="rip-back" href="<?= Html::e($admin_path) ?>/intel?tab=captures">Back to the payloads</a>

<div class="rip-box">
    <div class="rip-box__head">
        <h2><?= Html::e(ucfirst(str_replace('_', ' ', (string) $capture['capture_type']))) ?></h2>
        <a class="rip-btn rip-btn--sm" href="<?= Html::e($admin_path) ?>/intel/capture/<?= (int) $capture['id'] ?>/download">Download original (may be malware)</a>
    </div>
    <table class="rip-table rip-table--kv">
        <tbody>
            <tr><th scope="row">Time (UTC)</th><td><?= Html::time($capture['timestamp']) ?></td></tr>
            <tr><th scope="row">Source</th><td><?= Html::ip($capture['ip'], $admin_path) ?></td></tr>
            <tr><th scope="row">Requested address</th><td class="rip-mono"><?= Html::raw($capture['request_uri']) ?></td></tr>
            <tr><th scope="row">User agent</th><td class="rip-mono"><?= Html::raw(($capture['user_agent'] ?? '') ?: 'none sent') ?></td></tr>
            <tr><th scope="row">File name</th><td><?= Html::raw(($capture['filename'] ?? '') ?: 'none') ?></td></tr>
            <tr><th scope="row">Declared type</th><td><?= Html::e(($capture['content_type'] ?? '') ?: 'none') ?></td></tr>
            <tr><th scope="row">Size</th><td><?= number_format((int) $capture['size']) ?> bytes</td></tr>
        </tbody>
    </table>
</div>

<div class="rip-box">
    <div class="rip-box__head">
        <h2>Content</h2>
        <?php if (strlen((string) $capture['content']) > $limit): ?><span class="rip-box__note">First 20 KB, the download contains everything stored</span><?php endif; ?>
    </div>
    <div class="rip-box__body"><pre class="rip-pre rip-pre--wrap" role="region" tabindex="0" aria-label="Content of the payload"><?= Html::e($preview) ?></pre></div>
</div>
<?php
$content = ob_get_clean();
require __DIR__ . '/layout.php';
