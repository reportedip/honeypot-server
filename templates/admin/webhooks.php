<?php
/**
 * Webhooks: external targets for detections.
 *
 * Variables: $webhooks, $edit_webhook (null when adding), $form (values of the form), $all_categories, $all_analyzers
 */

use ReportedIp\Honeypot\Admin\Html;
use ReportedIp\Honeypot\Core\Version;

$editing = $edit_webhook !== null;
$page_title = $editing ? 'Edit webhook' : 'Webhooks';
$active_tab = 'webhooks';
$field = static fn (string $name, string $default = ''): string => (string) ($form[$name] ?? $default);
$chosen = static fn (string $name): array => array_filter(array_map('trim', explode(',', $field($name))), 'strlen');

ob_start();
?>
<?php if ($editing): ?>
    <a class="rip-back" href="<?= Html::e($admin_path) ?>/webhooks">Back to the webhooks</a>
<?php else: ?>
<p class="rip-lead">Send every detection to your own systems as it happens, for example to a log server, a chat or another abuse database.</p>

<div class="rip-box">
    <div class="rip-box__head"><h2>Targets</h2></div>
    <?php if ($webhooks === []): ?>
        <?= Html::empty('No webhooks yet', 'Add a target below. Without one, detections are only reported to reportedip.com.') ?>
    <?php else: ?>
        <div class="rip-scroll" role="region" aria-label="Webhook targets" tabindex="0">
            <table class="rip-table rip-table--stack">
                <caption class="rip-sr">Webhook targets, times in UTC</caption>
                <thead><tr><th scope="col">Target</th><th scope="col">Receives</th><th scope="col">State</th><th scope="col">Last delivery (UTC)</th><th scope="col">Actions</th></tr></thead>
                <tbody>
                <?php foreach ($webhooks as $webhook): ?>
                    <?php
                    $id = (int) $webhook['id'];
                    $enabled = (int) $webhook['enabled'] === 1;
                    $failures = (int) $webhook['failure_count'];
                    $name = '<span class="rip-sr"> ' . Html::e($webhook['name']) . '</span>';
                    ?>
                    <tr>
                        <th scope="row" class="rip-line"><span class="rip-break"><?= Html::e($webhook['name']) ?></span><span class="rip-sub rip-clip rip-mono"><?= Html::e(($webhook['method'] ?? 'POST') . ' ' . $webhook['url']) ?></span></th>
                        <td data-label="Receives"><?php if (trim($webhook['categories'] . $webhook['analyzers']) === ''): ?>All detections<?php else: ?>
                            <?php if ($webhook['categories'] !== ''): ?>Categories <?= Html::e(str_replace(',', ', ', $webhook['categories'])) ?><?php endif; ?>
                            <?php if ($webhook['analyzers'] !== ''): ?><span class="rip-sub">Analyzers <?= Html::e(str_replace(',', ', ', $webhook['analyzers'])) ?></span><?php endif; ?>
                        <?php endif; ?></td>
                        <td><?= $enabled ? Html::badge('Enabled', 'ok') : Html::badge('Disabled') ?></td>
                        <td data-label="Last delivery (UTC)"><?= Html::time($webhook['last_triggered_at'] ?? null) ?>
                            <?php if (($webhook['last_triggered_at'] ?? null) !== null): ?><span class="rip-sub rip-break"><?= Html::e($webhook['last_status']) ?><?= $failures > 0 ? ', failed ' . ($failures === 1 ? 'once' : $failures . ' times in a row') : '' ?></span><?php endif; ?></td>
                        <td class="rip-line"><div class="rip-actions rip-actions--pairs">
                            <form method="post" action="<?= Html::e($admin_path) ?>/webhooks/test/<?= $id ?>"><?= Html::token($csrf_token) ?><button type="submit" class="rip-btn rip-btn--sm">Send test<?= $name ?></button></form>
                            <a class="rip-btn rip-btn--sm" href="<?= Html::e($admin_path) ?>/webhooks/edit/<?= $id ?>">Edit<?= $name ?></a>
                            <form method="post" action="<?= Html::e($admin_path) ?>/webhooks/toggle/<?= $id ?>"><?= Html::token($csrf_token) ?><button type="submit" class="rip-btn rip-btn--sm"><?= $enabled ? 'Disable' : 'Enable' ?><?= $name ?></button></form>
                            <form method="post" action="<?= Html::e($admin_path) ?>/webhooks/delete/<?= $id ?>" data-confirm="Delete the webhook &quot;<?= Html::e($webhook['name']) ?>&quot;?"><?= Html::token($csrf_token) ?><button type="submit" class="rip-btn rip-btn--sm rip-btn--danger">Delete<?= $name ?></button></form>
                        </div></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php endif; ?>
</div>
<?php endif; ?>

<div class="rip-box">
    <div class="rip-box__head"><h2><?= $editing ? Html::e($edit_webhook['name']) : 'Add a webhook' ?></h2></div>
    <div class="rip-box__body">
        <form class="rip-form" method="post" action="<?= Html::e($admin_path) ?>/webhooks<?= $editing ? '/edit/' . (int) $edit_webhook['id'] : '' ?>">
            <?= Html::token($csrf_token) ?>
            <fieldset class="rip-field">
                <legend>Fill in the form for</legend>
                <div class="rip-actions">
                    <button type="button" class="rip-btn rip-btn--sm" data-preset="generic">Generic JSON</button>
                    <button type="button" class="rip-btn rip-btn--sm" data-preset="abuseipdb">AbuseIPDB</button>
                    <button type="button" class="rip-btn rip-btn--sm" data-preset="slack">Slack</button>
                    <button type="button" class="rip-btn rip-btn--sm" data-preset="discord">Discord</button>
                </div>
            </fieldset>
            <div class="rip-row">
                <div class="rip-field"><label for="wh-name">Name</label>
                    <input class="rip-input" id="wh-name" name="name" value="<?= Html::e($field('name')) ?>" required></div>
                <div class="rip-field"><label for="wh-url">Address (URL)</label>
                    <input class="rip-input" id="wh-url" name="url" value="<?= Html::e($field('url')) ?>" required placeholder="https://logs.example.com/honeypot"></div>
            </div>
            <div class="rip-row">
                <div class="rip-field"><label for="wh-method">HTTP method</label>
                    <select class="rip-input" id="wh-method" name="method"><?= Html::options(['POST' => 'POST', 'PUT' => 'PUT', 'PATCH' => 'PATCH', 'GET' => 'GET'], $field('method', 'POST')) ?></select></div>
                <div class="rip-field"><label for="wh-format">Content</label>
                    <select class="rip-input" id="wh-format" name="body_format"><?= Html::options(['json' => 'JSON with all details', 'form' => 'Form fields', 'custom' => 'My own template'], $field('body_format', 'json')) ?></select></div>
            </div>
            <div class="rip-field"><label for="wh-headers">HTTP headers (optional)</label>
                <textarea class="rip-input rip-input--code" id="wh-headers" name="headers" rows="3" aria-describedby="wh-headers-hint"><?= Html::e($field('headers')) ?></textarea>
                <p class="rip-field__hint" id="wh-headers-hint">One per line, for example <code>Authorization: Bearer YOUR_TOKEN</code></p></div>
            <div class="rip-field"><label for="wh-template">Template (only for "My own template")</label>
                <textarea class="rip-input rip-input--code" id="wh-template" name="body_template" rows="3" aria-describedby="wh-template-hint"><?= Html::e($field('body_template')) ?></textarea>
                <p class="rip-field__hint" id="wh-template-hint">Placeholders: <code>{{ip}} {{categories}} {{abuseipdb_categories}} {{comment}} {{severity}} {{analyzers}} {{uri}} {{method}} {{user_agent}} {{host}} {{timestamp}} {{version}} {{event}}</code>. Append <code>_url</code> or <code>_json</code> to a name to get it encoded, for example <code>{{comment_json}}</code>. They also work in the address.</p></div>
            <div class="rip-field"><label for="wh-secret">Secret (optional)</label>
                <input class="rip-input" id="wh-secret" name="secret" value="<?= Html::e($field('secret')) ?>" autocomplete="off" aria-describedby="wh-secret-hint">
                <p class="rip-field__hint" id="wh-secret-hint">Signs each request: the header <code>X-ReportedIP-Signature</code> then contains <code>sha256=</code> and the HMAC of the body.</p></div>

            <details class="rip-more"<?= $chosen('categories') !== [] || $chosen('analyzers') !== [] ? ' open' : '' ?>>
                <summary>Send only some detections</summary>
                <div class="rip-form">
                    <p class="rip-box__note">Without a selection, everything is sent. With one, a detection is sent when its category or its analyzer is selected.</p>
                    <fieldset class="rip-field"><legend>Categories</legend>
                        <div class="rip-checks">
                            <?php foreach ($all_categories as $id => $category): ?>
                                <label class="rip-check"><input type="checkbox" name="categories[]" value="<?= (int) $id ?>"<?= in_array((string) $id, $chosen('categories'), true) ? ' checked' : '' ?>><?= Html::e($category['name']) ?> (<?= (int) $id ?>)</label>
                            <?php endforeach; ?>
                        </div></fieldset>
                    <fieldset class="rip-field"><legend>Analyzers</legend>
                        <div class="rip-checks">
                            <?php foreach ($all_analyzers as $analyzer): ?>
                                <label class="rip-check"><input type="checkbox" name="analyzers[]" value="<?= Html::e($analyzer) ?>"<?= in_array($analyzer, $chosen('analyzers'), true) ? ' checked' : '' ?>><?= Html::e($analyzer) ?></label>
                            <?php endforeach; ?>
                        </div></fieldset>
                </div>
            </details>

            <div class="rip-actions">
                <button type="submit" class="rip-btn rip-btn--primary"><?= $editing ? 'Save webhook' : 'Add webhook' ?></button>
                <?php if ($editing): ?><a class="rip-btn" href="<?= Html::e($admin_path) ?>/webhooks">Cancel</a><?php endif; ?>
            </div>
        </form>
    </div>
    <details class="rip-more">
        <summary>Example of the JSON content</summary>
        <div class="rip-box__body"><pre class="rip-pre" tabindex="0" aria-label="Example of the JSON content">{
  "event": "detection",
  "generated_at": "<?= gmdate('Y-m-d\TH:i:sP') ?>",
  "honeypot": { "name": "reportedip-honeypot-server", "version": "<?= Html::e(Version::current()) ?>", "host": "example.com", "profile": "wordpress" },
  "request": { "ip": "203.0.113.50", "method": "POST", "uri": "/wp-login.php", "user_agent": "..." },
  "detections": [
    {
      "analyzer": "SqlInjection",
      "categories": [16, 45],
      "category_names": ["SQL Injection", "Code Injection"],
      "comment": "SQL injection attempt detected: ...",
      "severity": 85
    }
  ]
}</pre></div>
    </details>
</div>
<?php
$content = ob_get_clean();
require __DIR__ . '/layout.php';
