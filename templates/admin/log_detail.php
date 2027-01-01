<?php
/**
 * One log entry.
 *
 * Variables: $entry
 */

use ReportedIp\Honeypot\Admin\Html;
use ReportedIp\Honeypot\Detection\CategoryRegistry;
use ReportedIp\Honeypot\Detection\VulnerabilityCatalog;

$page_title = 'Log entry ' . (int) $entry['id'];
$active_tab = 'logs';
$ip = (string) $entry['ip'];
$post = (string) ($entry['post_data'] ?? '');
$decoded = json_decode($post, true);
if (is_array($decoded)) {
    $post = (string) json_encode($decoded, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
}

// "[Analyzer] text | [Analyzer] text"
$findings = [];
foreach (preg_split('/ \| (?=\[\w+\] )/', (string) $entry['comment']) ?: [] as $part) {
    $findings[] = preg_match('/^\[(\w+)\] (.*)$/s', $part, $m) ? [$m[1], $m[2]] : ['Detection', $part];
}

ob_start();
?>
<a class="rip-back" href="<?= Html::e($admin_path) ?>/logs">Back to the log</a>

<div class="rip-box">
    <div class="rip-box__head">
        <h2>What was detected</h2>
        <?= Html::severity((int) ($entry['severity'] ?? 0), $entry['categories']) ?>
    </div>
    <table class="rip-table rip-table--kv">
        <tbody>
        <?php foreach ($findings as [$analyzer, $text]): ?>
            <tr><th scope="row"><?= Html::e($analyzer) ?></th><td><?= Html::e($text) ?></td></tr>
        <?php endforeach; ?>
        <?php foreach (array_filter(explode(',', (string) ($entry['cve'] ?? ''))) as $cve): ?>
            <?php $known = VulnerabilityCatalog::find($cve); ?>
            <tr>
                <th scope="row"><?= Html::external('https://nvd.nist.gov/vuln/detail/' . rawurlencode($cve), $cve) ?></th>
                <td>
                    <?php if ($known !== null): ?>
                        <?= Html::e($known['product']) ?>: <?= Html::e($known['title']) ?>
                        <span class="rip-sub">Fixed in <?= Html::e($known['fixed']) ?></span>
                    <?php else: ?>
                        Not in the catalogue of this version.
                    <?php endif; ?>
                </td>
            </tr>
        <?php endforeach; ?>
        <tr>
            <th scope="row">Categories</th>
            <td><ul class="rip-list">
                <?php foreach (array_filter(explode(',', $entry['categories']), 'is_numeric') as $id): ?>
                    <li><?= Html::categories($id, $admin_path) ?> <span class="rip-box__note">ID <?= (int) $id ?>, severity <?= CategoryRegistry::getSeverity((int) $id) ?> of 10</span></li>
                <?php endforeach; ?>
            </ul></td>
        </tr>
        </tbody>
    </table>
</div>

<div class="rip-box">
    <div class="rip-box__head"><h2>Request</h2></div>
    <table class="rip-table rip-table--kv">
        <tbody>
            <tr><th scope="row">Time (UTC)</th><td><?= Html::time($entry['timestamp']) ?></td></tr>
            <tr>
                <th scope="row">Source</th>
                <td><span class="rip-mono"><?= Html::e($ip) ?></span>
                    <span class="rip-sub"><a href="<?= Html::e($admin_path . '/logs?ip=' . rawurlencode($ip)) ?>">All entries from this address</a>,
                    <?= Html::external('https://reportedip.com/ip/' . rawurlencode($ip) . '/', 'look it up on reportedip.com') ?></span></td>
            </tr>
            <tr><th scope="row">Method</th><td><?= Html::e($entry['request_method']) ?></td></tr>
            <tr><th scope="row">Address</th><td class="rip-mono"><?= Html::e($entry['request_uri']) ?></td></tr>
            <tr><th scope="row">User agent</th><td class="rip-mono"><?= ($entry['user_agent'] ?? '') !== '' ? Html::e($entry['user_agent']) : 'none sent' ?></td></tr>
            <?php if ($post !== ''): ?>
                <tr><th scope="row">Form data</th><td><pre class="rip-pre rip-pre--wrap" tabindex="0" aria-label="Form data"><?= Html::e($post) ?></pre></td></tr>
            <?php endif; ?>
        </tbody>
    </table>
</div>

<div class="rip-box">
    <div class="rip-box__head"><h2>Report to reportedip.com</h2><?= Html::status((int) $entry['sent']) ?></div>
    <div class="rip-box__body rip-box__body--text">
        <?php if ((int) $entry['sent'] === 1): ?>
            <p>The community database accepted this report.</p>
        <?php elseif ((int) $entry['sent'] === 0): ?>
            <p>This entry is in the queue and will be sent automatically.</p>
        <?php else: ?>
            <p>This entry stays on this server. The address is whitelisted, the API did not accept the report, or the entry was only meant for the local log.</p>
        <?php endif; ?>
        <?php if (($entry['last_failure_at'] ?? null) !== null): ?>
            <p class="rip-break"><?= (int) $entry['failed_attempts'] ?> failed <?= (int) $entry['failed_attempts'] === 1 ? 'attempt' : 'attempts' ?>, the last one on <?= Html::time($entry['last_failure_at']) ?> UTC: <?= Html::e($entry['last_failure_reason'] ?: 'no reason given') ?></p>
        <?php endif; ?>
    </div>
</div>
<?php
$content = ob_get_clean();
require __DIR__ . '/layout.php';
