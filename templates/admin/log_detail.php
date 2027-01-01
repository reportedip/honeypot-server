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

// "text | text" with the names in the analyzers column. Older versions wrote
// "[Analyzer] text | [Analyzer] text".
$findings = [];
$old = str_starts_with((string) $entry['comment'], '[');
$parts = $old ? preg_split('/ \| (?=\[\w+\] )/', $entry['comment']) : explode(' | ', (string) $entry['comment']);
$names = explode(',', (string) ($entry['analyzers'] ?? ''));
foreach ($parts ?: [] as $i => $part) {
    $findings[] = $old && preg_match('/^\[(\w+)\] (.*)$/s', $part, $m)
        ? [$m[1], $m[2]]
        : [!$old && count($names) === count($parts) && $names[$i] !== '' ? $names[$i] : 'Detection', $part];
}

/** A request value of any length; a very long one gets its own scroll area. */
$long = static fn (string $label, string $value): string => strlen($value) > 1000
    ? '<div class="rip-long" role="region" tabindex="0" aria-label="' . $label . '">' . Html::raw($value) . '</div>'
    : Html::raw($value);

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
            <tr><th scope="row"><?= Html::e($analyzer) ?></th><td><?= Html::raw($text) ?></td></tr>
        <?php endforeach; ?>
        <?php foreach (array_filter(explode(',', (string) ($entry['cve'] ?? ''))) as $cve): ?>
            <?php $known = VulnerabilityCatalog::find($cve); ?>
            <tr>
                <th scope="row" class="rip-nowrap"><?= Html::external('https://nvd.nist.gov/vuln/detail/' . rawurlencode($cve), $cve) ?></th>
                <td>
                    <?php if ($known !== null): ?>
                        <?= Html::e($known['product']) ?>: <?= Html::e($known['title']) ?>
                        <span class="rip-sub"><?= $known['fixed'] !== '' ? 'Fixed in ' . Html::e($known['fixed']) : 'No fixed version listed' ?></span>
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
            <tr><th scope="row">Requested address</th><td class="rip-mono"><?= $long('Requested address', (string) $entry['request_uri']) ?></td></tr>
            <tr><th scope="row">User agent</th><td class="rip-mono"><?= ($entry['user_agent'] ?? '') !== '' ? $long('User agent', $entry['user_agent']) : 'none sent' ?></td></tr>
            <?php if ($post !== ''): ?>
                <tr><th scope="row">Form data</th><td><pre class="rip-pre rip-pre--wrap" role="region" tabindex="0" aria-label="Form data"><?= Html::raw($post) ?></pre></td></tr>
            <?php endif; ?>
        </tbody>
    </table>
</div>

<div class="rip-box">
    <div class="rip-box__head"><h2>Report to reportedip.com</h2><?= Html::status($entry) ?></div>
    <div class="rip-box__body rip-box__body--text">
        <p><?= Html::e(Html::statusOf($entry)[2]) ?></p>
        <?php if (($entry['last_failure_at'] ?? null) !== null): ?>
            <p class="rip-break"><?= (int) $entry['failed_attempts'] ?> failed <?= (int) $entry['failed_attempts'] === 1 ? 'attempt' : 'attempts' ?>, the last one on <?= Html::time($entry['last_failure_at']) ?> UTC: <?= Html::e($entry['last_failure_reason'] ?: 'no reason given') ?></p>
        <?php endif; ?>
    </div>
</div>
<?php
$content = ob_get_clean();
require __DIR__ . '/layout.php';
