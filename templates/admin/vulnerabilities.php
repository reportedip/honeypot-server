<?php
/**
 * Vulnerability catalogue: what the honeypot pretends to be vulnerable to.
 *
 * Variables: $entries, $total, $hits (CVE => detections in 30 days), $filters
 */

use ReportedIp\Honeypot\Admin\Html;

$page_title = 'Vulnerability catalogue';
$active_tab = 'catalogue';
$types = [
    'wp-core' => 'WordPress core', 'wp-plugin' => 'WordPress plugin', 'wp-theme' => 'WordPress theme',
    'drupal' => 'Drupal', 'joomla' => 'Joomla', 'app' => 'Other software',
];
$impacts = [
    'rce' => 'Remote code execution', 'upload' => 'File upload', 'auth-bypass' => 'Login bypass',
    'privilege-escalation' => 'Privilege escalation', 'sqli' => 'SQL injection', 'file-read' => 'File read',
    'object-injection' => 'Object injection', 'info-leak' => 'Information leak', 'ssrf' => 'Server-side request forgery',
    'xss' => 'Cross-site scripting', 'file-delete' => 'File deletion', 'settings-change' => 'Settings change',
];

ob_start();
?>
<p class="rip-lead">The honeypot shows itself as vulnerable to these flaws and recognises attempts to exploit them. Nothing on this server is really affected.</p>

<form class="rip-box rip-filter" method="get" action="<?= Html::e($admin_path) ?>/vulnerabilities" aria-label="Search the catalogue">
    <div class="rip-field"><label for="v-search">CVE, product or flaw</label>
        <input class="rip-input" type="search" id="v-search" name="search" value="<?= Html::e($filters['search']) ?>"></div>
    <div class="rip-field"><label for="v-type">Type</label>
        <select class="rip-input" id="v-type" name="type"><?= Html::options(['' => 'All types'] + $types, $filters['type']) ?></select></div>
    <div class="rip-filter__actions">
        <button type="submit" class="rip-btn rip-btn--primary">Search</button>
        <?php if ($filters['search'] !== '' || $filters['type'] !== ''): ?><a class="rip-btn" href="<?= Html::e($admin_path) ?>/vulnerabilities">Reset</a><?php endif; ?>
    </div>
</form>

<div class="rip-box">
    <div class="rip-box__head">
        <h2><?= count($entries) === $total ? $total . ' vulnerabilities' : count($entries) . ' of ' . $total . ' vulnerabilities' ?></h2>
        <span class="rip-box__note">Most attacked in the last 30 days first</span>
    </div>
    <?php if ($entries === []): ?>
        <?= Html::empty('Nothing found', 'Try a shorter term or another type.') ?>
    <?php else: ?>
        <div class="rip-scroll" role="region" aria-label="Vulnerability catalogue" tabindex="0">
            <table class="rip-table">
                <caption class="rip-sr">Vulnerability catalogue</caption>
                <thead><tr>
                    <th scope="col">CVE</th><th scope="col">Product and flaw</th><th scope="col">Impact</th>
                    <th scope="col">Advertised</th><th scope="col">Fixed in</th><th scope="col" class="rip-num">Hits, 30 days</th>
                </tr></thead>
                <tbody>
                <?php foreach ($entries as $entry): ?>
                    <?php $count = $hits[$entry['cve']] ?? 0; ?>
                    <tr>
                        <th scope="row"><span class="rip-nowrap"><?= Html::external('https://nvd.nist.gov/vuln/detail/' . rawurlencode($entry['cve']), $entry['cve']) ?></span>
                            <?php if ($entry['exploited']): ?><span class="rip-sub"><?= Html::badge('Exploited in the wild', 'danger') ?></span><?php endif; ?></th>
                        <td><?= Html::e($entry['product']) ?>
                            <span class="rip-sub"><?= Html::e($types[$entry['type']] ?? $entry['type']) ?>: <?= Html::e($entry['title']) ?></span></td>
                        <td><?= Html::e($impacts[$entry['impact']] ?? $entry['impact']) ?></td>
                        <td class="rip-nowrap"><?= Html::e($entry['version']) ?></td>
                        <td class="rip-nowrap"><?= Html::e($entry['fixed']) ?></td>
                        <td class="rip-num"><?php if ($count > 0): ?><a href="<?= Html::e($admin_path . '/logs?period=30d&cve=' . rawurlencode($entry['cve'])) ?>"><?= number_format($count) ?><span class="rip-sr"> detections of <?= Html::e($entry['cve']) ?></span></a><?php else: ?>0<?php endif; ?></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php endif; ?>
</div>
<?php
$content = ob_get_clean();
require __DIR__ . '/layout.php';
