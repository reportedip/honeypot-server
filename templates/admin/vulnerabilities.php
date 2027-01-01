<?php
/**
 * Vulnerability catalogue: the flaws whose exploitation the honeypot recognises.
 *
 * Variables: $entries, $total, $types (type => number of entries), $hits (CVE => detections in 30 days), $filters
 */

use ReportedIp\Honeypot\Admin\Html;

$page_title = 'Vulnerability catalogue';
$active_tab = 'catalogue';
$type_names = [
    'wp-core' => 'WordPress core', 'wp-plugin' => 'WordPress plugin', 'wp-theme' => 'WordPress theme',
    'drupal' => 'Drupal', 'joomla' => 'Joomla', 'app' => 'Other software',
];
$impacts = [
    'rce' => 'Remote code execution', 'upload' => 'File upload', 'auth-bypass' => 'Login bypass',
    'privilege-escalation' => 'Privilege escalation', 'sqli' => 'SQL injection', 'file-read' => 'File read',
    'object-injection' => 'Object injection', 'info-leak' => 'Information leak', 'ssrf' => 'Server-side request forgery',
    'xss' => 'Cross-site scripting', 'file-delete' => 'File deletion', 'settings-change' => 'Settings change',
];
$type_options = ['' => 'All types'];
foreach ($types as $type => $number) {
    $type_options[$type] = ($type_names[$type] ?? $type) . ' (' . $number . ')';
}

/** Column heading that sorts the table. */
$sorted_by = in_array($filters['sort'], ['cve', 'product'], true) ? $filters['sort'] : '';
$heading_link = static function (string $sort, string $label) use ($admin_path, $filters, $sorted_by): string {
    $query = array_filter(['sort' => $sort] + $filters, static fn (string $value): bool => $value !== '');

    return '<a href="' . Html::e($admin_path . '/vulnerabilities' . ($query === [] ? '' : '?' . http_build_query($query))) . '">'
        . $label . '<span class="rip-sr">' . ($sort === $sorted_by ? ', sorted by this column' : ', sort by this column') . '</span></a>';
};
$direction = static fn (string $sort, string $order): string => $sort === $sorted_by ? ' aria-sort="' . $order . '"' : '';

ob_start();
?>
<p class="rip-lead">The honeypot recognises attempts to exploit these flaws and reports them with their CVE ID. Nothing on this server is really affected. "In CISA KEV" means that the US agency CISA lists the flaw as exploited in real attacks.</p>

<form class="rip-box rip-filter" method="get" action="<?= Html::e($admin_path) ?>/vulnerabilities" aria-label="Search the catalogue">
    <div class="rip-field"><label for="v-search">CVE, product or flaw</label>
        <input class="rip-input" type="search" id="v-search" name="search" value="<?= Html::e($filters['search']) ?>"></div>
    <div class="rip-field"><label for="v-type">Type</label>
        <select class="rip-input" id="v-type" name="type"><?= Html::options($type_options, $filters['type']) ?></select></div>
    <?php if ($sorted_by !== ''): ?><input type="hidden" name="sort" value="<?= $sorted_by ?>"><?php endif; ?>
    <div class="rip-filter__actions">
        <button type="submit" class="rip-btn rip-btn--primary">Search</button>
        <?php if ($filters['search'] !== '' || $filters['type'] !== ''): ?><a class="rip-btn" href="<?= Html::e($admin_path) ?>/vulnerabilities">Reset</a><?php endif; ?>
    </div>
</form>

<div class="rip-box">
    <div class="rip-box__head">
        <h2><?= count($entries) === $total ? $total . ' vulnerabilities' : count($entries) . ' of ' . $total . ' vulnerabilities' ?></h2>
        <span class="rip-box__note"><?= ['' => 'Most attacked in the last 30 days first', 'cve' => 'Newest CVE first', 'product' => 'Sorted by product'][$sorted_by] ?></span>
    </div>
    <?php if ($entries === []): ?>
        <?= Html::empty('Nothing found', 'Try a shorter term or another type.') ?>
    <?php else: ?>
        <div class="rip-scroll" role="region" aria-label="Vulnerability catalogue" tabindex="0">
            <table class="rip-table rip-table--stack">
                <caption class="rip-sr">Vulnerability catalogue</caption>
                <thead><tr>
                    <th scope="col"<?= $direction('cve', 'descending') ?>><?= $heading_link('cve', 'CVE') ?></th>
                    <th scope="col"<?= $direction('product', 'ascending') ?>><?= $heading_link('product', 'Product and flaw') ?></th>
                    <th scope="col">Impact</th><th scope="col">Vulnerable up to</th><th scope="col">Fixed in</th>
                    <th scope="col" class="rip-num"<?= $direction('', 'descending') ?>><?= $heading_link('', 'Hits, 30 days') ?></th>
                </tr></thead>
                <tbody>
                <?php foreach ($entries as $entry): ?>
                    <?php $count = $hits[$entry['cve']] ?? 0; ?>
                    <tr>
                        <th scope="row"><span class="rip-nowrap"><?= Html::external('https://nvd.nist.gov/vuln/detail/' . rawurlencode($entry['cve']), $entry['cve']) ?></span>
                            <?php if ($entry['exploited']): ?><span class="rip-sub"><?= Html::badge('In CISA KEV', 'danger') ?></span><?php endif; ?></th>
                        <td class="rip-line"><?= Html::e($entry['product']) ?>
                            <span class="rip-sub"><?= Html::e($type_names[$entry['type']] ?? $entry['type']) ?>: <?= Html::e($entry['title']) ?></span>
                            <?php if ($entry['signals'] === []): ?><span class="rip-sub">Listed only: no attack pattern is published, so attempts are not recognised as this CVE.</span><?php endif; ?></td>
                        <td data-label="Impact"><?= Html::e($impacts[$entry['impact']] ?? $entry['impact']) ?></td>
                        <td data-label="Vulnerable up to"><?= Html::e($entry['version']) ?></td>
                        <td data-label="Fixed in"><?= Html::e($entry['fixed'] !== '' ? $entry['fixed'] : 'not listed') ?></td>
                        <td class="rip-num" data-label="Hits, 30 days"><?php if ($count > 0): ?><a href="<?= Html::e(Html::logUrl($admin_path, ['cve' => $entry['cve'], 'period' => '30d'])) ?>"><?= number_format($count) ?><span class="rip-sr"> <?= $count === 1 ? 'detection' : 'detections' ?> of <?= Html::e($entry['cve']) ?></span></a><?php else: ?>0<?php endif; ?></td>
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
