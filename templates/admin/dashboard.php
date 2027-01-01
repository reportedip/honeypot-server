<?php
/**
 * Dashboard: is it working, what was attacked, what needs attention.
 *
 * Variables: see Admin\Dashboard::getData()
 */

use ReportedIp\Honeypot\Admin\Dashboard;
use ReportedIp\Honeypot\Admin\Html;
use ReportedIp\Honeypot\Admin\Severity;
use ReportedIp\Honeypot\Detection\VulnerabilityCatalog;
use ReportedIp\Honeypot\Persistence\VisitorLogger;
use ReportedIp\Honeypot\Profile\CmsProfile;

$page_title = 'Dashboard';
$active_tab = 'dashboard';
[$step, , $range_label] = Dashboard::RANGES[$range];

/** Rows of a ranking: link, second line, count, drawn against the largest count. */
$rank = static function (string $caption, string $column, array $rows): void {
    $max = max(1, ...array_column($rows, 2));
    ?>
    <div class="rip-scroll" role="region" aria-label="<?= Html::e($caption) ?>" tabindex="0">
        <table class="rip-table rip-rank">
            <caption class="rip-sr"><?= Html::e($caption) ?></caption>
            <thead><tr><th scope="col"><?= Html::e($column) ?></th><th scope="col" class="rip-rank__bar"><span class="rip-sr">Share of the first row</span></th><th scope="col" class="rip-num">Detections</th></tr></thead>
            <tbody>
            <?php foreach ($rows as [$html, $note, $count]): ?>
                <tr>
                    <th scope="row"><?= $html ?><?php if ($note !== ''): ?><span class="rip-sub rip-clip"><?= Html::e($note) ?></span><?php endif; ?></th>
                    <td class="rip-rank__bar"><svg aria-hidden="true"><rect width="<?= round($count / $max * 100, 1) ?>%" height="8"/></svg></td>
                    <td class="rip-num"><?= number_format($count) ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
    <?php
};

ob_start();
?>
<section class="rip-verdict rip-verdict--<?= $reporting['state'] ?>" aria-label="Status">
    <div class="rip-verdict__line">
        <?= Html::icon($reporting['state']) ?>
        <div>
            <h2><?= Html::e($reporting['headline']) ?></h2>
            <p><?= Html::e($reporting['text']) ?></p>
        </div>
    </div>
    <dl>
        <div><dt>Waiting in the queue</dt><dd><?= number_format($reporting['waiting']) ?><small><?= $reporting['oldest'] !== null ? 'oldest from ' . Html::ago($reporting['oldest']) : 'nothing to send' ?></small></dd></div>
        <div><dt>Last successful report</dt><dd><?= $reporting['last_success'] !== null ? Html::ago($reporting['last_success']) : 'None yet' ?><small><?= number_format($reporting['total_sent']) ?> sent in total</small></dd></div>
        <div><dt>Failed deliveries</dt><dd><?= number_format($reporting['total_failed']) ?><small>since the installation</small></dd></div>
        <div><dt>Version</dt><dd><?= Html::e($system['version']) ?><small><?= $update_available ? '<a href="' . Html::e($admin_path) . '/updates">Update available</a>' : 'no newer version known' ?></small></dd></div>
    </dl>
</section>

<?php if ($attention !== []): ?>
<section class="rip-box">
    <div class="rip-box__head"><h2>Needs attention</h2></div>
    <ul>
        <?php foreach ($attention as $item): ?>
            <li class="rip-tasks rip-tasks--<?= $item['level'] ?>">
                <div class="rip-tasks__row"><?= Html::icon($item['level']) ?>
                <div><strong><?= Html::e($item['title']) ?></strong><p><?= Html::e($item['text']) ?></p></div>
                <?php if ($item['link'] !== ''): ?><a class="rip-btn rip-btn--sm rip-tasks__action" href="<?= Html::e(str_starts_with($item['link'], '/') ? $admin_path . $item['link'] : $item['link']) ?>"><?= Html::e($item['label']) ?></a><?php endif; ?></div>
            </li>
        <?php endforeach; ?>
    </ul>
</section>
<?php endif; ?>

<div class="rip-head">
    <h2>What was attacked</h2>
    <nav class="rip-switch" aria-label="Period">
        <?php foreach (Dashboard::RANGES as $key => [, , $label]): ?>
            <a href="<?= Html::e($admin_path) ?>/?range=<?= $key ?>"<?= $key === $range ? ' aria-current="true"' : '' ?>><?= $label ?></a>
        <?php endforeach; ?>
    </nav>
</div>

<?php if ($total === 0): ?>
    <div class="rip-box">
        <?= Html::empty(
            'No detections in this period',
            $system['log_entries'] === 0
                ? 'The emulated ' . CmsProfile::displayName($system['cms_profile']) . ' site is online. Scanners usually find a new site within hours.'
                : 'Choose a longer period to see earlier attacks.'
        ) ?>
    </div>
<?php else: ?>
    <section class="rip-box">
        <div class="rip-box__head">
            <h3><?= Html::count($total, 'detection') ?> from <?= number_format($sources) ?> <?= $sources === 1 ? 'address' : 'addresses' ?></h3>
            <span class="rip-box__note"><?php
                if ($previous > 0) {
                    $change = (int) round(($total - $previous) / $previous * 100);
                    echo $change === 0 ? 'Same as in the period before' : abs($change) . ' percent ' . ($change > 0 ? 'more' : 'less') . ' than in the period before (' . number_format($previous) . ')';
                }
            ?></span>
        </div>
        <div class="rip-box__body">
            <?php require __DIR__ . '/chart.php'; ?>
        </div>
        <details class="rip-more">
            <summary>Show these numbers as a table</summary>
            <div class="rip-scroll" role="region" aria-label="Detections over time" tabindex="0">
                <table class="rip-table">
                    <thead><tr><th scope="col">From (UTC)</th><th scope="col" class="rip-num">Detections</th></tr></thead>
                    <tbody>
                    <?php foreach ($chart as $bar): ?>
                        <tr><th scope="row"><?= Html::time(gmdate('Y-m-d H:i:s', $bar['start'])) ?></th><td class="rip-num"><?= number_format($bar['count']) ?></td></tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </details>
        <div class="rip-box__foot">
            <dl class="rip-figures">
                <?php foreach ($severities as $class => $count): ?>
                    <div><dt><?= ucfirst($class) ?> severity</dt><dd><a href="<?= Html::e(Html::logUrl($admin_path, ['severity' => $class, 'period' => $range])) ?>"><?= number_format($count) ?></a></dd></div>
                <?php endforeach; ?>
            </dl>
        </div>
    </section>

    <div class="rip-ledger">
        <section class="rip-box">
            <div class="rip-box__head"><h3>Vulnerabilities</h3><a href="<?= Html::e($admin_path) ?>/vulnerabilities">Open catalogue</a></div>
            <?php
            if ($top_cves === []) {
                echo Html::empty('No known CVE was tried', 'Requests that match an entry of the vulnerability catalogue are counted here.');
            } else {
                $rank('Most attacked vulnerabilities', 'CVE', array_map(static fn (string $cve, int $count): array
                    => [Html::cves($cve, $admin_path, $range), VulnerabilityCatalog::find($cve)['product'] ?? '', $count], array_keys($top_cves), $top_cves));
            }
            ?>
        </section>
        <section class="rip-box">
            <div class="rip-box__head"><h3>Categories</h3></div>
            <?php $rank('Most frequent categories', 'Category', array_map(static fn (array $c): array
                => [Html::categories((string) $c['id'], $admin_path, $range), '', $c['count']], $top_categories)); ?>
        </section>
        <section class="rip-box">
            <div class="rip-box__head"><h3>Sources</h3></div>
            <?php $rank('Most active sources', 'Address', array_map(static fn (array $s): array
                => [Html::ip($s['ip'], $admin_path, 'logs', $range), '', (int) $s['count']], $top_sources)); ?>
        </section>
        <section class="rip-box">
            <div class="rip-box__head"><h3>Requested paths</h3></div>
            <?php $rank('Most requested paths', 'Path', array_map(static fn (array $p): array
                => ['<a class="rip-clip rip-mono" href="' . Html::e(Html::logUrl($admin_path, ['path' => $p['path'], 'period' => $range])) . '">' . Html::raw(mb_strcut($p['path'], 0, 120)) . '</a>', '', (int) $p['count']], $top_paths)); ?>
        </section>
    </div>
<?php endif; ?>

<?php if ($recent !== []): ?>
<section class="rip-box">
    <div class="rip-box__head"><h2>Latest detections</h2><a href="<?= Html::e($admin_path) ?>/logs">Show all</a></div>
    <?php $rows = $recent; $caption = 'Latest detections'; require __DIR__ . '/log_table.php'; ?>
</section>
<?php endif; ?>

<div class="rip-ledger">
    <section class="rip-box">
        <div class="rip-box__head"><h2>Visitors, last 24 hours</h2><a href="<?= Html::e($admin_path) ?>/visitors">Show visitors</a></div>
        <div class="rip-box__body">
            <dl class="rip-figures">
                <?php foreach ($visitors as $type => $count): ?>
                    <div><dt><?= Html::e(VisitorLogger::typeLabel($type)) ?></dt><dd><?= number_format($count) ?></dd></div>
                <?php endforeach; ?>
            </dl>
        </div>
    </section>
    <section class="rip-box">
        <div class="rip-box__head"><h2>Threat intel</h2><a href="<?= Html::e($admin_path) ?>/intel">Show threat intel</a></div>
        <div class="rip-box__body">
            <dl class="rip-figures">
                <div><dt>Honeytokens issued</dt><dd><?= number_format($intel['tokens_issued']) ?></dd></div>
                <div><dt>Honeytokens used</dt><dd><?= number_format($intel['tokens_triggered']) ?></dd></div>
                <div><dt>Captured payloads</dt><dd><?= number_format($intel['captures']) ?><small><?= Html::bytes($intel['capture_bytes']) ?></small></dd></div>
            </dl>
        </div>
    </section>
</div>

<?php require __DIR__ . '/queue.php'; ?>
<?php
$content = ob_get_clean();
require __DIR__ . '/layout.php';
