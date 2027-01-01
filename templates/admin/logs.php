<?php
/**
 * Attack logs.
 *
 * Variables: $logs, $total, $page, $pages, $filters
 */

use ReportedIp\Honeypot\Admin\Html;
use ReportedIp\Honeypot\Admin\Severity;
use ReportedIp\Honeypot\Detection\CategoryRegistry;

$page_title = 'Attack logs';
$active_tab = 'logs';
$active = array_filter($filters, static fn (string $value): bool => $value !== '');

$severities = [];
foreach (array_keys(Severity::CLASSES) as $class) {
    $severities[$class] = ucfirst($class);
}
$categories = array_map(static fn (array $category): string => $category['name'], CategoryRegistry::getAll());
asort($categories);
$methods = ['GET', 'POST', 'HEAD', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'];

ob_start();
?>
<form class="rip-box rip-filter" method="get" action="<?= Html::e($admin_path) ?>/logs" aria-label="Filter the log">
    <div class="rip-field"><label for="f-period">Period</label>
        <select class="rip-input" id="f-period" name="period"><?= Html::options(['' => 'All entries', '24h' => 'Last 24 hours', '7d' => 'Last 7 days', '30d' => 'Last 30 days'], $filters['period']) ?></select></div>
    <div class="rip-field"><label for="f-severity">Severity</label>
        <select class="rip-input" id="f-severity" name="severity"><?= Html::options(['' => 'Any'] + $severities, $filters['severity']) ?></select></div>
    <div class="rip-field"><label for="f-category">Category</label>
        <select class="rip-input" id="f-category" name="category"><?= Html::options(['' => 'Any'] + $categories, $filters['category']) ?></select></div>
    <div class="rip-field"><label for="f-sent">Report</label>
        <select class="rip-input" id="f-sent" name="sent"><?= Html::options(['' => 'Any'] + array_map(static fn (array $s): string => $s[0], Html::STATUS), $filters['sent']) ?></select></div>
    <div class="rip-field"><label for="f-method">Method</label>
        <select class="rip-input" id="f-method" name="method"><?= Html::options(['' => 'Any'] + array_combine($methods, $methods), $filters['method']) ?></select></div>
    <div class="rip-field"><label for="f-cve">CVE ID</label>
        <input class="rip-input" id="f-cve" name="cve" value="<?= Html::e($filters['cve']) ?>" placeholder="CVE-2026-0740"></div>
    <div class="rip-field"><label for="f-ip">IP address</label>
        <input class="rip-input" id="f-ip" name="ip" value="<?= Html::e($filters['ip']) ?>" placeholder="203.0.113.5"></div>
    <div class="rip-field"><label for="f-path">Exact path</label>
        <input class="rip-input" id="f-path" name="path" value="<?= Html::e($filters['path']) ?>" placeholder="/wp-login.php"></div>
    <div class="rip-field"><label for="f-search">Text in the request</label>
        <input class="rip-input" type="search" id="f-search" name="search" value="<?= Html::e($filters['search']) ?>" placeholder="wp-login"></div>
    <div class="rip-filter__actions">
        <button type="submit" class="rip-btn rip-btn--primary">Apply filters</button>
        <?php if ($active !== []): ?><a class="rip-btn" href="<?= Html::e($admin_path) ?>/logs">Reset</a><?php endif; ?>
    </div>
</form>

<div class="rip-box">
    <div class="rip-box__head">
        <h2><?= number_format($total) ?> <?= $total === 1 ? 'entry' : 'entries' ?></h2>
        <?php if ($pages > 1): ?><span class="rip-box__note">Page <?= number_format($page) ?> of <?= number_format($pages) ?></span><?php endif; ?>
    </div>
    <?php if ($logs !== []): ?>
        <?php $rows = $logs; $caption = 'Log entries'; require __DIR__ . '/log_table.php'; ?>
        <?= Html::pager($admin_path . '/logs', $filters, $page, $pages) ?>
    <?php elseif ($active !== []): ?>
        <?= Html::empty('Nothing matches these filters', 'Choose a longer period or remove a filter.') ?>
    <?php else: ?>
        <?= Html::empty('No attacks recorded yet', 'Scanners usually find a new site within hours. Their requests appear here.') ?>
    <?php endif; ?>
</div>
<?php
$content = ob_get_clean();
require __DIR__ . '/layout.php';
