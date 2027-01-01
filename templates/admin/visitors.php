<?php
/**
 * Visitors: every request, sorted into people, crawlers and attackers.
 *
 * Variables: $entries, $total, $page, $total_pages, $filters, $stats (type => visits in 24 hours)
 */

use ReportedIp\Honeypot\Admin\Html;
use ReportedIp\Honeypot\Persistence\VisitorLogger;

$page_title = 'Visitors';
$active_tab = 'visitors';
$active = implode('', $filters) !== '';
$badges = ['good_bot' => 'ok', 'ai_agent' => 'info', 'bad_bot' => 'warn', 'hacker' => 'danger'];

ob_start();
?>
<section class="rip-box">
    <div class="rip-box__head"><h2>Last 24 hours</h2><span class="rip-box__note">Select a number to filter the list</span></div>
    <div class="rip-box__body">
        <dl class="rip-figures">
            <?php foreach ($stats as $type => $count): ?>
                <div><dt><?= Html::e(VisitorLogger::typeLabel($type)) ?></dt>
                    <dd><a href="<?= Html::e(VisitorLogger::typeFilterUrl($admin_path, $type, $filters)) ?>"<?= $filters['type'] === $type ? ' aria-current="true"' : '' ?>><?= number_format($count) ?></a></dd></div>
            <?php endforeach; ?>
        </dl>
    </div>
</section>

<form class="rip-box rip-filter" method="get" action="<?= Html::e($admin_path) ?>/visitors" aria-label="Filter the visitors">
    <div class="rip-field"><label for="f-type">Type</label>
        <select class="rip-input" id="f-type" name="type"><?= Html::options(['' => 'Any'] + VisitorLogger::TYPE_LABELS, $filters['type']) ?></select></div>
    <div class="rip-field"><label for="f-bot">Bot name</label>
        <input class="rip-input" id="f-bot" name="bot_name" value="<?= Html::e($filters['bot_name']) ?>" placeholder="Googlebot"></div>
    <div class="rip-field"><label for="f-ip">IP address</label>
        <input class="rip-input" id="f-ip" name="ip" value="<?= Html::e($filters['ip']) ?>" placeholder="203.0.113.5"></div>
    <div class="rip-filter__actions">
        <button type="submit" class="rip-btn rip-btn--primary">Apply filters</button>
        <?php if ($active): ?><a class="rip-btn" href="<?= Html::e($admin_path) ?>/visitors">Reset</a><?php endif; ?>
    </div>
</form>

<div class="rip-box">
    <div class="rip-box__head"><h2><?= number_format($total) ?> <?= $total === 1 ? 'visit' : 'visits' ?></h2></div>
    <?php if ($entries === []): ?>
        <?= $active
            ? Html::empty('Nothing matches these filters', 'Remove a filter to see more visits.')
            : Html::empty('No visitors yet', 'Every request to the emulated website is listed here.') ?>
    <?php else: ?>
        <div class="rip-scroll" role="region" aria-label="Visits" tabindex="0">
            <table class="rip-table">
                <caption class="rip-sr">Visits, times in UTC</caption>
                <thead><tr><th scope="col">Time (UTC)</th><th scope="col">Source</th><th scope="col">Type</th><th scope="col">Request</th></tr></thead>
                <tbody>
                <?php foreach ($entries as $entry): ?>
                    <tr>
                        <td><?= Html::time($entry['timestamp']) ?></td>
                        <td><?= Html::ip($entry['ip'], $admin_path, 'visitors') ?></td>
                        <td class="rip-nowrap"><?= Html::badge(VisitorLogger::typeLabel((string) $entry['visitor_type']), $badges[$entry['visitor_type']] ?? 'plain') ?> <?= Html::e($entry['bot_name'] ?? '') ?></td>
                        <td><span class="rip-clip rip-clip--wide rip-mono"><?= Html::e($entry['request_method']) ?> <?= Html::e(substr((string) $entry['request_uri'], 0, 200)) ?></span></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <?= Html::pager($admin_path . '/visitors', $filters, $page, $total_pages) ?>
    <?php endif; ?>
</div>
<?php
$content = ob_get_clean();
require __DIR__ . '/layout.php';
