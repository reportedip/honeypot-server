<?php
/**
 * Table of log entries, used by the dashboard and the log page.
 *
 * Variables: $rows, $caption, $admin_path
 */

use ReportedIp\Honeypot\Admin\Html;

?>
<div class="rip-scroll" role="region" aria-label="<?= Html::e($caption) ?>" tabindex="0">
    <table class="rip-table">
        <caption class="rip-sr"><?= Html::e($caption) ?>, times in UTC</caption>
        <thead>
            <tr><th scope="col">Time (UTC)</th><th scope="col">Source</th><th scope="col">Request and detection</th><th scope="col">Severity</th><th scope="col">Report</th><th scope="col"><span class="rip-sr">Details</span></th></tr>
        </thead>
        <tbody>
        <?php foreach ($rows as $row): ?>
            <tr>
                <td><?= Html::time($row['timestamp']) ?></td>
                <td><?= Html::ip($row['ip'], $admin_path) ?></td>
                <td>
                    <span class="rip-clip rip-clip--narrow rip-mono"><?= Html::e($row['request_method']) ?> <?= Html::e(substr((string) $row['request_uri'], 0, 160)) ?></span>
                    <span class="rip-sub"><?= Html::categories($row['categories'], $admin_path) ?><?php if (($row['cve'] ?? '') !== ''): ?>, <?= Html::cves($row['cve'], $admin_path) ?><?php endif; ?></span>
                </td>
                <td><?= Html::severity((int) ($row['severity'] ?? 0), $row['categories']) ?></td>
                <td><?= Html::status((int) $row['sent']) ?></td>
                <td><a href="<?= Html::e($admin_path) ?>/logs/view/<?= (int) $row['id'] ?>">Details<span class="rip-sr"> of entry <?= (int) $row['id'] ?></span></a></td>
            </tr>
        <?php endforeach; ?>
        </tbody>
    </table>
</div>
