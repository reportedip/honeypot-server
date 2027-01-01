<?php
/**
 * Threat intel: honeytokens and captured payloads.
 *
 * Variables: $summary, $tab (tokens, groups or captures), $list (rows, total, page, pages)
 */

use ReportedIp\Honeypot\Admin\Html;

$page_title = 'Threat intel';
$active_tab = 'intel';

ob_start();
?>
<p class="rip-lead">What attackers took from the traps, and what they left behind.</p>

<section class="rip-box">
    <div class="rip-box__head"><h2>Overview</h2></div>
    <div class="rip-box__body">
        <dl class="rip-figures">
            <div><dt>Honeytokens issued</dt><dd><?= number_format($summary['tokens_issued']) ?></dd></div>
            <div><dt>Honeytokens used</dt><dd><?= number_format($summary['tokens_triggered']) ?></dd></div>
            <div><dt>Captured payloads</dt><dd><?= number_format($summary['captures']) ?></dd></div>
            <div><dt>Size of the payloads</dt><dd><?= Html::bytes($summary['capture_bytes']) ?></dd></div>
        </dl>
    </div>
    <details class="rip-more">
        <summary>What these lists mean</summary>
        <div class="rip-box__body rip-box__body--text">
            <p>A honeytoken is a made-up password or key that the honeypot hands out in a fake file, for example in <code>/.env</code>. Each one exists only once. When somebody uses it later, from any address, that person has read the fake file and is an attacker.</p>
            <p>Linked addresses probably belong together: one of them read a fake file, another one used the password from it. A crawler that publishes what it finds can also be among them.</p>
            <p>A captured payload is what an attacker sent to a trap: an uploaded plugin archive, a command for a fake webshell or a login to a fake database tool. Payloads can be real malware. The panel shows them as plain text and never runs them.</p>
        </div>
    </details>
</section>

<nav class="rip-switch" aria-label="Lists">
    <a href="<?= Html::e($admin_path) ?>/intel"<?= $tab === 'tokens' ? ' aria-current="page"' : '' ?>>Honeytokens</a>
    <a href="<?= Html::e($admin_path) ?>/intel?tab=groups"<?= $tab === 'groups' ? ' aria-current="page"' : '' ?>>Linked addresses</a>
    <a href="<?= Html::e($admin_path) ?>/intel?tab=captures"<?= $tab === 'captures' ? ' aria-current="page"' : '' ?>>Captured payloads</a>
</nav>

<div class="rip-box">
<?php if ($tab === 'tokens'): ?>
    <div class="rip-box__head"><h2>Honeytokens</h2><span class="rip-box__note">Used ones first</span></div>
    <?php if ($list['rows'] === []): ?>
        <?= Html::empty('No honeytokens handed out yet', 'One is created whenever somebody opens a fake configuration file.') ?>
    <?php else: ?>
        <div class="rip-scroll" role="region" aria-label="Honeytokens" tabindex="0">
            <table class="rip-table rip-table--stack">
                <caption class="rip-sr">Honeytokens, times in UTC</caption>
                <thead><tr><th scope="col">State</th><th scope="col">Token</th><th scope="col">Handed out to</th><th scope="col">Used by</th><th scope="col" class="rip-num">Uses</th></tr></thead>
                <tbody>
                <?php foreach ($list['rows'] as $row): ?>
                    <?php $used = (int) $row['triggered'] === 1; ?>
                    <tr>
                        <td><?= $used ? Html::badge('Used', 'danger') : Html::badge('Waiting') ?></td>
                        <td class="rip-line"><span class="rip-mono rip-break"><?= Html::e($row['token']) ?></span>
                            <span class="rip-sub"><?= Html::e(str_replace('_', ' ', (string) $row['token_type'])) ?> from <?= Html::e($row['source_path']) ?></span></td>
                        <td data-label="Handed out to"><?= Html::ip($row['issued_to_ip'], $admin_path) ?><span class="rip-sub"><?= Html::time($row['issued_at']) ?></span></td>
                        <td data-label="Used by"><?php if ($used): ?><?= Html::ip((string) $row['triggered_by_ip'], $admin_path) ?><span class="rip-sub"><?= Html::time($row['triggered_at']) ?></span><?php else: ?>nobody<?php endif; ?></td>
                        <td class="rip-num" data-label="Uses"><?= number_format((int) $row['trigger_count']) ?></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php endif; ?>
<?php elseif ($tab === 'groups'): ?>
    <div class="rip-box__head"><h2>Linked addresses</h2><span class="rip-box__note">Newest first</span></div>
    <?php if ($list['rows'] === []): ?>
        <?= Html::empty('No linked addresses yet', 'They show up when a honeytoken is used from another address than the one it was handed out to.') ?>
    <?php else: ?>
        <div class="rip-scroll" role="region" aria-label="Linked addresses" tabindex="0">
            <table class="rip-table rip-table--stack">
                <caption class="rip-sr">Addresses that probably belong together, times in UTC</caption>
                <thead><tr><th scope="col">Last use (UTC)</th><th scope="col">Read a fake file</th><th scope="col">Used a honeytoken</th><th scope="col" class="rip-num">Honeytokens</th><th scope="col" class="rip-num">Uses</th></tr></thead>
                <tbody>
                <?php foreach ($list['rows'] as $row): ?>
                    <tr>
                        <td><?= Html::time($row['last']) ?></td>
                        <?php foreach (['Read a fake file' => $row['readers'], 'Used a honeytoken' => $row['users']] as $label => $addresses): ?>
                        <td data-label="<?= $label ?>"><ul class="rip-list"><?php foreach (array_slice($addresses, 0, 10) as $ip): ?><li><?= Html::ip($ip, $admin_path) ?></li><?php endforeach; ?><?php if (count($addresses) > 10): ?><li class="rip-sub">and <?= count($addresses) - 10 ?> more</li><?php endif; ?></ul></td>
                        <?php endforeach; ?>
                        <td class="rip-num" data-label="Honeytokens"><?= number_format($row['tokens']) ?></td>
                        <td class="rip-num" data-label="Uses"><?= number_format($row['uses']) ?></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php endif; ?>
<?php else: ?>
    <div class="rip-box__head"><h2>Captured payloads</h2><span class="rip-box__note">Newest first</span></div>
    <?php if ($list['rows'] === []): ?>
        <?= Html::empty('No payloads captured yet', 'Uploads to the fake admin area and requests to fake webshells are stored here.') ?>
    <?php else: ?>
        <div class="rip-scroll" role="region" aria-label="Captured payloads" tabindex="0">
            <table class="rip-table rip-table--stack">
                <caption class="rip-sr">Captured payloads, times in UTC</caption>
                <thead><tr><th scope="col">Time (UTC)</th><th scope="col">Source</th><th scope="col">Payload</th><th scope="col" class="rip-num">Size</th><th scope="col"><span class="rip-sr">Details</span></th></tr></thead>
                <tbody>
                <?php foreach ($list['rows'] as $row): ?>
                    <tr>
                        <td><?= Html::time($row['timestamp']) ?></td>
                        <td><?= Html::ip($row['ip'], $admin_path) ?></td>
                        <td class="rip-fill"><span class="rip-break"><?= Html::e(ucfirst(str_replace('_', ' ', (string) $row['capture_type']))) ?><?= ($row['filename'] ?? '') !== '' ? ', ' . Html::raw($row['filename']) : '' ?></span>
                            <span class="rip-sub rip-clip rip-mono"><?= Html::raw(mb_strcut((string) $row['request_uri'], 0, 200)) ?></span></td>
                        <td class="rip-num rip-nowrap"><?= Html::bytes((int) $row['size']) ?></td>
                        <td><a href="<?= Html::e($admin_path) ?>/intel/capture/<?= (int) $row['id'] ?>">Details<span class="rip-sr"> of payload <?= (int) $row['id'] ?></span></a></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php endif; ?>
<?php endif; ?>
    <?= Html::pager($admin_path . '/intel', ['tab' => $tab], $list['page'], $list['pages']) ?>
</div>
<?php
$content = ob_get_clean();
require __DIR__ . '/layout.php';
