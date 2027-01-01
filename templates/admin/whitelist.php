<?php
/**
 * Whitelist.
 *
 * Variables: $whitelist
 */

use ReportedIp\Honeypot\Admin\Html;

$page_title = 'Whitelist';
$active_tab = 'ok';

ob_start();
?>
<p class="rip-lead">Requests from these addresses are neither logged nor reported. Add your own address before you test the honeypot.</p>

<div class="rip-box">
    <div class="rip-box__head"><h2>Add an address</h2></div>
    <div class="rip-box__body">
        <form class="rip-form" method="post" action="<?= Html::e($admin_path) ?>/whitelist">
            <?= Html::token($csrf_token) ?>
            <div class="rip-row">
                <div class="rip-field"><label for="w-ip">IP address or range</label>
                    <input class="rip-input" id="w-ip" name="ip" required autocomplete="off" aria-describedby="w-ip-hint">
                    <p class="rip-field__hint" id="w-ip-hint">For example 192.0.2.10, 192.0.2.0/24 or 2001:db8::/64</p></div>
                <div class="rip-field"><label for="w-description">Note (optional)</label>
                    <input class="rip-input" id="w-description" name="description" maxlength="200"></div>
            </div>
            <div class="rip-actions"><button type="submit" class="rip-btn rip-btn--primary">Add to whitelist</button></div>
        </form>
    </div>
</div>

<div class="rip-box">
    <div class="rip-box__head"><h2>Whitelisted addresses</h2></div>
    <?php if ($whitelist === []): ?>
        <?= Html::empty('The whitelist is empty', 'Every address is watched, including your own.') ?>
    <?php else: ?>
        <div class="rip-scroll" role="region" aria-label="Whitelisted addresses" tabindex="0">
            <table class="rip-table rip-table--stack">
                <caption class="rip-sr">Whitelisted addresses</caption>
                <thead><tr><th scope="col">Address</th><th scope="col">Note</th><th scope="col">Added (UTC)</th><th scope="col">Expires (server time)</th><th scope="col"><span class="rip-sr">Actions</span></th></tr></thead>
                <tbody>
                <?php foreach ($whitelist as $entry): ?>
                    <tr>
                        <th scope="row" class="rip-mono"><?= str_replace(':', ':<wbr>', Html::e($entry['ip_address'])) ?></th>
                        <td class="rip-line rip-break"><?= Html::e($entry['description'] ?? '') ?></td>
                        <td data-label="Added (UTC)"><?= Html::time($entry['added_date']) ?></td>
                        <td class="rip-nowrap" data-label="Expires (server time)"><?= Html::e($entry['expires_at'] ?? 'never') ?></td>
                        <td>
                            <form method="post" action="<?= Html::e($admin_path) ?>/whitelist" data-confirm="Remove <?= Html::e($entry['ip_address']) ?> from the whitelist?">
                                <?= Html::token($csrf_token) ?>
                                <input type="hidden" name="action" value="remove">
                                <input type="hidden" name="ip" value="<?= Html::e($entry['ip_address']) ?>">
                                <button type="submit" class="rip-btn rip-btn--sm rip-btn--danger">Remove<span class="rip-sr"> <?= Html::e($entry['ip_address']) ?></span></button>
                            </form>
                        </td>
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
