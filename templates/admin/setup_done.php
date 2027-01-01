<?php
/**
 * Last page of the installer.
 *
 * Variables: $admin_path, $proxy (address missing in trusted_proxies or null), $nonce, $retention_days
 */

use ReportedIp\Honeypot\Admin\Html;
use ReportedIp\Honeypot\Admin\ProxyCheck;

$page_title = 'Installed | reportedIP Honeypot';
require __DIR__ . '/head.php';
?>
<body>
<main class="rip-gate">
    <div class="rip-gate__box rip-gate__box--wide">
        <div class="rip-logo"><?php readfile(__DIR__ . '/assets/logo.svg'); ?></div>
        <h1>The honeypot is running</h1>
        <p>From now on this website looks like an ordinary one. Your panel is at this address, save it now:</p>
        <p class="rip-pre rip-mono rip-break"><?= Html::e($admin_path) ?></p>
        <?php if ($proxy !== null): ?>
            <div class="rip-note rip-note--warn"><?= Html::icon('warn') ?><p>One step is missing before attackers are reported. Open <code>config/config.php</code> and
                <?php if ($proxy === ProxyCheck::CLOUDFLARE): ?>copy the list <code>trusted_proxies</code> from <code>config/config.example.php</code>: this website runs behind Cloudflare.
                <?php else: ?>add <code>'<?= Html::e($proxy) ?>'</code> to the list <code>trusted_proxies</code>. This is the address of your proxy.<?php endif; ?></p></div>
        <?php endif; ?>
        <ul class="rip-list rip-step">
            <li>Add your own address to the whitelist before you test, or you report yourself.</li>
            <li>Reports are sent after page views. On busy sites, use a cron job: the dashboard shows the command.</li>
        </ul>
        <div class="rip-actions"><a class="rip-btn rip-btn--primary" href="<?= Html::e($admin_path) ?>">Open the panel</a></div>
    </div>
    <?php require __DIR__ . '/badges.php'; ?>
</main>
</body>
</html>
