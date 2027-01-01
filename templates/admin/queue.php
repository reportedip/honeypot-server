<?php
/**
 * How reports leave this server, and how to run the queue by cron.
 *
 * Variables: $reporting, $system, $admin_path
 */

use ReportedIp\Honeypot\Admin\Html;
use ReportedIp\Honeypot\Profile\CmsProfile;

$root = dirname(__DIR__, 2);
?>
<section class="rip-box">
    <div class="rip-box__head">
        <h2>Operation</h2>
        <span class="rip-box__note"><?= $reporting['mode'] === 'web' ? 'Web mode: reports are sent after page views' : 'Cron mode: reports are sent by a cron job' ?></span>
    </div>
    <div class="rip-box__body">
        <dl class="rip-figures rip-figures--text">
            <div><dt>Last queue run</dt><dd><?= $reporting['last_run'] !== null ? Html::ago($reporting['last_run']) : 'not yet' ?></dd></div>
            <div><dt>Emulated system</dt><dd><?= Html::e(CmsProfile::displayName($system['cms_profile'])) ?></dd></div>
            <div><dt>Log entries</dt><dd><?= number_format($system['log_entries']) ?></dd></div>
            <div><dt>Database</dt><dd><?= $system['db_size'] ?></dd></div>
            <div><dt>Retention</dt><dd><?= Html::count((int) $retention_days, 'day') ?></dd></div>
            <div><dt>PHP</dt><dd><?= Html::e($system['php']) ?></dd></div>
        </dl>
    </div>
    <?php if ($reporting['history'] !== []): ?>
        <details class="rip-more">
            <summary><?= count($reporting['history']) === 1 ? 'Last queue run' : 'Last ' . count($reporting['history']) . ' queue runs' ?></summary>
            <div class="rip-scroll" role="region" aria-label="Queue runs" tabindex="0">
                <table class="rip-table">
                    <thead><tr><th scope="col">Time (server)</th><th scope="col" class="rip-num">Sent</th><th scope="col" class="rip-num">Failed</th></tr></thead>
                    <tbody>
                    <?php foreach ($reporting['history'] as $run): ?>
                        <tr><th scope="row"><?= Html::e($run['time']) ?></th><td class="rip-num"><?= number_format($run['sent']) ?></td><td class="rip-num"><?= number_format($run['failed']) ?></td></tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </details>
    <?php endif; ?>
    <details class="rip-more"<?= $reporting['mode'] === 'cron' && $reporting['state'] !== 'ok' ? ' open' : '' ?>>
        <summary>Set up a cron job</summary>
        <div class="rip-box__body">
            <?php if ($reporting['mode'] === 'web'): ?>
                <p>Not needed in web mode. Use it on sites with a lot of traffic, and set <code>'queue_mode' =&gt; 'cron'</code> in <code>config/config.php</code>.</p>
            <?php endif; ?>
            <p>Linux, every five minutes, as the user of the web server:</p>
            <pre class="rip-pre" tabindex="0">*/5 * * * * cd <?= Html::e(escapeshellarg($root)) ?> &amp;&amp; php cli.php process-queue &gt; /dev/null 2&gt;&amp;1</pre>
            <p>Docker, in the project folder on the host:</p>
            <pre class="rip-pre" tabindex="0">docker compose -f docker/docker-compose.yml exec -T -u www-data honeypot php cli.php process-queue</pre>
            <p>Windows, in PowerShell:</p>
            <pre class="rip-pre" tabindex="0">$action = New-ScheduledTaskAction -Execute "php" -Argument "cli.php process-queue" -WorkingDirectory "<?= Html::e(str_replace('/', '\\', $root)) ?>"
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 5)
Register-ScheduledTask -TaskName "HoneypotQueue" -Action $action -Trigger $trigger</pre>
            <p>Further commands: <code>php cli.php stats</code> shows the numbers, <code>php cli.php test-api</code> checks the connection, <code>php cli.php cleanup --days=90</code> deletes old entries.</p>
        </div>
    </details>
</section>
