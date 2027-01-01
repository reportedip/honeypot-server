<?php
/**
 * First page of the installer. It is public, so it does not say what is being
 * installed: no logo, no product name, no trust badges.
 *
 * Variables: $error, $blocked, $nonce
 */

use ReportedIp\Honeypot\Admin\Html;

$page_title = 'Setup';
$neutral = true;
require __DIR__ . '/head.php';
?>
<body>
<main class="rip-gate">
    <div class="rip-gate__box">
        <h1>Setup</h1>
        <?php if ($error !== ''): ?>
            <div class="rip-note rip-note--error" role="alert"><?= Html::icon('error') ?><p id="token-error"><?= Html::e($error) ?></p></div>
        <?php endif; ?>
        <?php if (!$blocked): ?>
            <p>Open the file <code>data/setup-token.txt</code> on your server and enter its content here.</p>
            <form class="rip-form" method="post">
                <div class="rip-field"><label for="setup_token">Setup token</label>
                    <input class="rip-input rip-input--code" id="setup_token" name="setup_token" required autofocus autocomplete="off" spellcheck="false"<?= $error !== '' ? ' aria-invalid="true" aria-describedby="token-error"' : '' ?>></div>
                <button type="submit" class="rip-btn rip-btn--primary">Continue</button>
            </form>
        <?php endif; ?>
    </div>
</main>
</body>
</html>
