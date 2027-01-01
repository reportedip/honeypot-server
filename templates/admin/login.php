<?php
/**
 * Login page.
 *
 * Variables: $error, $locked and everything Panel::render() provides.
 */

use ReportedIp\Honeypot\Admin\Html;

$page_title = 'Log in | reportedIP Honeypot';
require __DIR__ . '/head.php';
?>
<body>
<main class="rip-gate">
    <div class="rip-gate__box">
        <div class="rip-logo"><?php readfile(__DIR__ . '/assets/logo.svg'); ?></div>
        <h1>Log in</h1>
        <p>Use the password you chose during the installation.</p>
        <?php if ($error !== ''): ?>
            <div class="rip-note rip-note--error" role="alert"><?= Html::icon('error') ?><p id="login-error"><?= Html::e($error) ?></p></div>
        <?php endif; ?>
        <form class="rip-form" method="post" action="<?= Html::e($admin_path) ?>/login">
            <?= Html::token($csrf_token) ?>
            <div class="rip-field">
                <label for="password">Password</label>
                <input class="rip-input" type="password" id="password" name="password" autocomplete="current-password" required autofocus<?= $error !== '' ? ' aria-invalid="true" aria-describedby="login-error"' : '' ?>>
            </div>
            <button type="submit" class="rip-btn rip-btn--primary">Log in</button>
        </form>
    </div>
    <?php require __DIR__ . '/badges.php'; ?>
</main>
</body>
</html>
