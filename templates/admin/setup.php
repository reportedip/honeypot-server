<?php
/**
 * Installer form, shown after the setup token was accepted.
 *
 * Variables: $errors (field => message), $values, $requirements (name => met), $proxy (address missing in trusted_proxies or null), $min_password, $nonce, $retention_days
 */

use ReportedIp\Honeypot\Admin\Html;
use ReportedIp\Honeypot\Admin\ProxyCheck;

$page_title = 'Install | reportedIP Honeypot';
$ready = !in_array(false, $requirements, true);

/** One text field with its hint and error message. */
$field = static function (string $name, string $label, string $hint = '', string $attributes = '') use ($errors, $values): void {
    $described = trim(($hint !== '' ? $name . '-hint ' : '') . (isset($errors[$name]) ? $name . '-error' : ''));
    ?>
    <div class="rip-field">
        <label for="<?= $name ?>"><?= Html::e($label) ?></label>
        <input class="rip-input" id="<?= $name ?>" name="<?= $name ?>"<?= str_contains($attributes, 'type="password"') ? '' : ' value="' . Html::e($values[$name] ?? '') . '"' ?> <?= $attributes ?><?= $described !== '' ? ' aria-describedby="' . $described . '"' : '' ?><?= isset($errors[$name]) ? ' aria-invalid="true"' : '' ?>>
        <?php if (isset($errors[$name])): ?><p class="rip-field__error" id="<?= $name ?>-error"><?= Html::e($errors[$name]) ?></p><?php endif; ?>
        <?php if ($hint !== ''): ?><p class="rip-field__hint" id="<?= $name ?>-hint"><?= Html::e($hint) ?></p><?php endif; ?>
    </div>
    <?php
};
require __DIR__ . '/head.php';
?>
<body>
<main class="rip-gate">
    <div class="rip-gate__box rip-gate__box--wide">
        <div class="rip-logo"><?php readfile(__DIR__ . '/assets/logo.svg'); ?></div>
        <h1>Install the honeypot</h1>
        <p>Four short steps. You can change every setting later in <code>config/config.php</code>.</p>

        <?php if ($errors !== []): ?>
            <div class="rip-note rip-note--error" role="alert"><?= Html::icon('error') ?><div>
                <p>Nothing was installed yet. Please check:</p>
                <ul>
                    <?php foreach ($errors as $name => $error): ?>
                        <li><?php if ($name === 'install'): ?><?= Html::e($error) ?><?php else: ?><a href="#<?= $name ?>"><?= Html::e($error) ?></a><?php endif; ?></li>
                    <?php endforeach; ?>
                </ul>
                <p>Please enter the password<?= trim($values['openai_key'] ?? '') !== '' ? ' and the OpenAI key' : '' ?> again.</p>
            </div></div>
        <?php endif; ?>

        <form class="rip-form" method="post">
            <input type="hidden" name="setup_token" value="<?= Html::e($values['setup_token'] ?? '') ?>">

            <section class="rip-step">
                <h2 class="rip-step__title"><span class="rip-step__no">1</span>This server</h2>
                <table class="rip-table">
                    <caption class="rip-sr">Requirements</caption>
                    <thead><tr><th scope="col">Requirement</th><th scope="col">Result</th></tr></thead>
                    <tbody>
                    <?php foreach ($requirements as $name => $met): ?>
                        <tr><td><?= Html::e($name) ?></td><td><?= $met ? Html::badge('Met', 'ok') : Html::badge('Missing', 'danger') ?></td></tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </section>

            <section class="rip-step">
                <h2 class="rip-step__title"><span class="rip-step__no">2</span>Reporting</h2>
                <p>Attacks are reported to the reportedIP community. The key is free, write to <a href="mailto:1@reportedip.com">1@reportedip.com</a>.</p>
                <?php $field('api_key', 'Community Access Key', '64 characters', 'required autocomplete="off" spellcheck="false"'); ?>
                <?php if ($proxy !== null): ?>
                    <div class="rip-note rip-note--warn"><?= Html::icon('warn') ?><p>This page was requested through a proxy with the address <code><?= Html::e($proxy) ?></code>. If it is yours, enter this address below. Otherwise every visitor has the address of the proxy, and no attacker is reported.</p></div>
                <?php endif; ?>
                <?php $field('trusted_proxies', 'Your own reverse proxy (optional)', 'IP address of a proxy in front of this website. Cloudflare is recognised without an entry. The proxy must set X-Real-IP and X-Forwarded-For itself, in nginx with: ' . ProxyCheck::NGINX_HEADER, 'autocomplete="off" spellcheck="false"'); ?>
            </section>

            <section class="rip-step">
                <h2 class="rip-step__title"><span class="rip-step__no">3</span>Website and panel</h2>
                <div class="rip-row">
                    <div class="rip-field"><label for="cms_profile">Emulated system</label>
                        <select class="rip-input" id="cms_profile" name="cms_profile"><?= Html::options(['wordpress' => 'WordPress', 'drupal' => 'Drupal', 'joomla' => 'Joomla'], $values['cms_profile'] ?? 'wordpress') ?></select></div>
                    <div class="rip-field"><label for="content_language">Language of the website</label>
                        <select class="rip-input" id="content_language" name="content_language"><?= Html::options(['en' => 'English', 'de' => 'German'], $values['content_language'] ?? 'en') ?></select></div>
                </div>
                <?php $field('admin_path', 'Address of this panel', 'Write it down. Nothing on the website links to it.', 'required autocomplete="off" spellcheck="false"'); ?>
                <?php $field('admin_password', 'Panel password', 'At least ' . $min_password . ' characters', 'type="password" required minlength="' . $min_password . '" autocomplete="new-password"'); ?>
            </section>

            <section class="rip-step">
                <h2 class="rip-step__title"><span class="rip-step__no">4</span>AI content (optional)</h2>
                <p>With an OpenAI key, the panel can write posts for the emulated website. The honeypot works without it: a new installation comes with sample posts.</p>
                <?php $field('openai_key', 'OpenAI key', '', 'type="password" autocomplete="off"'); ?>
                <div class="rip-row">
                    <?php $field('openai_base_url', 'Service address', 'Change it only for a compatible service', 'inputmode="url" spellcheck="false"'); ?>
                    <?php $field('openai_model', 'Model', '', 'spellcheck="false"'); ?>
                </div>
            </section>

            <?php if ($ready): ?>
                <button type="submit" class="rip-btn rip-btn--primary">Install</button>
            <?php else: ?>
                <div class="rip-note rip-note--error"><?= Html::icon('error') ?><p>Add what is missing in step 1, then reload this page.</p></div>
            <?php endif; ?>
        </form>
    </div>
    <?php require __DIR__ . '/badges.php'; ?>
</main>
<script nonce="<?= Html::e($nonce) ?>">
document.querySelector('form').addEventListener('submit', function (event) { event.target.querySelector('[type=submit]').disabled = true; });
</script>
</body>
</html>
