<?php
/**
 * Frame of every panel page: navigation, heading, messages, trust badges.
 *
 * Variables: $page_title, $active_tab, $content, $head_actions (optional markup next to the heading)
 *            and everything Panel::render() provides.
 */

use ReportedIp\Honeypot\Admin\Html;
use ReportedIp\Honeypot\Core\Version;

$heading = $page_title;
$page_title .= ' | reportedIP Honeypot';
$navigation = [
    '' => ['dashboard' => ['/', 'Dashboard']],
    'Detections' => [
        'logs'      => ['/logs', 'Attack logs'],
        'catalogue' => ['/vulnerabilities', 'Vulnerability catalogue'],
        'visitors'  => ['/visitors', 'Visitors'],
        'intel'     => ['/intel', 'Threat intel'],
    ],
    'Setup' => [
        'ok'       => ['/whitelist', 'Whitelist'],
        'webhooks' => ['/webhooks', 'Webhooks'],
        'content'  => ['/content', 'Content'],
        'updates'  => ['/updates', 'Updates'],
    ],
];

require __DIR__ . '/head.php';
?>
<body>
<a class="rip-skip" href="#content">Skip to content</a>
<div class="rip-shell">
    <header class="rip-side">
        <div class="rip-side__top">
            <a class="rip-logo" href="<?= Html::e($admin_path) ?>/"><?php readfile(__DIR__ . '/assets/logo.svg'); ?></a>
            <button type="button" class="rip-btn rip-btn--sm rip-menu-btn" aria-expanded="false" aria-controls="rip-nav"><?= Html::icon('menu') ?>Menu</button>
        </div>
        <nav class="rip-nav" id="rip-nav" aria-label="Panel">
            <?php foreach ($navigation as $group => $links): ?>
                <div>
                    <?php if ($group !== ''): ?><p class="rip-nav__label" id="nav-<?= strtolower($group) ?>"><?= $group ?></p><?php endif; ?>
                    <ul<?= $group !== '' ? ' aria-labelledby="nav-' . strtolower($group) . '"' : '' ?>>
                        <?php foreach ($links as $key => [$path, $label]): ?>
                            <li><a class="rip-nav__link" href="<?= Html::e($admin_path . $path) ?>"<?= $active_tab === $key ? ' aria-current="page"' : '' ?>><?= Html::icon($key) ?><?= $label ?><?php if ($key === 'updates' && $update_available): ?> <?= Html::badge('New', 'warn') ?><?php endif; ?></a></li>
                        <?php endforeach; ?>
                    </ul>
                </div>
            <?php endforeach; ?>
            <div class="rip-nav__foot">
                <form method="post" action="<?= Html::e($admin_path) ?>/logout">
                    <?= Html::token($csrf_token) ?>
                    <button type="submit" class="rip-nav__link rip-nav__logout"><?= Html::icon('logout') ?>Log out</button>
                </form>
                <p>Version <?= Html::e(Version::current()) ?></p>
            </div>
        </nav>
    </header>
    <main class="rip-main" id="content" tabindex="-1">
        <div class="rip-main__inner">
            <div class="rip-head">
                <h1><?= Html::e($heading) ?></h1>
                <?= $head_actions ?? '' ?>
            </div>
            <?php if ($message !== ''): ?>
                <div class="rip-note rip-note--<?= $message_type === 'error' ? 'error' : 'success' ?>" role="<?= $message_type === 'error' ? 'alert' : 'status' ?>">
                    <?= Html::icon($message_type === 'error' ? 'error' : 'ok') ?><p><?= Html::e($message) ?></p>
                </div>
            <?php endif; ?>
            <?= $content ?>
        </div>
        <?php require __DIR__ . '/badges.php'; ?>
    </main>
</div>
<script nonce="<?= Html::e($nonce) ?>">
<?php readfile(__DIR__ . '/assets/panel.js'); ?>
</script>
</body>
</html>
