<?php
/**
 * Write posts with AI. panel.js sends one request per post.
 *
 * Variables: $cms_profile, $configured, $language
 */

use ReportedIp\Honeypot\Admin\Html;
use ReportedIp\Honeypot\Profile\CmsProfile;

$page_title = 'Write posts with AI';
$active_tab = 'content';

ob_start();
?>
<a class="rip-back" href="<?= Html::e($admin_path) ?>/content">Back to the posts</a>

<?php if (!$configured): ?>
<div class="rip-box">
    <div class="rip-box__head"><h2>An OpenAI key is needed</h2></div>
    <?= Html::empty('No key is configured', 'Set openai_api_key in config/config.php, then reload this page. The honeypot works without it: a new installation comes with sample posts.') ?>
</div>
<?php else: ?>
<div class="rip-box">
    <div class="rip-box__head"><h2>What should the posts be about?</h2></div>
    <div class="rip-box__body">
        <noscript><p>Writing posts needs JavaScript. Please allow it for this page.</p></noscript>
        <form class="rip-form" id="gen-form" data-base="<?= Html::e($admin_path) ?>" method="post">
            <?= Html::token($csrf_token) ?>
            <div class="rip-field"><label for="g-niche">Topic</label>
                <input class="rip-input" id="g-niche" name="niche" placeholder="web development"></div>
            <div class="rip-row">
                <div class="rip-field"><label for="g-count">Number of posts (1 to 10)</label><input class="rip-input" type="number" id="g-count" name="count" value="3" min="1" max="10" required></div>
                <div class="rip-field"><label for="g-language">Language</label><select class="rip-input" id="g-language" name="language"><?= Html::options(['en' => 'English', 'de' => 'German'], $language) ?></select></div>
            </div>
            <div class="rip-field"><label for="g-style">Style (optional)</label>
                <textarea class="rip-input" id="g-style" name="style" rows="2" aria-describedby="g-style-hint"></textarea>
                <p class="rip-field__hint" id="g-style-hint">For example: short sentences, practical tips</p></div>
            <p class="rip-box__note">The topic and style are sent to the AI service set in your configuration. The posts are written for a <?= Html::e(CmsProfile::displayName($cms_profile)) ?> site.</p>
            <div class="rip-actions"><button type="submit" class="rip-btn rip-btn--primary">Write posts</button></div>
        </form>
        <div id="gen-progress" tabindex="-1" hidden>
            <p id="gen-state" role="status"></p>
            <progress class="rip-progress" id="gen-bar" value="0" max="1" aria-labelledby="gen-state"></progress>
            <ul class="rip-list" id="gen-log"></ul>
        </div>
    </div>
</div>

<form class="rip-box" id="gen-results" method="post" action="<?= Html::e($admin_path) ?>/content/save" hidden>
    <?= Html::token($csrf_token) ?>
    <div class="rip-box__head"><h2>Choose the posts to publish</h2></div>
    <div class="rip-box__body"><ul class="rip-list" id="gen-items"></ul></div>
    <div class="rip-box__body"><div class="rip-actions">
        <button type="submit" class="rip-btn rip-btn--primary">Publish selected posts</button>
        <a class="rip-btn" href="<?= Html::e($admin_path) ?>/content/generate">Start again</a>
    </div></div>
</form>
<template id="gen-item">
    <li><label class="rip-check"><input type="checkbox" name="save_indices[]" checked>
        <span><strong data-title></strong><span class="rip-sub" data-meta></span><span class="rip-sub" data-excerpt></span></span></label></li>
</template>
<?php endif; ?>
<?php
$content = ob_get_clean();
require __DIR__ . '/layout.php';
