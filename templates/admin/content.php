<?php
/**
 * Posts of the emulated website.
 *
 * Variables: $entries, $total, $page, $total_pages, $cms_profile
 */

use ReportedIp\Honeypot\Admin\Html;
use ReportedIp\Honeypot\Profile\CmsProfile;

$page_title = 'Content';
$active_tab = 'content';
$head_actions = '<a class="rip-btn rip-btn--primary" href="' . Html::e($admin_path) . '/content/generate">Write posts with AI</a>';

ob_start();
?>
<p class="rip-lead">The posts of the emulated <?= Html::e(CmsProfile::displayName($cms_profile)) ?> site. A site with believable content holds attackers longer.</p>

<div class="rip-box">
    <div class="rip-box__head"><h2><?= Html::count($total, 'post') ?></h2></div>
    <?php if ($entries === []): ?>
        <?= Html::empty('The website is empty', 'Without posts it looks abandoned. Write some with AI so that it seems lived in.') ?>
    <?php else: ?>
        <div class="rip-scroll" role="region" aria-label="Posts" tabindex="0">
            <table class="rip-table rip-table--stack">
                <caption class="rip-sr">Posts</caption>
                <thead><tr><th scope="col">Title</th><th scope="col">Author</th><th scope="col">State</th><th scope="col">Date</th><th scope="col">Actions</th></tr></thead>
                <tbody>
                <?php foreach ($entries as $entry): ?>
                    <?php $title = '<span class="rip-sr"> ' . Html::e($entry['title']) . '</span>'; ?>
                    <tr>
                        <th scope="row" class="rip-line rip-break"><?= Html::e($entry['title']) ?><span class="rip-sub rip-clip rip-mono"><?= Html::e($entry['slug']) ?></span></th>
                        <td><?= Html::e($entry['author']) ?></td>
                        <td><?= $entry['status'] === 'published' ? Html::badge('Published', 'ok') : Html::badge('Draft') ?></td>
                        <td class="rip-nowrap"><?= Html::e(substr((string) $entry['published_date'], 0, 10)) ?></td>
                        <td><div class="rip-actions rip-actions--row">
                            <a class="rip-btn rip-btn--sm" href="<?= Html::e($admin_path) ?>/content/edit/<?= (int) $entry['id'] ?>">Edit<?= $title ?></a>
                            <form method="post" action="<?= Html::e($admin_path) ?>/content/delete/<?= (int) $entry['id'] ?>" data-confirm="Delete the post &quot;<?= Html::e($entry['title']) ?>&quot;?"><?= Html::token($csrf_token) ?><button type="submit" class="rip-btn rip-btn--sm rip-btn--danger">Delete<?= $title ?></button></form>
                        </div></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <?= Html::pager($admin_path . '/content', [], $page, $total_pages) ?>
    <?php endif; ?>
</div>
<?php
$content = ob_get_clean();
require __DIR__ . '/layout.php';
