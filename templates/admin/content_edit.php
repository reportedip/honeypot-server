<?php
/**
 * Edit one post.
 *
 * Variables: $entry
 */

use ReportedIp\Honeypot\Admin\Html;

$page_title = 'Edit post';
$active_tab = 'content';
$value = static fn (string $name): string => Html::e($entry[$name] ?? '');

ob_start();
?>
<a class="rip-back" href="<?= Html::e($admin_path) ?>/content">Back to the posts</a>
<div class="rip-box">
    <div class="rip-box__head"><h2><?= $value('title') ?: 'Untitled' ?></h2></div>
    <div class="rip-box__body">
        <form class="rip-form" method="post" action="<?= Html::e($admin_path) ?>/content/edit/<?= (int) $entry['id'] ?>">
            <?= Html::token($csrf_token) ?>
            <div class="rip-row">
                <div class="rip-field"><label for="c-title">Title</label><input class="rip-input" id="c-title" name="title" value="<?= $value('title') ?>" required></div>
                <div class="rip-field"><label for="c-slug">Address (slug)</label><input class="rip-input" id="c-slug" name="slug" value="<?= $value('slug') ?>" required aria-describedby="c-slug-hint">
                    <p class="rip-field__hint" id="c-slug-hint">Letters a to z, digits and hyphens, for example my-first-post</p></div>
            </div>
            <div class="rip-field"><label for="c-content">Text (HTML)</label><textarea class="rip-input rip-input--code" id="c-content" name="content" rows="14"><?= $value('content') ?></textarea></div>
            <div class="rip-field"><label for="c-excerpt">Excerpt</label><textarea class="rip-input" id="c-excerpt" name="excerpt" rows="3"><?= $value('excerpt') ?></textarea></div>
            <div class="rip-row">
                <div class="rip-field"><label for="c-author">Author</label><input class="rip-input" id="c-author" name="author" value="<?= $value('author') ?>"></div>
                <div class="rip-field"><label for="c-category">Category</label><input class="rip-input" id="c-category" name="category" value="<?= $value('category') ?>"></div>
            </div>
            <div class="rip-row">
                <div class="rip-field"><label for="c-status">State</label><select class="rip-input" id="c-status" name="status"><?= Html::options(['published' => 'Published', 'draft' => 'Draft'], (string) ($entry['status'] ?? '')) ?></select></div>
                <div class="rip-field"><label for="c-date">Date</label><input class="rip-input" id="c-date" name="published_date" value="<?= $value('published_date') ?>" required aria-describedby="c-date-hint">
                    <p class="rip-field__hint" id="c-date-hint">For example 2026-05-31 09:30:00</p></div>
            </div>
            <div class="rip-field"><label for="c-meta">Description for search engines</label><input class="rip-input" id="c-meta" name="meta_description" value="<?= $value('meta_description') ?>" maxlength="160"></div>
            <div class="rip-actions">
                <button type="submit" class="rip-btn rip-btn--primary">Save post</button>
                <a class="rip-btn" href="<?= Html::e($admin_path) ?>/content">Cancel</a>
            </div>
        </form>
    </div>
</div>
<?php
$content = ob_get_clean();
require __DIR__ . '/layout.php';
