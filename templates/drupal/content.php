<?php

/**
 * Drupal article or basic page.
 *
 * Variables: see parts/setup.php, plus $post
 */

require __DIR__ . '/parts/setup.php';

$id = (int) $post['id'];
$isPage = $post['content_type'] === 'page';
$type = $isPage ? 'page' : 'article';
$pageTitle = '<span>' . $e($post['title']) . '</span>';
$headTitle = $e($post['title']);
$currentPath = 'node/' . $id;
$bodyClass = 'path-node page-node-type-' . $type;
$canonical = $base . '/node/' . $id;

require __DIR__ . '/parts/header.php';
?>
<article data-history-node-id="<?php echo $id; ?>" class="node node--type-<?php echo $type; ?> grid-full <?php echo $isPage ? '' : 'node--promoted '; ?>node--view-mode-full">
<?php if (!$isPage): ?>
  <header class="layout--content-narrow"><div class="node__meta"><span><?php echo $t('By', 'Von'); ?> <span class="node__author"><span><?php echo $e($post['author']); ?></span></span>, <?php echo $date($post['published_date']); ?></span></div></header>
<?php endif; ?>
  <div class="node__content layout--content-narrow">
    <div class="text-content clearfix field field--name-body field--type-text-with-summary field--label-hidden field__item"><?php echo $post['content']; ?></div>
<?php if (!$isPage): ?>
    <ul class="links inline"><li><a href="/user/login?destination=/node/<?php echo $id; ?>%23comment-form"><?php echo $t('Log in', 'Anmelden'); ?></a> <?php echo $t('to post comments', 'um Kommentare zu schreiben'); ?></li></ul>
<?php endif; ?>
  </div>
</article>
<?php require __DIR__ . '/parts/footer.php'; ?>
