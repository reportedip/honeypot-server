<?php

/**
 * Joomla single article.
 *
 * Variables: see parts/setup.php, plus $post
 */

require __DIR__ . '/parts/setup.php';

$isPage = $post['content_type'] === 'page';
$pageTitle = $e($post['title']);
$description = $e($post['excerpt'] ?? '');
$currentUrl = '/blog/' . $post['slug'];
$bodyClass = 'com_content wrapper-static view-article no-layout no-task itemid-101 has-sidebar-right';
foreach ($entries as $item) {
    if ((int) $item['id'] === (int) $post['id']) {
        $currentUrl = $item['url'];
    }
}

// Posts are listed newest first, the previous link leads to the newer one.
$position = array_search((int) $post['id'], array_map(static fn (array $item): int => (int) $item['id'], $posts), true);
$previous = $position === false ? null : ($posts[$position - 1] ?? null);
$next = $position === false ? null : ($posts[$position + 1] ?? null);

require __DIR__ . '/parts/header.php';
?>
<div class="com-content-article item-page">
	<meta itemprop="inLanguage" content="<?php echo $e($language ?? 'en-GB'); ?>">
	<div class="page-header"><h1><?php echo $pageTitle; ?></h1></div>
<?php if (!$isPage): ?>
	<?php echo $articleInfo($post); ?>

<?php endif; ?>
	<div class="com-content-article__body"><?php echo $post['content']; ?></div>
<?php if ($previous !== null || $next !== null): ?>
	<nav class="pagenavigation" aria-label="<?php echo $t('Page Navigation', 'Seitennavigation'); ?>"><span class="pagination ms-0">
<?php if ($previous !== null): ?>
		<a class="btn btn-sm btn-secondary previous" href="<?php echo $e($previous['url']); ?>" rel="prev"><span class="visually-hidden"><?php echo $t('Previous article: ', 'Vorheriger Beitrag: '), $e($previous['title']); ?></span><span aria-hidden="true"><?php echo $t('Prev', 'Zurück'); ?></span></a>
<?php endif; ?>
<?php if ($next !== null): ?>
		<a class="btn btn-sm btn-secondary next" href="<?php echo $e($next['url']); ?>" rel="next"><span class="visually-hidden"><?php echo $t('Next article: ', 'Nächster Beitrag: '), $e($next['title']); ?></span><span aria-hidden="true"><?php echo $t('Next', 'Weiter'); ?></span> <span class="icon-chevron-right" aria-hidden="true"></span></a>
<?php endif; ?>
	</span></nav>
<?php endif; ?>
</div>
<?php require __DIR__ . '/parts/footer.php'; ?>
