<?php

/**
 * WordPress "page not found".
 *
 * Variables: see parts/setup.php
 */

require __DIR__ . '/parts/setup.php';

$entry = null;
$pageTitle = $t('Page not found', 'Seite nicht gefunden') . ' &#8211; ' . $siteName;
$bodyClass = 'error404';

require __DIR__ . '/parts/header.php';
?>
<main id="wp--skip-link--target" class="wp-block-group is-layout-flow wp-block-group-is-layout-flow" style="padding:var(--wp--preset--spacing--80) var(--wp--preset--spacing--50)">
	<div class="wp-block-group has-global-padding is-layout-constrained wp-block-group-is-layout-constrained" style="padding-right:0;padding-left:0">
		<h1 class="wp-block-heading"><?php echo $t('Page not found', 'Seite nicht gefunden'); ?></h1>
		<p class="wp-block-paragraph"><?php echo $t('The page you are looking for doesn&#039;t exist, or it has been moved. Please try searching using the form below.', 'Die gesuchte Seite existiert nicht oder wurde verschoben. Bitte versuche es mit dem folgenden Suchformular.'); ?></p>
		<?php echo $searchForm(); ?>

	</div>
</main>
<?php require __DIR__ . '/parts/footer.php'; ?>
