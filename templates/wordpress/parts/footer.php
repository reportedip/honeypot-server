<?php

/**
 * Site footer and closing scripts.
 *
 * Variables in: everything from setup.php, $entry
 */

$footerColumns = [
    [['title' => 'Blog', 'url' => '/'], ...$menuPages],
    array_filter([
        ['title' => $t('Contact', 'Kontakt'), 'url' => '/contact/'],
        $privacyPage,
        ['title' => 'RSS', 'url' => '/feed/'],
    ]),
];
?>
<footer class="wp-block-template-part">
<div class="wp-block-group has-global-padding is-layout-constrained wp-block-group-is-layout-constrained" style="padding-top:var(--wp--preset--spacing--60);padding-bottom:var(--wp--preset--spacing--50)">
	<div class="wp-block-group alignwide is-layout-flow wp-block-group-is-layout-flow">
		<div class="wp-block-group alignfull is-content-justification-space-between is-layout-flex wp-container-core-group-is-layout-cf54d0a6 wp-block-group-is-layout-flex">
			<p class="wp-block-site-title has-x-large-font-size"><a href="<?php echo $base; ?>/" target="_self" rel="home"><?php echo $siteName; ?></a></p>
			<div class="wp-block-group is-content-justification-space-between is-layout-flex wp-container-core-group-is-layout-bf19e0b3 wp-block-group-is-layout-flex">
<?php foreach ($footerColumns as $index => $items): ?>
				<nav class="is-vertical wp-block-navigation is-layout-flex wp-block-navigation-is-layout-flex" aria-label="<?php echo $t('Footer', 'Fußzeile'), ' ', $index + 1; ?>"><ul class="wp-block-navigation__container is-vertical wp-block-navigation"><?php foreach ($items as $item): ?><li class="wp-block-navigation-item wp-block-navigation-link"><a class="wp-block-navigation-item__content" href="<?php echo $e($url($item)); ?>"><span class="wp-block-navigation-item__label"><?php echo $e($item['title']); ?></span></a></li><?php endforeach; ?></ul></nav>
<?php endforeach; ?>
			</div>
		</div>
		<div style="height:var(--wp--preset--spacing--70)" aria-hidden="true" class="wp-block-spacer"></div>
		<div class="wp-block-group alignfull is-content-justification-space-between is-layout-flex wp-container-core-group-is-layout-2ab8c7fb wp-block-group-is-layout-flex">
			<p class="has-small-font-size wp-block-paragraph"><?php echo $siteTagline; ?></p>
			<p class="has-small-font-size wp-block-paragraph"><?php echo $t('Designed with', 'Gestaltet mit'); ?> <a href="https://wordpress.org" rel="nofollow">WordPress</a></p>
		</div>
	</div>
</div>
</footer>
</div>
<script type="speculationrules">
{"prefetch":[{"source":"document","where":{"and":[{"href_matches":"/*"},{"not":{"href_matches":["/wp-*.php","/wp-admin/*","/wp-content/uploads/*","/wp-content/*","/wp-content/plugins/*","/wp-content/themes/twentytwentyfive/*","/*\\?(.+)"]}},{"not":{"selector_matches":"a[rel~=\"nofollow\"]"}},{"not":{"selector_matches":".no-prefetch, .no-prefetch a"}}]},"eagerness":"conservative"}]}
</script>
<script fetchpriority="low" id="@wordpress/block-library/navigation/view-js-module" src="<?php echo $base; ?>/wp-includes/js/dist/script-modules/block-library/navigation/view.min.js?ver=<?php echo $hash('navigation'); ?>" type="module"></script>
<?php if ($entry !== null && $entry['content_type'] !== 'page'): ?>
<script async data-wp-strategy="async" fetchpriority="low" id="comment-reply-js" src="<?php echo $base; ?>/wp-includes/js/comment-reply.min.js?ver=<?php echo $version; ?>"></script>
<?php endif; ?>
<script id="wp-emoji-settings" type="application/json">
{"baseUrl":"","ext":".png","svgUrl":"","svgExt":".svg","source":{"concatemoji":"<?php echo $base; ?>/wp-includes/js/wp-emoji-release.min.js?ver=<?php echo $version; ?>"}}
</script>
<script type="module">
window._wpemojiSettings=JSON.parse(document.querySelector("script#wp-emoji-settings").text);
</script>
</body>
</html>
