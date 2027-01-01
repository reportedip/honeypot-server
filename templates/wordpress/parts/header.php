<?php

/**
 * Document head and site header.
 *
 * Variables in: everything from setup.php, $pageTitle (escaped), $bodyClass,
 * $isListing, $entry (the shown post or page, or null), $extraHead
 */

$entry ??= null;
$canonical = $entry !== null ? $url($entry) : ($canonical ?? null);
?>
<!DOCTYPE html>
<html lang="<?php echo $e($language ?? 'en-US'); ?>">
<head>
	<meta charset="UTF-8" />
	<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name='robots' content='<?php echo ($noindex ?? false) ? 'noindex, follow' : 'max-image-preview:large'; ?>' />
<title><?php echo $pageTitle; ?></title>
<link rel="alternate" type="application/rss+xml" title="<?php echo $siteName; ?> &raquo; Feed" href="<?php echo $base; ?>/feed/" />
<link rel="alternate" type="application/rss+xml" title="<?php echo $siteName; ?> &raquo; <?php echo $t('Comments Feed', 'Kommentar-Feed'); ?>" href="<?php echo $base; ?>/comments/feed/" />
<?php if ($entry !== null): ?>
<link rel="alternate" title="oEmbed (JSON)" type="application/json+oembed" href="<?php echo $base; ?>/wp-json/oembed/1.0/embed?url=<?php echo rawurlencode($canonical); ?>" />
<link rel="alternate" title="oEmbed (XML)" type="text/xml+oembed" href="<?php echo $base; ?>/wp-json/oembed/1.0/embed?url=<?php echo rawurlencode($canonical); ?>&#038;format=xml" />
<?php endif; ?>
<?php require __DIR__ . '/styles.php'; ?>
<?php echo $extraHead ?? ''; ?>
<link rel="https://api.w.org/" href="<?php echo $base; ?>/wp-json/" /><?php if ($entry !== null): ?><link rel="alternate" title="JSON" type="application/json" href="<?php echo $base; ?>/wp-json/wp/v2/<?php echo $entry['content_type'] === 'page' ? 'pages' : 'posts'; ?>/<?php echo (int) $entry['id']; ?>" /><?php endif; ?><link rel="EditURI" type="application/rsd+xml" title="RSD" href="<?php echo $base; ?>/xmlrpc.php?rsd" />
<meta name="generator" content="WordPress <?php echo $version; ?>" />
<?php if ($canonical !== null): ?>
<link rel="canonical" href="<?php echo $e($canonical); ?>" />
<?php endif; ?>
<?php if ($entry !== null): ?>
<link rel='shortlink' href='<?php echo $base; ?>/?p=<?php echo (int) $entry['id']; ?>' />
<?php endif; ?>
<script id="wp-importmap" type="importmap">
{"imports":{"@wordpress/interactivity":"<?php echo $base; ?>/wp-includes/js/dist/script-modules/interactivity/index.min.js?ver=<?php echo $hash('interactivity'); ?>"}}
</script>
<link rel="modulepreload" href="<?php echo $base; ?>/wp-includes/js/dist/script-modules/interactivity/index.min.js?ver=<?php echo $hash('interactivity'); ?>" id="@wordpress/interactivity-js-modulepreload" fetchpriority="low">
</head>
<body class="<?php echo $bodyClass; ?> wp-embed-responsive wp-theme-twentytwentyfive">
<a class="skip-link screen-reader-text" id="wp-skip-link" href="#wp--skip-link--target"><?php echo $t('Skip to content', 'Zum Inhalt springen'); ?></a><div class="wp-site-blocks"><header class="wp-block-template-part">
<div class="wp-block-group alignfull is-layout-flow wp-block-group-is-layout-flow">
	<div class="wp-block-group has-global-padding is-layout-constrained wp-block-group-is-layout-constrained">
		<div class="wp-block-group alignwide is-content-justification-space-between is-nowrap is-layout-flex wp-block-group-is-layout-flex" style="padding-top:var(--wp--preset--spacing--30);padding-bottom:var(--wp--preset--spacing--30)">
			<p class="wp-block-site-title"><a href="<?php echo $base; ?>/" target="_self" rel="home"><?php echo $siteName; ?></a></p>
			<div class="wp-block-group is-content-justification-right is-nowrap is-layout-flex wp-block-group-is-layout-flex">
				<nav class="is-responsive items-justified-right wp-block-navigation is-content-justification-right is-layout-flex wp-block-navigation-is-layout-flex" aria-label="<?php echo $t('Navigation', 'Navigation'); ?>"><button type="button" aria-haspopup="dialog" aria-label="<?php echo $t('Open menu', 'Menü öffnen'); ?>" class="wp-block-navigation__responsive-container-open" popovertarget="modal-1"><svg width="24" height="24" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M4 7.5h16v1.5H4z"></path><path d="M4 15h16v1.5H4z"></path></svg></button>
				<div class="wp-block-navigation__responsive-container has-text-color has-contrast-color has-background has-base-background-color" id="modal-1" popover>
					<button type="button" aria-label="<?php echo $t('Close menu', 'Menü schließen'); ?>" class="wp-block-navigation__responsive-container-close" popovertarget="modal-1" popovertargetaction="hide"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="24" height="24" aria-hidden="true" focusable="false"><path d="m13 12 6.5-6.5-1-1L12 11 5.500 4.500l-1 1L11 12l-6.500 6.500 1 1L12 13l6.500 6.500 1-1z"></path></svg></button>
					<div class="wp-block-navigation__responsive-container-content" id="modal-1-content">
						<ul class="wp-block-page-list"><?php
                        foreach ([...$menuPages, ['title' => $t('Contact', 'Kontakt'), 'url' => '/contact/', 'id' => 0]] as $item) {
                            $isCurrent = $item['id'] === 0 ? !empty($is_contact_page) : $entry !== null && $entry['id'] === $item['id'];
                            echo '<li class="wp-block-pages-list__item', $isCurrent ? ' current-menu-item' : '', ' wp-block-navigation-item"><a class="wp-block-pages-list__item__link wp-block-navigation-item__content" href="', $e($url($item)), '"', $isCurrent ? ' aria-current="page"' : '', '>', $e($item['title']), '</a></li>';
                        }
?></ul>
					</div>
				</div></nav>
			</div>
		</div>
	</div>
</div>
</header>
