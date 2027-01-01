<?php

/**
 * Document head, site header and the start of the main column (Cassiopeia).
 *
 * Variables in: everything from setup.php, $pageTitle (escaped), $bodyClass,
 * $isFront, $isError, $currentUrl, $notice (alert HTML), $description
 */

$isFront ??= false;
$isError ??= false;
$currentUrl ??= '';
$menuItems = [['title' => $t('Home', 'Startseite'), 'url' => '/index.php'], ...$pages, ['title' => $t('Contact', 'Kontakt'), 'url' => '/contact']];
if ($isFront) {
    $currentUrl = '/index.php';
}
?>
<!DOCTYPE html>
<html lang="<?php echo $lang; ?>" dir="ltr">
<head>
	<meta charset="utf-8">
	<meta name="viewport" content="width=device-width, initial-scale=1">
<?php if (!empty($description)): ?>
	<meta name="description" content="<?php echo $description; ?>">
<?php endif; ?>
	<meta name="generator" content="Joomla! - Open Source Content Management">
	<title><?php echo $pageTitle; ?></title>
	<link href="/media/system/images/joomla-favicon.svg" rel="icon" type="image/svg+xml">
	<link href="/media/system/images/favicon.ico" rel="alternate icon" type="image/vnd.microsoft.icon">
<?php if ($isFront): ?>
	<link href="/index.php?format=feed&amp;type=rss" rel="alternate" type="application/rss+xml" title="<?php echo $pageTitle; ?>">
<?php endif; ?>
	<style>:root {
		--hue: 214;
		--template-bg-light: #f0f4fb;
		--template-text-dark: #495057;
		--template-text-light: #ffffff;
		--template-link-color: var(--link-color);
		--template-special-color: #001B4C;
	}</style>
	<style>
:root{--cassiopeia-color-primary:#112855;--cassiopeia-color-link:#224faa;--cassiopeia-color-hover:#424077}*,*::before,*::after{box-sizing:border-box}body{background:#fff;color:#22262a;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;font-size:1rem;line-height:1.5;margin:0}a{color:var(--cassiopeia-color-link)}a:hover{color:var(--cassiopeia-color-hover)}:focus-visible{outline:3px solid #6aa3ff;outline-offset:2px}h1,h2,h3{font-weight:700;line-height:1.2;margin:0 0 .5rem}h1{font-size:calc(1.375rem + 1.5vw)}h2{font-size:calc(1.325rem + .9vw)}h3{font-size:calc(1.3rem + .6vw)}p,ul,ol,dl{margin:0 0 1rem}.list-unstyled{list-style:none;padding:0}.visually-hidden,.visually-hidden-focusable:not(:focus){clip-path:inset(50%);height:1px;overflow:hidden;position:absolute!important;white-space:nowrap;width:1px}.text-muted{color:#5f666d}hr{border:0;border-top:1px solid #c8cbce;margin:1rem 0}
.container-header{background-color:var(--cassiopeia-color-primary);background-image:linear-gradient(135deg,var(--cassiopeia-color-primary) 0%,var(--cassiopeia-color-hover) 100%);box-shadow:inset 0 -5px 5px rgba(0,0,0,.05)}.container-header .grid-child{margin:0 auto;max-width:1320px;padding:1rem .75rem 0}.container-header a{color:#fff}.brand-logo{display:inline-block;font-size:2rem;font-weight:700;letter-spacing:.01em;line-height:1.2;text-decoration:none}.container-nav{align-items:center;display:flex;flex-wrap:wrap;gap:1rem;justify-content:space-between;padding-bottom:1rem!important}.navbar-toggler{align-items:center;background:transparent;border:1px solid rgba(255,255,255,.5);border-radius:.25rem;color:#fff;cursor:pointer;display:inline-flex;font-size:1.25rem;min-height:44px;padding:.25rem .75rem}.navbar-collapse{background:var(--cassiopeia-color-primary);border:0;color:#fff;height:100%;inset:0 0 0 auto;margin:0;max-height:none;max-width:22rem;padding:1rem;width:85%}.navbar-collapse::backdrop{background:rgba(0,0,0,.5)}.mod-menu{display:flex;flex-direction:column;gap:.25rem;list-style:none;margin:0;padding:0}.mod-menu a{display:inline-block;padding:.5rem 0;position:relative;text-decoration:none}.mod-menu a:hover::after,.mod-menu .active>a::after{background:currentColor;bottom:.25rem;content:"";height:2px;left:0;opacity:.5;position:absolute;width:100%}.container-search{margin-left:auto}.container-search .form-control{width:min(16rem,52vw)}
.site-grid{display:grid;gap:0 1rem;margin:1rem auto 0;max-width:1320px;padding:0 .75rem}.breadcrumb{background:#f6f6f6;display:flex;flex-wrap:wrap;list-style:none;margin-bottom:1rem;padding:.5rem 1rem}.breadcrumb-item+.breadcrumb-item::before{color:#5f666d;content:"/";padding:0 .5rem}.mod-breadcrumbs__here{margin-right:.5rem}.blog-item{margin-bottom:2rem}.article-info{margin-bottom:1rem}.article-info-term{font-weight:700}.container-sidebar-right{margin-top:1rem}.article-info dd{margin:.25rem 0 .5rem}.article-info .icon-fw{margin-right:.15rem}.card{border:1px solid #dfe3e7;border-radius:.25rem;margin-bottom:1rem}.card-header{background:#f6f6f6;border-bottom:1px solid #dfe3e7;margin:0;padding:.5rem 1rem}.card-body{padding:1rem}
.form-group,.control-group{margin-bottom:1rem}.control-label{margin-bottom:.25rem}.input-group{display:flex}.form-control{appearance:none;background:#fff;border:1px solid #7f8a96;border-radius:.25rem;color:inherit;font:inherit;min-height:44px;padding:.6rem 1rem;width:100%}.input-group .form-control{border-radius:.25rem 0 0 .25rem;min-width:0}.input-group-text{align-items:center;background:#f9fafb;border:1px solid #7f8a96;border-left:0;border-radius:0 .25rem .25rem 0;display:flex;padding:0 1rem}.input-group .btn{border-radius:0 .25rem .25rem 0}.btn{border:1px solid transparent;border-radius:.25rem;cursor:pointer;display:inline-block;font:inherit;min-height:44px;padding:.6rem 1rem;text-decoration:none}.btn-primary{background:var(--cassiopeia-color-primary);color:#fff}.btn-primary:hover{background:var(--cassiopeia-color-hover);color:#fff}.btn-secondary{background:#fff;border-color:#a3abb3;color:#22262a}.btn-secondary:hover{background:#5f666d;color:#fff}.input-group .btn{white-space:nowrap}.w-100{width:100%}.form-check{display:flex;gap:.5rem}fieldset{border:0;margin:0 0 1rem;min-width:0;padding:0}legend{font-size:1.5rem;margin-bottom:.5rem}.com-users-login,.com-users-registration,.com-users-reset,.com-contact__form{max-width:40rem}.alert{background:#fff;border:1px solid #2f7d32;border-radius:.25rem;margin-bottom:1rem;padding:1rem}.alert-success{color:#1c5e20}.alert-warning{border-color:#a86500;color:#7a4a00}.badge{background:#5f666d;border-radius:.25rem;color:#fff;font-size:.75rem;padding:.25rem .5rem}blockquote{margin:0 0 1rem}.back-to-top-link{display:none}.search-result__url{color:#2f6b32;overflow-wrap:anywhere}
@media(min-width:768px){h1{font-size:2.5rem}h2{font-size:2rem}h3{font-size:1.75rem}}@media(min-width:992px){.container-sidebar-right{margin-top:0}.container-header .grid-child,.site-grid{padding-inline:1rem}.navbar-toggler{display:none}.navbar-collapse{background:none;display:block;height:auto;max-width:none;overflow:visible;padding:0;position:static;width:auto}.mod-menu{flex-direction:row;gap:1.5rem}.has-sidebar-right .site-grid{grid-template-columns:minmax(0,3fr) minmax(0,1fr)}}
<?php echo require __DIR__ . '/icons.php'; ?>

	</style>
	<script type="application/json" class="joomla-script-options new"><?php echo $scriptOptions(); ?></script>
</head>
<body class="site <?php echo $bodyClass; ?>">
	<header class="header container-header full-width">
		<div class="grid-child">
			<div class="navbar-brand"><a class="brand-logo" href="/"><?php echo $siteName; ?></a></div>
		</div>
		<div class="grid-child container-nav">
			<nav class="navbar navbar-expand-lg" aria-label="<?php echo $t('Main Menu', 'Hauptmenü'); ?>">
				<button class="navbar-toggler navbar-toggler-right" type="button" popovertarget="navbar1" aria-label="<?php echo $t('Toggle Navigation', 'Navigation umschalten'); ?>"><span class="icon-bars" aria-hidden="true"></span></button>
				<div class="navbar-collapse" id="navbar1" popover>
					<ul class="mod-menu mod-menu_dropdown-metismenu mod-list nav">
<?php foreach ($menuItems as $index => $item): ?>
<?php $active = $item['url'] === $currentUrl; ?>
						<li class="nav-item item-<?php echo 101 + $index, $index === 0 ? ' default' : '', $active ? ' current active' : ''; ?>"><a href="<?php echo $e($item['url']); ?>"<?php echo $active ? ' aria-current="page"' : ''; ?>><?php echo $e($item['title']); ?></a></li>
<?php endforeach; ?>
					</ul>
				</div>
			</nav>
			<div class="container-search">
				<form class="mod-finder js-finder-searchform form-search" action="/index.php/component/finder/search" method="get" role="search">
					<label for="mod-finder-searchword" class="visually-hidden finder"><?php echo $t('Search', 'Suchen'); ?></label>
					<div class="mod-finder__search input-group"><input type="text" name="q" id="mod-finder-searchword" class="js-finder-search-query form-control" value="" placeholder="<?php echo $t('Search &hellip;', 'Suche &hellip;'); ?>"><button class="btn btn-primary" type="submit"><span class="icon-search icon-white" aria-hidden="true"></span><span class="visually-hidden"><?php echo $t('Search', 'Suchen'); ?></span></button></div>
				</form>
			</div>
		</div>
	</header>
	<div class="site-grid">
		<div class="grid-child container-component">
<?php if (!$isError): ?>
			<nav class="mod-breadcrumbs__wrapper" aria-label="<?php echo $t('Breadcrumbs', 'Navigationspfad'); ?>">
				<ol class="mod-breadcrumbs breadcrumb px-3 py-2">
					<li class="mod-breadcrumbs__here float-start"><?php echo $t('You are here:', 'Aktuelle Seite:'); ?> &#160;</li>
<?php if (!$isFront): ?>
					<li class="mod-breadcrumbs__item breadcrumb-item"><a href="/index.php" class="pathway"><span><?php echo $t('Home', 'Startseite'); ?></span></a></li>
<?php endif; ?>
					<li class="mod-breadcrumbs__item breadcrumb-item active"><span><?php echo $pageTitle; ?></span></li>
				</ol>
			</nav>
			<div id="system-message-container" aria-live="polite"><?php echo $notice ?? ''; ?></div>
			<main>
<?php endif; ?>
