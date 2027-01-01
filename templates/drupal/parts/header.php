<?php

/**
 * Document head, site header and the start of the content column (Olivero).
 *
 * Variables in: everything from setup.php, $pageTitle and $headTitle (escaped),
 * $currentPath, $bodyClass, $isFront, $tabs (path => label), $status (message HTML),
 * $canonical, $shortlink
 */

$isFront ??= false;
$tabs ??= [];
$menuItems = [['title' => $t('Home', 'Startseite'), 'url' => '/'], ...$pages, ['title' => $t('Contact', 'Kontakt'), 'url' => '/contact']];
$searchForm = static fn (string $suffix): string => '<form action="/search/node" method="get" id="search-block-form' . $suffix . '" accept-charset="UTF-8" class="search-form search-block-form">'
    . '<div class="js-form-item form-item js-form-type-search form-item-keys js-form-item-keys form-no-label" style="flex:1;margin:0"><label for="edit-keys-block' . $suffix . '" class="form-item__label visually-hidden">' . $t('Search', 'Suche') . '</label>'
    . '<input title="' . $t('Enter the terms you wish to search for.', 'Die Begriffe eingeben, nach denen gesucht werden soll.') . '" placeholder="' . $t('Search by keyword or phrase.', 'Nach Stichwort oder Ausdruck suchen.') . '" data-drupal-selector="edit-keys" type="search" id="edit-keys-block' . $suffix . '" name="keys" value="" size="15" maxlength="128" class="form-search form-element form-element--type-search form-element--api-search" /></div>'
    . '<button class="button--primary search-form__submit button js-form-submit form-submit" data-drupal-selector="edit-submit" type="submit" value="' . $t('Search', 'Suche') . '">' . $t('Search', 'Suche') . '</button></form>';
?>
<!DOCTYPE html>
<html lang="<?php echo $lang; ?>" dir="ltr" style="--color--primary-hue:202;--color--primary-saturation:79%;--color--primary-lightness:50">
  <head>
    <meta charset="utf-8" />
<meta name="Generator" content="<?php echo $generator; ?>" />
<meta name="MobileOptimized" content="width" />
<meta name="HandheldFriendly" content="true" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<link rel="icon" href="/core/themes/olivero/favicon.ico" type="image/vnd.microsoft.icon" />
<?php if (!empty($canonical)): ?>
<link rel="canonical" href="<?php echo $e($canonical); ?>" />
<link rel="shortlink" href="<?php echo $e($canonical); ?>" />
<?php endif; ?>
<?php if ($isFront): ?>
<link rel="alternate" type="application/rss+xml" title="" href="<?php echo $base; ?>/rss.xml" />
<?php endif; ?>

    <title><?php echo $headTitle; ?> | <?php echo $siteName; ?></title>
    <?php require __DIR__ . '/styles.php'; ?>

  </head>
  <body class="<?php echo $bodyClass; ?>">
        <a href="#main-content" class="visually-hidden focusable skip-link">
      <?php echo $t('Skip to main content', 'Direkt zum Inhalt'); ?>

    </a>

      <div class="dialog-off-canvas-main-canvas" data-off-canvas-main-canvas>

<div id="page-wrapper" class="page-wrapper">
  <div id="page">
    <header id="header" class="site-header" data-drupal-selector="site-header" role="banner">
      <div class="site-header__fixable" data-drupal-selector="site-header-fixable">
        <div id="site-header__inner" class="site-header__inner" data-drupal-selector="site-header-inner">
          <div class="container site-header__inner__container">
<div id="block-olivero-site-branding" class="site-branding block block-system block-system-branding-block">
  <div class="site-branding__inner">
    <div class="site-branding__text">
      <div class="site-branding__name">
        <a href="/" rel="home" title="<?php echo $t('Home', 'Startseite'); ?>"><?php echo $siteName; ?></a>
      </div>
    </div>
  </div>
</div>
            <div class="mobile-buttons" data-drupal-selector="mobile-buttons">
              <button type="button" class="mobile-nav-button" data-drupal-selector="mobile-nav-button" aria-label="<?php echo $t('Main Menu', 'Hauptmenü'); ?>" popovertarget="header-nav">
                <span class="mobile-nav-button__label"><?php echo $t('Menu', 'Menü'); ?></span>
                <span class="mobile-nav-button__icon"></span>
              </button>
            </div>
            <div id="header-nav" class="header-nav" data-drupal-selector="header-nav" popover>
              <button type="button" class="header-nav__close" popovertarget="header-nav" popovertargetaction="hide"><?php echo $t('Close', 'Schließen'); ?></button>
<div class="search-block-form block block-search-narrow" data-drupal-selector="search-block-form" id="block-olivero-search-form-narrow" role="search">
      <div class="content"><?php echo $searchForm(''); ?></div>
  </div>
<nav id="block-olivero-main-menu" class="primary-nav block block-menu navigation menu--main" aria-labelledby="block-olivero-main-menu-menu" role="navigation">
  <h2 class="visually-hidden block__title" id="block-olivero-main-menu-menu"><?php echo $t('Main navigation', 'Hauptnavigation'); ?></h2>
  <ul class="menu primary-nav__menu primary-nav__menu--level-1" data-drupal-selector="primary-nav-menu--level-1">
<?php foreach ($menuItems as $item): ?>
<?php $isActive = $item['url'] === '/' . ltrim($isFront ? '' : $currentPath, '/'); ?>
    <li class="primary-nav__menu-item primary-nav__menu-item--link primary-nav__menu-item--level-1"><a href="<?php echo $e($item['url']); ?>" class="primary-nav__menu-link primary-nav__menu-link--link primary-nav__menu-link--level-1<?php echo $isActive ? ' is-active" aria-current="page' : ''; ?>"><span class="primary-nav__menu-link-inner primary-nav__menu-link-inner--level-1"><?php echo $e($item['title']); ?></span></a></li>
<?php endforeach; ?>
  </ul>
</nav>
              <div class="region region--secondary-menu">
<div class="search-wide block block-search-wide" data-drupal-selector="search-block-form-2" id="block-olivero-search-form-wide" role="search">
  <button type="button" class="block-search-wide__button" aria-label="<?php echo $t('Search Form', 'Suchformular'); ?>" data-drupal-selector="block-search-wide-button" popovertarget="block-search-wide"><svg xmlns="http://www.w3.org/2000/svg" width="22" height="22" viewBox="0 0 22 22" aria-hidden="true"><circle cx="10" cy="10" r="9" fill="none" stroke="currentColor" stroke-width="2"/><path stroke="currentColor" stroke-width="2" d="M16.500 16.500 21.500 21.500"/></svg></button>
  <div class="block-search-wide__wrapper" id="block-search-wide" data-drupal-selector="block-search-wide-wrapper" popover><?php echo $searchForm('--2'); ?></div>
</div>
<nav id="block-olivero-account-menu" class="block block-menu navigation menu--account secondary-nav" aria-labelledby="block-olivero-account-menu-menu" role="navigation">
  <span class="visually-hidden" id="block-olivero-account-menu-menu"><?php echo $t('User account menu', 'Benutzermenü'); ?></span>
  <ul class="menu secondary-nav__menu secondary-nav__menu--level-1"><li class="secondary-nav__menu-item secondary-nav__menu-item--link secondary-nav__menu-item--level-1"><a href="/user/login" class="secondary-nav__menu-link secondary-nav__menu-link--link secondary-nav__menu-link--level-1" data-drupal-link-system-path="user/login"><?php echo $t('Log in', 'Anmelden'); ?></a></li></ul>
</nav>
              </div>
            </div>
          </div>
        </div>
      </div>
    </header>

    <div id="main-wrapper" class="layout-main-wrapper layout-container">
      <div id="main" class="layout-main">
        <div class="main-content">
          <a id="main-content" tabindex="-1"></a>
          <div class="main-content__container container">
  <div class="region region--highlighted grid-full layout--pass--content-medium">
    <?php echo $status ?? '<div data-drupal-messages-fallback class="hidden messages-list"></div>'; ?>

<?php if ($tabs !== []): ?>
<div id="block-olivero-primary-local-tasks" class="block block-core block-local-tasks-block"><div class="block__content">
  <h2 id="primary-tabs-title" class="visually-hidden"><?php echo $t('Primary tabs', 'Haupt-Reiter'); ?></h2>
  <nav role="navigation" class="tabs-wrapper" aria-labelledby="primary-tabs-title" data-drupal-nav-primary-tabs><ul class="tabs tabs--primary"><?php foreach ($tabs as $path => $label): ?><li class="tabs__tab<?php echo $path === $currentPath ? ' is-active' : ''; ?>"><a href="/<?php echo $path; ?>" class="tabs__link js-tabs-link<?php echo $path === $currentPath ? ' is-active" aria-current="page' : ''; ?>" data-drupal-link-system-path="<?php echo $path; ?>"><?php echo $label; ?></a></li><?php endforeach; ?></ul></nav>
</div></div>
<?php endif; ?>
  </div>
<?php if (!$isFront): ?>
  <div class="region region--breadcrumb grid-full layout--pass--content-medium"><div id="block-olivero-breadcrumbs" class="block block-system block-system-breadcrumb-block"><div class="block__content">
    <nav class="breadcrumb" role="navigation" aria-labelledby="system-breadcrumb"><h2 id="system-breadcrumb" class="visually-hidden"><?php echo $t('Breadcrumb', 'Pfadnavigation'); ?></h2><div class="breadcrumb__content"><ol class="breadcrumb__list"><li class="breadcrumb__item"><a href="/" class="breadcrumb__link"><?php echo $t('Home', 'Startseite'); ?></a></li></ol></div></nav>
  </div></div></div>
<?php endif; ?>
            <main role="main">
  <div class="region region--content-above grid-full layout--pass--content-medium"><div id="block-olivero-page-title" class="block block-core block-page-title-block">
<?php if ($isFront): ?>
  <h1 class="title page-title visually-hidden"><?php echo $pageTitle; ?></h1>
<?php else: ?>
  <h1 class="title page-title"><?php echo $pageTitle; ?></h1>
<?php endif; ?>
  </div></div>
  <div class="region region--content grid-full layout--pass--content-medium" id="content"><div id="block-olivero-content" class="block block-system block-system-main-block"><div class="block__content">
