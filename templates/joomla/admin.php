<?php

/**
 * Joomla administration (Atum).
 *
 * Variables: see parts/setup.php, plus $request_query, $upload_failed
 */

use ReportedIp\Honeypot\Profile\CmsVersion;

require __DIR__ . '/parts/setup.php';

$menu = [
    'com_cpanel'    => [$t('Home Dashboard', 'Startseite'), 'home'],
    'com_content'   => [$t('Content', 'Inhalt'), 'file-alt'],
    'com_menus'     => [$t('Menus', 'Menüs'), 'list'],
    'com_modules'   => [$t('Modules', 'Module'), 'cube'],
    'com_plugins'   => ['Plugins', 'plug'],
    'com_users'     => [$t('Users', 'Benutzer'), 'users'],
    'com_installer' => [$t('Extensions: Install', 'Erweiterungen: Installieren'), 'puzzle-piece'],
    'com_config'    => [$t('Global Configuration', 'Konfiguration'), 'cog'],
];
$titles = ['com_content' => $t('Articles', 'Beiträge')] + array_map(static fn (array $item): string => $item[0], $menu)
    + ['com_categories' => $t('Articles: Categories', 'Beiträge: Kategorien'), 'com_media' => $t('Media', 'Medien'), 'com_cache' => $t('Cache: Clear Cache', 'Cache: Leeren'), 'com_checkin' => $t('Maintenance: Global Check-in', 'Wartung: Globales Einchecken')];
$option = $request_query['option'] ?? 'com_cpanel';
$option = is_string($option) && isset($titles[$option]) ? $option : 'com_cpanel';
$title = $titles[$option];
$link = static fn (string $component): string => '/administrator/index.php?option=' . $component;
$siteIcons = [
    'com_users' => [$t('Users', 'Benutzer'), 'users'],
    'com_content' => [$t('Articles', 'Beiträge'), 'file-alt'],
    'com_categories' => [$t('Article Categories', 'Beitragskategorien'), 'folder-open'],
    'com_media' => [$t('Media', 'Medien'), 'images'],
    'com_modules' => [$t('Modules', 'Module'), 'cube'],
    'com_plugins' => ['Plugins', 'plug'],
];
$systemIcons = ['com_checkin' => [$t('Global Checkin', 'Globales Einchecken'), 'wrench'], 'com_cache' => ['Cache', 'cube'], 'com_config' => [$t('Global Configuration', 'Konfiguration'), 'cog']];
$list = match ($option) {
    'com_menus'      => [[$t('Title', 'Titel'), $t('Published', 'Veröffentlicht')], [[$t('Main Menu', 'Hauptmenü'), (string) (count($pages) + 2)]]],
    'com_modules'    => [[$t('Title', 'Titel'), 'Position', $t('Type', 'Typ')], [[$t('Main Menu', 'Hauptmenü'), 'menu', $t('Menu', 'Menü')], [$t('Login Form', 'Anmeldung'), 'sidebar-right', $t('Login', 'Anmeldung')], [$t('Breadcrumbs', 'Navigationspfad'), 'breadcrumbs', $t('Breadcrumbs', 'Navigationspfad')], [$t('Search', 'Suche'), 'search', $t('Smart Search', 'Suchindex')]]],
    'com_plugins'    => [[$t('Plugin Name', 'Plugin-Name'), $t('Type', 'Typ'), 'Element'], [['Authentication - Joomla', 'authentication', 'joomla'], ['Content - Page Break', 'content', 'pagebreak'], ['Editor - TinyMCE', 'editors', 'tinymce'], ['System - Redirect', 'system', 'redirect'], ['User - Joomla!', 'user', 'joomla']]],
    'com_users'      => [['Name', $t('Username', 'Benutzername'), $t('Enabled', 'Aktiviert'), $t('User Groups', 'Benutzergruppen')], [['Super User', 'admin', $t('Yes', 'Ja'), 'Super Users'], [ucfirst($e($second_user)), $e($second_user), $t('Yes', 'Ja'), 'Super Users']]],
    'com_categories' => [[$t('Title', 'Titel'), $t('Published', 'Veröffentlicht')], [[$t('Uncategorised', 'Allgemein'), (string) count($entries)]]],
    default          => null,
};
?>
<!DOCTYPE html>
<html lang="<?php echo $lang; ?>" dir="ltr" data-color-scheme-os>
<head>
	<meta charset="utf-8">
	<meta name="viewport" content="width=device-width, initial-scale=1">
	<meta name="generator" content="Joomla! - Open Source Content Management">
	<title><?php echo $title, ' - ', $siteName; ?> - Administration</title>
	<link href="/media/system/images/joomla-favicon.svg" rel="icon" type="image/svg+xml">
	<link href="/media/system/images/favicon.ico" rel="alternate icon" type="image/vnd.microsoft.icon">
	<?php require __DIR__ . '/parts/admin-styles.php'; ?>

	<script type="application/json" class="joomla-script-options new"><?php echo $scriptOptions('/administrator'); ?></script>
</head>
<body class="admin admin-view <?php echo $option; ?> layout-default">
	<header id="header" class="header">
		<div class="logo">Joomla!</div>
		<button type="button" class="nav-toggle" popovertarget="sidebar-wrapper" aria-label="<?php echo $t('Toggle Menu', 'Menü umschalten'); ?>"><span class="icon-bars" aria-hidden="true"></span></button>
		<h1 class="page-title"><span class="icon-<?php echo $menu[$option][1] ?? 'folder-open'; ?>" aria-hidden="true"></span> <?php echo $title; ?></h1>
		<div class="header-items">
			<div class="header-item"><div class="header-item-content joomlaversion"><span class="visually-hidden"><?php echo $t('The currently installed Joomla! version is', 'Die aktuell installierte Joomla!-Version ist'); ?> "&#x200E;<?php echo CmsVersion::JOOMLA; ?>"</span><span aria-hidden="true">&#x200E;<?php echo CmsVersion::JOOMLA; ?></span></div></div>
			<div class="header-item"><a href="<?php echo $base; ?>/" class="header-item-content" title="<?php echo $t("Open frontend of {$siteName} in a new window.", "Frontend von {$siteName} in einem neuen Fenster öffnen."); ?>" target="_blank"><span class="icon-external-link-alt" aria-hidden="true"></span><span class="header-item-text"><?php echo $siteName; ?></span></a></div>
			<div class="header-item"><a href="<?php echo $link('com_login'); ?>&amp;task=logout&amp;<?php echo $token; ?>=1" class="header-item-content"><span class="icon-user" aria-hidden="true"></span><span class="header-item-text"><?php echo $t('Log out', 'Abmelden'); ?></span></a></div>
		</div>
	</header>
	<div id="wrapper" class="wrapper flex-grow-1">
		<div id="sidebar-wrapper" class="sidebar-wrapper sidebar-menu admin-menu" popover>
			<nav class="main-nav-container" aria-label="<?php echo $t('Main Menu', 'Hauptmenü'); ?>"><ul id="menu12" class="nav flex-column main-nav list-unstyled">
<?php foreach ($menu as $component => [$label, $icon]): ?>
				<li class="item item-level-1<?php echo $component === $option ? ' mm-active' : ''; ?>"><a class="no-dropdown" href="<?php echo $link($component); ?>"<?php echo $component === $option ? ' aria-current="page"' : ''; ?>><span class="icon-<?php echo $icon; ?> icon-fw" aria-hidden="true"></span><span class="sidebar-item-title"><?php echo $label; ?></span></a></li>
<?php endforeach; ?>
			</ul></nav>
		</div>
		<div class="container-fluid container-main">
			<section id="content" class="content">
				<div id="system-message-container" aria-live="polite"><?php echo !empty($upload_failed) ? $alert('danger', $t('There was an error uploading this file to the server.', 'Beim Hochladen der Datei auf den Server ist ein Fehler aufgetreten.')) : ''; ?></div>
				<main>
<?php if ($option === 'com_cpanel'): ?>
<div id="cpanel-modules" class="cpanel-modules cpanel"><div class="card-columns">
<?php foreach ([$t('Site', 'Website') => $siteIcons, 'System' => $systemIcons] as $heading => $icons): ?>
	<div class="card">
		<div class="card-header"><h2><?php echo $heading; ?></h2></div>
		<nav class="quick-icons" aria-label="<?php echo $t('Quick Links', 'Schnellzugriff'); ?> <?php echo $heading; ?>"><ul class="nav flex-wrap">
<?php foreach ($icons as $component => [$label, $icon]): ?>
			<li class="quickicon quickicon-single"><a href="<?php echo $link($component); ?>"><div class="quickicon-icon"><div class="icon-<?php echo $icon; ?>" aria-hidden="true"></div></div><div class="quickicon-name"><?php echo $label; ?></div></a></li>
<?php endforeach; ?>
		</ul></nav>
	</div>
<?php endforeach; ?>
	<div class="card">
		<div class="card-header"><h2><?php echo $t('Logged-in Users', 'Angemeldete Benutzer'); ?></h2></div>
		<div class="table-responsive"><table class="table"><thead><tr><th scope="col">Name</th><th scope="col"><?php echo $t('Location', 'Ort'); ?></th><th scope="col"><?php echo $t('Date', 'Datum'); ?></th></tr></thead><tbody><tr><td><a href="<?php echo $link('com_users'); ?>">Super User</a></td><td>Administration</td><td><?php echo date('Y-m-d H:i'); ?></td></tr></tbody></table></div>
	</div>
	<div class="card">
		<div class="card-header"><h2><?php echo $t('Recently Added Articles', 'Zuletzt hinzugefügte Beiträge'); ?></h2></div>
		<div class="table-responsive"><table class="table"><thead><tr><th scope="col"><?php echo $t('Title', 'Titel'); ?></th><th scope="col"><?php echo $t('Author', 'Autor'); ?></th><th scope="col"><?php echo $t('Date Created', 'Erstellungsdatum'); ?></th></tr></thead><tbody>
<?php foreach (array_slice($posts, 0, 5) as $item): ?>
			<tr><td><a href="<?php echo $link('com_content'); ?>"><?php echo $e($item['title']); ?></a></td><td><?php echo $e($item['author']); ?></td><td><?php echo date('Y-m-d', strtotime($item['published_date']) ?: 0); ?></td></tr>
<?php endforeach; ?>
		</tbody></table></div>
	</div>
</div></div>
<?php elseif ($option === 'com_content'): ?>
<div class="main-card table-responsive"><table class="table itemList" id="articleList"><thead><tr><th scope="col">Status</th><th scope="col"><?php echo $t('Title', 'Titel'); ?></th><th scope="col"><?php echo $t('Access', 'Zugriffsebene'); ?></th><th scope="col"><?php echo $t('Author', 'Autor'); ?></th><th scope="col"><?php echo $t('Date Created', 'Erstellungsdatum'); ?></th><th scope="col">ID</th></tr></thead><tbody>
<?php foreach ($entries as $item): ?>
	<tr><td><?php echo $t('Published', 'Veröffentlicht'); ?></td><td><a href="<?php echo $e($item['url']); ?>"><?php echo $e($item['title']); ?></a></td><td><?php echo $t('Public', 'Öffentlich'); ?></td><td><?php echo $e($item['author']); ?></td><td><?php echo date('Y-m-d', strtotime($item['published_date']) ?: 0); ?></td><td><?php echo (int) $item['id']; ?></td></tr>
<?php endforeach; ?>
</tbody></table></div>
<?php elseif ($option === 'com_installer'): ?>
<form enctype="multipart/form-data" action="<?php echo $link('com_installer'); ?>&amp;view=install" method="post" name="adminForm" id="adminForm" class="main-card">
	<h2><?php echo $t('Upload Package File', 'Paketdatei hochladen'); ?></h2>
	<div class="form-group"><label for="install_package"><?php echo $t('Extension package file', 'Paketdatei der Erweiterung'); ?></label><input class="form-control" type="file" id="install_package" name="install_package" required></div>
	<p><?php echo $t('Maximum upload size:', 'Maximale Uploadgröße:'); ?> <strong><?php echo ini_get('upload_max_filesize'); ?>B</strong></p>
	<button class="btn btn-primary" type="submit" id="installbutton_package"><?php echo $t('Upload &amp; Install', 'Hochladen &amp; Installieren'); ?></button>
	<input type="hidden" name="type" value="">
	<input type="hidden" name="installtype" value="upload">
	<input type="hidden" name="task" value="install.install">
	<?php echo $tokenField; ?>

</form>
<?php elseif ($list !== null): ?>
<div class="main-card table-responsive"><table class="table itemList"><thead><tr><?php foreach ($list[0] as $column): ?><th scope="col"><?php echo $column; ?></th><?php endforeach; ?></tr></thead><tbody>
<?php foreach ($list[1] as $row): ?>
	<tr><?php foreach ($row as $value): ?><td><?php echo $value; ?></td><?php endforeach; ?></tr>
<?php endforeach; ?>
</tbody></table></div>
<?php else: ?>
<div class="main-card"><div class="alert"><?php echo $t('No Matching Results', 'Keine passenden Ergebnisse'); ?></div></div>
<?php endif; ?>
				</main>
			</section>
		</div>
	</div>
</body>
</html>
