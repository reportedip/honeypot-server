<?php

/**
 * Joomla administration (Atum).
 *
 * Variables: see parts/setup.php, plus $request_query, $upload_failed
 */

use ReportedIp\Honeypot\Profile\CmsVersion;

require __DIR__ . '/parts/setup.php';

$menu = [
    'com_cpanel'    => ['Home Dashboard', 'home'],
    'com_content'   => ['Content', 'file-alt'],
    'com_menus'     => ['Menus', 'list'],
    'com_modules'   => ['Modules', 'cube'],
    'com_plugins'   => ['Plugins', 'plug'],
    'com_users'     => ['Users', 'users'],
    'com_installer' => ['Extensions: Install', 'puzzle-piece'],
    'com_config'    => ['Global Configuration', 'cog'],
];
$titles = ['com_content' => 'Articles'] + array_map(static fn (array $item): string => $item[0], $menu)
    + ['com_categories' => 'Articles: Categories', 'com_media' => 'Media', 'com_cache' => 'Cache: Clear Cache', 'com_checkin' => 'Maintenance: Global Check-in'];
$option = $request_query['option'] ?? 'com_cpanel';
$option = is_string($option) && isset($titles[$option]) ? $option : 'com_cpanel';
$title = $titles[$option];
$link = static fn (string $component): string => '/administrator/index.php?option=' . $component;
$siteIcons = [
    'com_users' => ['Users', 'users'],
    'com_content' => ['Articles', 'file-alt'],
    'com_categories' => ['Article Categories', 'folder-open'],
    'com_media' => ['Media', 'images'],
    'com_modules' => ['Modules', 'cube'],
    'com_plugins' => ['Plugins', 'plug'],
];
$systemIcons = ['com_checkin' => ['Global Checkin', 'wrench'], 'com_cache' => ['Cache', 'cube'], 'com_config' => ['Global Configuration', 'cog']];
$list = match ($option) {
    'com_menus'      => [['Title', 'Published'], [['Main Menu', (string) (count($pages) + 2)]]],
    'com_modules'    => [['Title', 'Position', 'Type'], [['Main Menu', 'menu', 'Menu'], ['Login Form', 'sidebar-right', 'Login'], ['Breadcrumbs', 'breadcrumbs', 'Breadcrumbs'], ['Search', 'search', 'Smart Search']]],
    'com_plugins'    => [['Plugin Name', 'Type', 'Element'], [['Authentication - Joomla', 'authentication', 'joomla'], ['Content - Page Break', 'content', 'pagebreak'], ['Editor - TinyMCE', 'editors', 'tinymce'], ['System - Redirect', 'system', 'redirect'], ['User - Joomla!', 'user', 'joomla']]],
    'com_users'      => [['Name', 'Username', 'Enabled', 'User Groups'], [['Super User', 'admin', 'Yes', 'Super Users'], ['Editor', 'editor', 'Yes', 'Editor']]],
    'com_categories' => [['Title', 'Published'], [['Uncategorised', (string) count($entries)]]],
    default          => null,
};
?>
<!DOCTYPE html>
<html lang="en-gb" dir="ltr" data-color-scheme-os>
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
		<button type="button" class="nav-toggle" popovertarget="sidebar-wrapper" aria-label="Toggle Menu"><span class="icon-bars" aria-hidden="true"></span></button>
		<h1 class="page-title"><span class="icon-<?php echo $menu[$option][1] ?? 'folder-open'; ?>" aria-hidden="true"></span> <?php echo $title; ?></h1>
		<div class="header-items">
			<div class="header-item"><div class="header-item-content joomlaversion"><span class="visually-hidden">The currently installed Joomla! version is "&#x200E;<?php echo CmsVersion::JOOMLA; ?>"</span><span aria-hidden="true">&#x200E;<?php echo CmsVersion::JOOMLA; ?></span></div></div>
			<div class="header-item"><a href="<?php echo $base; ?>/" class="header-item-content" title="Open frontend of <?php echo $siteName; ?> in a new window." target="_blank"><span class="icon-external-link-alt" aria-hidden="true"></span><span class="header-item-text"><?php echo $siteName; ?></span></a></div>
			<div class="header-item"><a href="<?php echo $link('com_login'); ?>&amp;task=logout&amp;<?php echo $token; ?>=1" class="header-item-content"><span class="icon-user" aria-hidden="true"></span><span class="header-item-text">Log out</span></a></div>
		</div>
	</header>
	<div id="wrapper" class="wrapper flex-grow-1">
		<div id="sidebar-wrapper" class="sidebar-wrapper sidebar-menu admin-menu" popover>
			<nav class="main-nav-container" aria-label="Main Menu"><ul id="menu12" class="nav flex-column main-nav list-unstyled">
<?php foreach ($menu as $component => [$label, $icon]): ?>
				<li class="item item-level-1<?php echo $component === $option ? ' mm-active' : ''; ?>"><a class="no-dropdown" href="<?php echo $link($component); ?>"<?php echo $component === $option ? ' aria-current="page"' : ''; ?>><span class="icon-<?php echo $icon; ?> icon-fw" aria-hidden="true"></span><span class="sidebar-item-title"><?php echo $label; ?></span></a></li>
<?php endforeach; ?>
			</ul></nav>
		</div>
		<div class="container-fluid container-main">
			<section id="content" class="content">
				<div id="system-message-container" aria-live="polite"><?php echo !empty($upload_failed) ? $alert('danger', 'There was an error uploading this file to the server.') : ''; ?></div>
				<main>
<?php if ($option === 'com_cpanel'): ?>
<div id="cpanel-modules" class="cpanel-modules cpanel"><div class="card-columns">
<?php foreach (['Site' => $siteIcons, 'System' => $systemIcons] as $heading => $icons): ?>
	<div class="card">
		<div class="card-header"><h2><?php echo $heading; ?></h2></div>
		<nav class="quick-icons" aria-label="Quick Links <?php echo $heading; ?>"><ul class="nav flex-wrap">
<?php foreach ($icons as $component => [$label, $icon]): ?>
			<li class="quickicon quickicon-single"><a href="<?php echo $link($component); ?>"><div class="quickicon-icon"><div class="icon-<?php echo $icon; ?>" aria-hidden="true"></div></div><div class="quickicon-name"><?php echo $label; ?></div></a></li>
<?php endforeach; ?>
		</ul></nav>
	</div>
<?php endforeach; ?>
	<div class="card">
		<div class="card-header"><h2>Logged-in Users</h2></div>
		<div class="table-responsive"><table class="table"><thead><tr><th scope="col">Name</th><th scope="col">Location</th><th scope="col">Date</th></tr></thead><tbody><tr><td><a href="<?php echo $link('com_users'); ?>">Super User</a></td><td>Administration</td><td><?php echo date('Y-m-d H:i'); ?></td></tr></tbody></table></div>
	</div>
	<div class="card">
		<div class="card-header"><h2>Recently Added Articles</h2></div>
		<div class="table-responsive"><table class="table"><thead><tr><th scope="col">Title</th><th scope="col">Author</th><th scope="col">Date Created</th></tr></thead><tbody>
<?php foreach (array_slice($posts, 0, 5) as $item): ?>
			<tr><td><a href="<?php echo $link('com_content'); ?>"><?php echo $e($item['title']); ?></a></td><td><?php echo $e($item['author']); ?></td><td><?php echo date('Y-m-d', strtotime($item['published_date']) ?: 0); ?></td></tr>
<?php endforeach; ?>
		</tbody></table></div>
	</div>
</div></div>
<?php elseif ($option === 'com_content'): ?>
<div class="main-card table-responsive"><table class="table itemList" id="articleList"><thead><tr><th scope="col">Status</th><th scope="col">Title</th><th scope="col">Access</th><th scope="col">Author</th><th scope="col">Date Created</th><th scope="col">ID</th></tr></thead><tbody>
<?php foreach ($entries as $item): ?>
	<tr><td>Published</td><td><a href="<?php echo $e($item['url']); ?>"><?php echo $e($item['title']); ?></a></td><td>Public</td><td><?php echo $e($item['author']); ?></td><td><?php echo date('Y-m-d', strtotime($item['published_date']) ?: 0); ?></td><td><?php echo (int) $item['id']; ?></td></tr>
<?php endforeach; ?>
</tbody></table></div>
<?php elseif ($option === 'com_installer'): ?>
<form enctype="multipart/form-data" action="<?php echo $link('com_installer'); ?>&amp;view=install" method="post" name="adminForm" id="adminForm" class="main-card">
	<h2>Upload Package File</h2>
	<div class="form-group"><label for="install_package">Extension package file</label><input class="form-control" type="file" id="install_package" name="install_package" required></div>
	<p>Maximum upload size: <strong><?php echo ini_get('upload_max_filesize'); ?>B</strong></p>
	<button class="btn btn-primary" type="submit" id="installbutton_package">Upload &amp; Install</button>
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
<div class="main-card"><div class="alert">No Matching Results</div></div>
<?php endif; ?>
				</main>
			</section>
		</div>
	</div>
</body>
</html>
