<?php

/**
 * WordPress administration: dashboard, content, plugin and user lists and the
 * upload forms. Everything else answers with the core permission message.
 *
 * Variables: see parts/setup.php, plus $request_path, $request_query, $upload_failed,
 * $die_message (HTML, shown instead of the screen)
 */

use ReportedIp\Honeypot\Trap\Data\WordPressPluginRegistry;

require __DIR__ . '/parts/setup.php';

$admin = $base . '/wp-admin/';
$screen = basename((string) ($request_path ?? ''));
if (!str_ends_with($screen, '.php')) {
    $screen = 'index.php';
}
$postType = ($request_query['post_type'] ?? '') === 'page' ? 'page' : 'post';
$upload = ($upload_failed ?? '') ?: null;
$nonce = static fn (): string => substr(bin2hex(random_bytes(5)), 0, 10);

// slug => [label, icon path in a 20x20 box, submenu]
$menu = [
    'index.php' => ['Dashboard', 'M10 3a8 8 0 0 0-7 12h14a8 8 0 0 0-7-12zm0 9a2 2 0 0 1-1-3l4-3-2 4a2 2 0 0 1-1 2z', ['index.php' => 'Home', 'update-core.php' => 'Updates']],
    'edit.php' => ['Posts', 'M11 2l7 7-2 1-3 3-1 4-4-4-5 4 4-5-4-4 4-1 3-3z', ['edit.php' => 'All Posts', 'post-new.php' => 'Add Post', 'edit-tags.php?taxonomy=category' => 'Categories', 'edit-tags.php?taxonomy=post_tag' => 'Tags']],
    'upload.php' => ['Media', 'M3 3h9v9H3zM13 8h4v9H8v-4h5z', ['upload.php' => 'Library', 'media-new.php' => 'Add Media File']],
    'edit.php?post_type=page' => ['Pages', 'M6 2h10v13H6zM3 5h2v11h9v2H3z', ['edit.php?post_type=page' => 'All Pages', 'post-new.php?post_type=page' => 'Add Page']],
    'edit-comments.php' => ['Comments', 'M3 3h14v10h-7l-5 4v-4H3z', []],
    'themes.php' => ['Appearance', 'M17 2l1 1-7 9-3-3zM7 10l3 3c-1 4-5 5-8 4 2-1 2-6 5-7z', ['themes.php' => 'Themes', 'site-editor.php' => 'Editor']],
    'plugins.php' => ['Plugins', 'M12 2l1 1-3 3 4 4 3-3 1 1-3 3c0 4-4 6-7 4l-4 3-2-2 3-4c-2-3 0-7 4-7z', ['plugins.php' => 'Installed Plugins', 'plugin-install.php' => 'Add Plugin']],
    'users.php' => ['Users', 'M10 2a4 4 0 0 1 0 8 4 4 0 0 1 0-8zM3 18c0-9 14-9 14 0z', ['users.php' => 'All Users', 'user-new.php' => 'Add User', 'profile.php' => 'Profile']],
    'tools.php' => ['Tools', 'M16 3l-3 3 1 1 3-3c2 4-2 7-5 6l-7 8-3-3 8-7c-1-4 3-6 6-5z', ['tools.php' => 'Available Tools', 'import.php' => 'Import', 'export.php' => 'Export', 'site-health.php' => 'Site Health']],
    'options-general.php' => ['Settings', 'M3 3h14v14H3zm3 2v4H5v2h3V9H7V5zm6 0v1h-1v2h4V6h-1V5zM6 12v3h1v-3zm6-3v6h1V9z', ['options-general.php' => 'General', 'options-writing.php' => 'Writing', 'options-reading.php' => 'Reading', 'options-permalink.php' => 'Permalinks', 'options-privacy.php' => 'Privacy']],
];

$currentItem = $screen . ($screen === 'edit.php' && $postType === 'page' ? '?post_type=page' : '');
if ($upload !== null) {
    $currentItem = $upload === 'theme' ? 'themes.php' : 'plugin-install.php';
}
$currentMenu = 'index.php';
foreach ($menu as $slug => [, , $submenu]) {
    if ($slug === $currentItem || isset($submenu[$currentItem])) {
        $currentMenu = $slug;
        break;
    }
}

// The registry answers for more plugins than one site would have installed.
$plugins = array_slice(WordPressPluginRegistry::getPlugins(), 0, 14, true);
uasort($plugins, static fn (array $a, array $b): int => strnatcasecmp($a['name'], $b['name']));
$listed = $postType === 'page' ? $pages : $posts;
$comments = in_array('hello-world', array_column($posts, 'slug'), true) ? 1 : 0;
$title = match (true) {
    !empty($die_message)             => 'WordPress &rsaquo; Error',
    $upload !== null                 => 'Install ' . ucfirst($upload) . 's',
    $screen === 'index.php'          => 'Dashboard',
    $screen === 'edit.php'           => $postType === 'page' ? 'Pages' : 'Posts',
    $screen === 'plugins.php'        => 'Plugins',
    $screen === 'users.php'          => 'Users',
    $screen === 'plugin-install.php' => 'Add Plugins',
    default                          => 'Add Themes',
};

if (!empty($die_message)) {
    ?>
<!DOCTYPE html>
<html lang="en-US">
<head>
	<meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
	<meta name="viewport" content="width=device-width, initial-scale=1" />
	<meta name='robots' content='max-image-preview:large, noindex, follow' />
	<title>WordPress &rsaquo; Error</title>
	<style>
		html{background:#f0f0f1}body{background:#fff;border:1px solid #c3c4c7;box-shadow:0 1px 1px rgba(0,0,0,.04);color:#3c434a;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Oxygen-Sans,Ubuntu,Cantarell,"Helvetica Neue",sans-serif;margin:2em auto;max-width:700px;padding:1em 2em}#error-page{margin-top:50px}#error-page p{font-size:14px;line-height:1.5;margin:25px 0 20px}
	</style>
</head>
<body id="error-page">
	<div class="wp-die-message"><?php echo $die_message; ?></div></body>
</html>
    <?php
    return;
}

$icon = static fn (string $path): string => '<svg class="wp-menu-image" width="20" height="20" viewBox="0 0 20 20" aria-hidden="true" focusable="false"><path fill="currentColor" d="' . $path . '"/></svg>';
$box = static function (string $id, string $heading, string $body): string {
    return '<div id="' . $id . '" class="postbox" role="region" aria-label="' . $heading . '"><div class="postbox-header"><h2 class="hndle" id="' . $id . '-title">' . $heading . '</h2></div><div class="inside">' . $body . '</div></div>';
};
$count = static fn (int $number, string $noun): string => $number . ' ' . $noun . ($number === 1 ? '' : 's');
?>
<!DOCTYPE html>
<html class="wp-toolbar"
	lang="en-US">
<head>
<meta http-equiv="Content-Type" content="text/html; charset=UTF-8" />
<title><?php echo $title; ?> &lsaquo; <?php echo $siteName; ?> &#8212; WordPress</title>
<link rel='stylesheet' id='dashicons-css' href='<?php echo $base; ?>/wp-includes/css/dashicons.min.css?ver=<?php echo $version; ?>' media='all' />
<link rel='stylesheet' id='admin-bar-css' href='<?php echo $base; ?>/wp-includes/css/admin-bar.min.css?ver=<?php echo $version; ?>' media='all' />
<style id="common-inline-css">
html.wp-toolbar{background:#f0f0f0;box-sizing:border-box;padding-top:32px}body{background:#f0f0f0;color:#3c434a;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Oxygen-Sans,Ubuntu,Cantarell,"Helvetica Neue",sans-serif;font-size:13px;line-height:1.4;margin:0}
a{color:#3858e9}a:hover{color:#183ad6}a:focus-visible,button:focus-visible,input:focus-visible,textarea:focus-visible{outline:2px solid #3858e9;outline-offset:1px}.screen-reader-text,.screen-reader-shortcut:not(:focus){border:0;clip-path:inset(50%);height:1px;margin:-1px;overflow:hidden;padding:0;position:absolute;width:1px}.screen-reader-shortcut:focus{background:#fff;left:6px;padding:12px;position:fixed;top:36px;z-index:100000}
#wpadminbar{background:#1e1e1e;color:#fff;display:flex;height:32px;justify-content:space-between;left:0;line-height:32px;position:fixed;right:0;top:0;z-index:99999}#wpadminbar ul{display:flex;height:100%;list-style:none;margin:0;padding:0}#wpadminbar a{align-items:center;color:#fff;display:flex;gap:6px;height:100%;padding:0 9px;text-decoration:none}#wpadminbar li,#wpadminbar nav{height:100%}#wpadminbar a:hover{background:#0c0c0c;color:#7b90ff}#wp-admin-bar-menu-toggle{display:none}
#adminmenumain{background:#1e1e1e;bottom:0;box-sizing:border-box;left:0;overflow-y:auto;padding-top:12px;position:fixed;top:32px;width:160px}#adminmenu,#adminmenu ul{list-style:none;margin:0;padding:0}#adminmenu a{color:#fff;display:flex;text-decoration:none}#adminmenu .menu-top>a{align-items:center;font-size:14px;gap:8px;line-height:1.3;padding:8px}#adminmenu .menu-top>a:hover,#adminmenu .wp-has-current-submenu>a{background:#3858e9}#adminmenu .wp-submenu{background:#0c0c0c;padding:7px 0 8px}#adminmenu .wp-submenu a{color:#bbb;padding:5px 12px}#adminmenu .wp-submenu a:hover{color:#7b90ff}#adminmenu .wp-submenu .current a{color:#fff;font-weight:600}#menu-edit-php,#menu-themes-php{margin-top:11px}
#wpcontent{margin-left:160px;min-height:calc(100vh - 32px);padding:0 20px 65px 22px;position:relative}.wrap h1{color:#1d2327;font-size:23px;font-weight:400;line-height:1.3;margin:0;padding:19px 0 4px}.wrap h1.wp-heading-inline{display:inline-block;margin-right:5px}
.button{background:#fff;border:1px solid #3858e9;border-radius:2px;color:#3858e9;cursor:pointer;display:inline-block;font-family:inherit;font-size:13px;font-weight:500;line-height:2.3;min-height:32px;padding:0 12px;text-decoration:none}.button-primary{background:#3858e9;color:#fff;min-height:40px;padding:0 16px}.button-primary:hover{background:#183ad6;color:#fff}
.welcome-panel{font-size:14px;line-height:1.3;margin:16px 0}.welcome-panel-header-wrap{background:#151515;border-radius:8px 8px 0 0;color:#fff;padding:48px 48px 80px}.welcome-panel-header-wrap h2{color:#fff;font-size:48px;font-weight:600;line-height:1.25;margin:0}.welcome-panel-header-wrap p{font-size:20px;line-height:1.4;margin:.5em 0 0}.welcome-panel-header-wrap a{color:#fff}.welcome-panel-column-container{background:#fff;border:1px solid #c3c4c7;border-radius:0 0 8px 8px;border-top:0;display:grid;gap:32px;grid-template-columns:repeat(3,1fr);padding:24px}.welcome-panel-column h3{color:#1d2327;font-size:20px;font-weight:400;line-height:1.4;margin:0}
#dashboard-widgets{column-gap:16px;display:grid;grid-template-columns:repeat(2,minmax(0,1fr));margin-top:26px}.postbox{background:#fff;border:1px solid #c3c4c7;border-radius:8px;margin-bottom:20px}.postbox-header{border-bottom:1px solid #c3c4c7}.hndle{color:#1d2327;font-size:14px;font-weight:600;line-height:1.4;margin:0;padding:12px 16px}.inside{line-height:1.5;padding:12px}.inside p{margin:0 0 1em}.inside>:last-child{margin-bottom:0}.inside ul{list-style:none;margin:0 0 1em;padding:0}#dashboard_right_now ul{display:grid;gap:10px;grid-template-columns:repeat(2,1fr)}#dashboard_right_now li a,#dashboard_activity a{text-decoration:none}#dashboard_activity h3{color:#1d2327;font-size:14px;font-weight:400;margin:0 0 8px}#published-posts li{display:flex;gap:12px;padding:4px 0}#published-posts span{color:#646970;flex:0 0 165px}.input-text-wrap label{display:inline-block;margin-bottom:4px}#quick-press input[type=text],#quick-press textarea{border:1px solid #949494;border-radius:2px;box-sizing:border-box;font-family:inherit;font-size:14px;line-height:1.5;margin-bottom:12px;padding:8px 12px;width:100%}
.subsubsub{list-style:none;margin:8px 0;padding:0}.subsubsub .current{color:#000;font-weight:600;text-decoration:none}.table-scroll{overflow-x:auto}.wp-list-table{background:#fff;border:1px solid #c3c4c7;border-collapse:collapse;width:100%}.wp-list-table th,.wp-list-table td{font-size:14px;padding:8px 10px;text-align:left;vertical-align:top}.wp-list-table td{font-size:13px}.wp-list-table thead th{border-bottom:1px solid #c3c4c7;font-weight:400}.wp-list-table tbody tr:nth-child(odd){background:#f6f7f7}.wp-list-table .row-title{font-size:14px;font-weight:600;text-decoration:none}
.upload-plugin{text-align:center}.wp-upload-form{background:#f6f7f7;border:1px solid #c3c4c7;margin:30px auto;max-width:380px;padding:30px}.upload-plugin .install-help{color:#50575e;font-size:18px;margin-top:40px}
#wpfooter{bottom:0;color:#50575e;display:flex;gap:20px;justify-content:space-between;left:0;padding:10px 20px;position:absolute;right:0}#wpfooter p{margin:0}#wpbody{padding-bottom:20px}#wpwrap{position:relative}
@media(max-width:782px){html.wp-toolbar{padding-top:46px}#wpadminbar{font-size:14px;height:46px;line-height:46px}#wp-admin-bar-menu-toggle{display:block}#wp-admin-bar-wp-logo,#wp-admin-bar-new-content,#wp-admin-bar-comments{display:none}#adminmenumain{display:none;top:46px;width:190px;z-index:9999}#adminmenumain:target{display:block}#wpcontent{margin-left:0;padding:0 10px 90px}#wpfooter{display:none}.welcome-panel-header-wrap{padding:32px 24px}.welcome-panel-header-wrap h2{font-size:32px}.welcome-panel-column-container,#dashboard-widgets{grid-template-columns:minmax(0,1fr)}#adminmenu .menu-top>a{font-size:16px;padding:12px 10px}#adminmenu .wp-submenu a{padding:10px 12px}}
</style>
<link id="wp-admin-canonical" rel="canonical" href="<?php echo $admin, $screen === 'index.php' ? '' : $e($screen); ?>" />
<meta name="viewport" content="width=device-width,initial-scale=1.0"></head>
<body class="wp-admin wp-core-ui no-js <?php echo str_replace('.', '-', $e($screen)); ?> auto-fold admin-bar branch-<?php echo implode('-', array_slice(explode('.', $version), 0, 2)); ?> version-<?php echo str_replace('.', '-', $version); ?> admin-color-modern locale-en-us no-customize-support svg wp-theme-twentytwentyfive">
<div id="wpwrap">
<div id="wpadminbar" class="nojq">
	<a href="#wpbody-content" class="screen-reader-shortcut">Skip to main content</a>
	<nav class="quicklinks" id="wp-toolbar" aria-label="Toolbar">
		<ul id="wp-admin-bar-root-default" class="ab-top-menu"><li id="wp-admin-bar-menu-toggle"><a class="ab-item" href="#adminmenumain"><svg width="20" height="20" viewBox="0 0 20 20" aria-hidden="true"><path fill="currentColor" d="M3 4h14v2H3zm0 5h14v2H3zm0 5h14v2H3z"/></svg><span class="screen-reader-text">Menu</span></a></li><li id="wp-admin-bar-wp-logo"><a class="ab-item" href="<?php echo $admin; ?>about.php"><svg width="20" height="20" viewBox="0 0 120 120" aria-hidden="true"><path fill="currentColor" d="<?php echo require __DIR__ . '/parts/logo.php'; ?>"/></svg><span class="screen-reader-text">About WordPress</span></a></li><li id="wp-admin-bar-site-name"><a class="ab-item" href="<?php echo $base; ?>/"><?php echo $siteName; ?></a></li><li id="wp-admin-bar-comments"><a class="ab-item" href="<?php echo $admin; ?>edit-comments.php"><?php echo $icon('M3 3h14v10h-7l-5 4v-4H3z'); ?>0<span class="screen-reader-text"> Comments in moderation</span></a></li><li id="wp-admin-bar-new-content"><a class="ab-item" href="<?php echo $admin; ?>post-new.php"><?php echo $icon('M9 3h2v6h6v2h-6v6H9v-6H3V9h6z'); ?>New</a></li></ul>
	</nav>
	<ul id="wp-admin-bar-top-secondary" class="ab-top-secondary ab-top-menu"><li id="wp-admin-bar-my-account"><a class="ab-item" href="<?php echo $admin; ?>profile.php">Howdy, <span class="display-name">admin</span></a></li></ul>
</div>
<div id="adminmenumain" role="navigation" aria-label="Main menu">
<ul id="adminmenu">
<?php foreach ($menu as $slug => [$label, $path, $submenu]): ?>
	<li class="<?php echo $slug === $currentMenu ? 'wp-has-current-submenu wp-menu-open' : 'wp-not-current-submenu'; ?> menu-top" id="menu-<?php echo preg_replace('/\W+/', '-', $slug); ?>">
	<a href="<?php echo $admin, $slug; ?>"><?php echo $icon($path); ?><span class="wp-menu-name"><?php echo $label; ?></span></a>
<?php if ($slug === $currentMenu && $submenu !== []): ?>
	<ul class="wp-submenu wp-submenu-wrap"><?php foreach ($submenu as $subSlug => $subLabel): ?><li<?php echo $subSlug === $currentItem ? ' class="current"' : ''; ?>><a href="<?php echo $admin, $e($subSlug); ?>"<?php echo $subSlug === $currentItem ? ' aria-current="page"' : ''; ?>><?php echo $subLabel; ?></a></li><?php endforeach; ?></ul>
<?php endif; ?>
	</li>
<?php endforeach; ?>
</ul>
</div>
<div id="wpcontent">
<div id="wpbody" role="main">
<div id="wpbody-content" class="wrap" tabindex="-1">
<?php if ($upload !== null): ?>
<h1>Installing <?php echo $upload; ?> from uploaded file</h1>
<p>Unpacking the package&#8230;</p>
<p>Installing the <?php echo $upload; ?>&#8230;</p>
<p>The package could not be installed. <strong>Incompatible Archive.</strong></p>
<p>PCLZIP_ERR_BAD_FORMAT (-10) : Unable to find End of Central Dir Record signature</p>
<p>Installation failed.</p>
<p><a href="<?php echo $admin, $upload; ?>-install.php">Go to <?php echo ucfirst($upload); ?> Installer</a></p>
<?php elseif ($screen === 'index.php'): ?>
<h1>Dashboard</h1>
<div id="welcome-panel" class="welcome-panel">
	<div class="welcome-panel-header-wrap"><h2>Welcome to WordPress!</h2><p><a href="<?php echo $admin; ?>about.php">Learn more about the <?php echo $version; ?> version.</a></p></div>
	<div class="welcome-panel-column-container">
		<div class="welcome-panel-column"><h3>Author rich content with blocks and patterns</h3><p>Block patterns are pre-configured block layouts. Use them to get inspired or create new pages in a flash.</p><a href="<?php echo $admin; ?>post-new.php?post_type=page">Add a new page</a></div>
		<div class="welcome-panel-column"><h3>Customize your entire site with block themes</h3><p>Design everything on your site &#8212; from the header down to the footer, all using blocks and patterns.</p><a href="<?php echo $admin; ?>site-editor.php">Open site editor</a></div>
		<div class="welcome-panel-column"><h3>Switch up your site&#8217;s look &amp; feel with Styles</h3><p>Tweak your site, or give it a whole new look! Get creative &#8212; how about a new color palette or font?</p><a href="<?php echo $admin; ?>site-editor.php?p=%2Fstyles">Edit styles</a></div>
	</div>
</div>
<div id="dashboard-widgets" class="metabox-holder">
<div id="postbox-container-1" class="postbox-container">
<?php
    $recent = '';
    foreach (array_slice($posts, 0, 5) as $item) {
        $recent .= '<li><span>' . date('M jS Y, g:i a', strtotime($item['published_date']) ?: 0) . '</span> <a href="' . $admin . 'post.php?post=' . (int) $item['id'] . '&amp;action=edit">' . $e($item['title']) . '</a></li>';
    }
    echo $box('dashboard_site_health', 'Site Health Status', '<p>Site health checks will automatically run periodically to gather information about your site. You can also <a href="' . $admin . 'site-health.php">visit the Site Health screen</a> to gather information about your site now.</p>'),
        $box('dashboard_right_now', 'At a Glance', '<ul><li class="post-count"><a href="' . $admin . 'edit.php?post_type=post">' . $count(count($posts), 'Published post') . '</a></li><li class="page-count"><a href="' . $admin . 'edit.php?post_type=page">' . $count(count($pages), 'Published page') . '</a></li><li class="comment-count"><a href="' . $admin . 'edit-comments.php">' . $count($comments, 'Comment') . '</a></li></ul><p id="wp-version-message"><span id="wp-version">WordPress ' . $version . ' running <a href="' . $admin . 'themes.php">Twenty Twenty-Five</a> theme.</span></p>'),
        $box('dashboard_activity', 'Activity', '<div id="activity-widget"><div id="published-posts" class="activity-block"><h3>Recently Published</h3><ul>' . $recent . '</ul></div></div>');
?>
</div>
<div id="postbox-container-2" class="postbox-container">
<?php
    echo $box('dashboard_quick_press', 'Quick Draft', '<form name="post" action="' . $admin . 'post.php" method="post" id="quick-press" class="initial-form"><div class="input-text-wrap" id="title-wrap"><label for="title">Title</label><input type="text" name="post_title" id="title" autocomplete="off" /></div><div class="input-text-wrap" id="description-wrap"><label for="content">Content</label><textarea name="content" id="content" placeholder="What&#8217;s on your mind?" rows="3" cols="15" autocomplete="off"></textarea></div><p class="submit"><input type="hidden" name="action" id="quickpost-action" value="post-quickdraft-save" /><input type="hidden" name="post_type" value="post" /><input type="hidden" name="_wpnonce" value="' . $nonce() . '" /><input type="submit" name="save" id="save-post" class="button button-primary" value="Save Draft" /></p></form>'),
        $box('dashboard_primary', 'WordPress Events and News', '<p class="community-events-footer"><a href="https://make.wordpress.org/community/meetups-landing-page">Meetups</a> | <a href="https://central.wordcamp.org/schedule/">WordCamps</a> | <a href="https://wordpress.org/news/">News</a></p>');
?>
</div>
</div>
<?php elseif ($screen === 'edit.php'): ?>
<h1 class="wp-heading-inline"><?php echo $title; ?></h1>
<a href="<?php echo $admin, 'post-new.php', $postType === 'page' ? '?post_type=page' : ''; ?>" class="page-title-action button">Add <?php echo ucfirst($postType); ?></a>
<ul class="subsubsub"><li class="all"><a href="<?php echo $admin; ?>edit.php?post_type=<?php echo $postType; ?>" class="current" aria-current="page">All <span class="count">(<?php echo count($listed); ?>)</span></a></li></ul>
<div class="table-scroll"><table class="wp-list-table widefat fixed striped table-view-list">
	<thead><tr><th scope="col">Title</th><th scope="col">Author</th><th scope="col">Date</th></tr></thead>
	<tbody id="the-list">
<?php foreach ($listed as $item): ?>
	<tr id="post-<?php echo (int) $item['id']; ?>"><td class="title column-title"><a class="row-title" href="<?php echo $admin; ?>post.php?post=<?php echo (int) $item['id']; ?>&amp;action=edit"><?php echo $e($item['title']); ?></a></td><td class="author column-author"><?php echo $e($item['author']); ?></td><td class="date column-date">Published<br /><?php echo date('Y/m/d \a\t g:i a', strtotime($item['published_date']) ?: 0); ?></td></tr>
<?php endforeach; ?>
	</tbody>
</table></div>
<?php elseif ($screen === 'plugins.php'): ?>
<h1 class="wp-heading-inline">Plugins</h1>
<a href="<?php echo $admin; ?>plugin-install.php" class="page-title-action button">Add Plugin</a>
<ul class="subsubsub"><li class="all"><a href="<?php echo $admin; ?>plugins.php" class="current" aria-current="page">All <span class="count">(<?php echo count($plugins); ?>)</span></a></li></ul>
<div class="table-scroll"><table class="wp-list-table widefat plugins">
	<thead><tr><th scope="col">Plugin</th><th scope="col">Description</th></tr></thead>
	<tbody id="the-list">
<?php foreach ($plugins as $slug => $plugin): ?>
	<tr class="active" data-slug="<?php echo $e($slug); ?>"><td class="plugin-title column-primary"><strong><?php echo $e($plugin['name']); ?></strong></td><td class="column-description desc"><?php echo $e($plugin['description']); ?><br />Version <?php echo $e($plugin['version']); ?><?php echo $plugin['author'] !== '' ? ' | By ' . $e($plugin['author']) : ''; ?></td></tr>
<?php endforeach; ?>
	</tbody>
</table></div>
<?php elseif ($screen === 'users.php'): ?>
<h1 class="wp-heading-inline">Users</h1>
<a href="<?php echo $admin; ?>user-new.php" class="page-title-action button">Add User</a>
<div class="table-scroll"><table class="wp-list-table widefat fixed striped users">
	<thead><tr><th scope="col">Username</th><th scope="col">Role</th><th scope="col">Posts</th></tr></thead>
	<tbody id="the-list">
	<tr id="user-1"><td class="username column-username"><a class="row-title" href="<?php echo $admin; ?>profile.php">admin</a></td><td>Administrator</td><td><?php echo count($posts); ?></td></tr>
	<tr id="user-2"><td class="username column-username"><a class="row-title" href="<?php echo $admin; ?>user-edit.php?user_id=2">editor</a></td><td>Editor</td><td>0</td></tr>
	</tbody>
</table></div>
<?php else: ?>
<?php $type = $screen === 'theme-install.php' ? 'theme' : 'plugin'; ?>
<h1><?php echo $title; ?></h1>
<div class="upload-<?php echo $type; ?> upload-plugin">
	<p class="install-help">If you have a <?php echo $type; ?> in a .zip format, you may install or update it by uploading it here.</p>
	<form method="post" enctype="multipart/form-data" class="wp-upload-form" action="<?php echo $admin; ?>update.php?action=upload-<?php echo $type; ?>">
		<input type="hidden" name="_wpnonce" value="<?php echo $nonce(); ?>" /><input type="hidden" name="_wp_http_referer" value="/wp-admin/<?php echo $e($screen); ?>" />
		<label class="screen-reader-text" for="<?php echo $type; ?>zip"><?php echo ucfirst($type); ?> zip file</label>
		<input type="file" id="<?php echo $type; ?>zip" name="<?php echo $type; ?>zip" accept=".zip" required />
		<input type="submit" name="install-<?php echo $type; ?>-submit" id="install-<?php echo $type; ?>-submit" class="button" value="Install Now" />
	</form>
</div>
<?php endif; ?>
</div>
</div>
<div id="wpfooter" role="contentinfo">
	<p id="footer-left"><span id="footer-thankyou">Thank you for creating with <a href="https://wordpress.org/">WordPress</a>.</span></p>
	<p id="footer-upgrade">Version <?php echo $version; ?></p>
</div>
</div>
</div>
</body>
</html>
