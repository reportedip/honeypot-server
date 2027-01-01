<?php

/**
 * Drupal administration (Claro with the toolbar).
 *
 * Variables: see parts/setup.php, plus $request_path, $upload_failed
 */

require __DIR__ . '/parts/setup.php';

$sections = [
    'content'    => ['Content', 'Find and manage content.'],
    'structure'  => ['Structure', 'Administer blocks, content types, menus, etc.'],
    'appearance' => ['Appearance', 'Select and configure themes.'],
    'modules'    => ['Extend', 'Add and install modules to extend site functionality.'],
    'config'     => ['Configuration', 'Administer settings.'],
    'people'     => ['People', 'Manage user accounts, roles, and permissions.'],
    'reports'    => ['Reports', 'View reports, updates, and errors.'],
    'help'       => ['Help', 'Reference for usage, configuration, and modules.'],
];
$current = trim((string) ($request_path ?? '/admin'), '/');
$section = explode('/', $current)[1] ?? '';
$title = $sections[$section][0] ?? 'Administration';
$modules = [
    'Block'        => 'Controls the visual building blocks a page is constructed with.',
    'CKEditor 5'   => 'Provides the CKEditor 5 rich text editor.',
    'Comment'      => 'Allows users to comment on content.',
    'Contact'      => 'Enables site-wide and personal contact forms.',
    'JSON:API'     => 'Exposes entities as a JSON:API-specification-compliant web API.',
    'Node'         => 'Manages the creation, configuration, and display of the main site content.',
    'Path'         => 'Allows users to create custom URL aliases for existing system paths.',
    'Search'       => 'Allows users to create search pages based on plugins provided by other modules.',
    'Views'        => 'Creates customized lists and queries from your database.',
];
?>
<!DOCTYPE html>
<html lang="en" dir="ltr">
  <head>
    <meta charset="utf-8" />
<meta name="Generator" content="<?php echo $generator; ?>" />
<meta name="MobileOptimized" content="width" />
<meta name="HandheldFriendly" content="true" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<link rel="icon" href="/core/misc/favicon.ico" type="image/vnd.microsoft.icon" />
    <title><?php echo $title; ?> | <?php echo $siteName; ?></title>
    <style media="all">
*,*::before,*::after{box-sizing:border-box}body{background:#fff;color:#232429;font-family:BlinkMacSystemFont,-apple-system,"Segoe UI",Roboto,Oxygen-Sans,Ubuntu,Cantarell,"Helvetica Neue",sans-serif;font-size:16px;line-height:1.5;margin:0}a{color:#003ecc}a:hover{color:#0036b1}:focus-visible{outline:3px solid #26a769;outline-offset:2px}.visually-hidden{clip-path:inset(50%);height:1px;overflow:hidden;position:absolute!important;white-space:nowrap;width:1px}.visually-hidden.focusable:focus{background:#fff;clip-path:none;height:auto;padding:8px;width:auto;z-index:600}
.toolbar{font-family:"Source Sans Pro","Lucida Grande",Verdana,sans-serif;font-size:13px}.toolbar-bar{background:#0f0f0f;display:flex}.toolbar-bar>.toolbar-tab>a{color:#fff;display:block;font-weight:700;line-height:40px;padding:0 16px;text-decoration:none}.toolbar-bar>.toolbar-tab>a:hover{text-decoration:underline}.toolbar-bar>.toolbar-tab>a.is-active{background:#fff;color:#000}.toolbar-tray{background:#fff;border-bottom:1px solid #aaa;box-shadow:0 0 3px 1px rgba(0,0,0,.33)}.toolbar-menu{display:flex;flex-wrap:wrap;list-style:none;margin:0;padding:0}.toolbar-menu a{border-right:1px solid #ddd;color:#565656;display:block;line-height:39px;padding:0 18px;text-decoration:none}.toolbar-menu a:hover{color:#000;text-decoration:underline}
.content-header{background:#f3f4f9;margin-bottom:32px;padding:24px 0}.layout-container{margin-inline:24px}.page-title{font-size:32px;line-height:1.3;margin:4px 0 0}.breadcrumb__link{color:#232429;font-size:13px;font-weight:700;text-decoration:none}.admin-list{margin:0}.admin-item{border-bottom:1px solid #d3d4d9;padding:16px 0 16px 48px;position:relative}.admin-item::before{border:solid #003ecc;border-width:2px 2px 0 0;content:"";height:8px;left:26px;position:absolute;top:24px;transform:rotate(45deg);width:8px}.admin-item__link{font-weight:700;text-decoration:none}.admin-item__description{color:#55565b;margin:4px 0 0}.table-scroll{overflow-x:auto}table{border-collapse:collapse;width:100%}th{background:#f3f4f9;font-size:14px;text-align:left}th,td{border-bottom:1px solid #d3d4d9;padding:14px 16px;vertical-align:top}.button{background:#003ecc;border-radius:2px;color:#fff;display:inline-block;font-weight:700;margin-bottom:24px;padding:12px 24px;text-decoration:none}.button:hover{background:#0036b1;color:#fff}.messages--error{background:#353641;border-left:8px solid #dc2323;border-radius:2px;color:#fff;margin-bottom:24px;padding:16px 24px}
@media(min-width:61rem){.layout-container{margin-inline:48px}}
    </style>
  </head>
  <body class="user-logged-in path-admin">
        <a href="#main-content" class="visually-hidden focusable skip-link">Skip to main content</a>
    <div id="toolbar-administration" role="group" aria-label="Site administration toolbar" data-drupal-claro-processed-toolbar class="toolbar claro-toolbar">
      <nav id="toolbar-bar" role="navigation" aria-label="Toolbar items" class="toolbar-bar clearfix">
        <div class="home-toolbar-tab toolbar-tab"><a href="/" class="toolbar-icon toolbar-icon-escape-admin toolbar-item" title="Return to site content" data-toolbar-escape-admin>Back to site</a></div>
        <div class="toolbar-tab"><a href="/admin" class="toolbar-icon toolbar-icon-menu trigger toolbar-item is-active" title="Admin menu" id="toolbar-item-administration">Manage</a></div>
        <div class="toolbar-tab"><a href="/user/1" class="toolbar-icon toolbar-icon-user trigger toolbar-item" title="My account" id="toolbar-item-user">admin</a></div>
      </nav>
      <div id="toolbar-item-administration-tray" class="toolbar-tray toolbar-tray-horizontal is-active"><nav class="toolbar-lining clearfix" role="navigation" aria-label="Administration menu"><div class="toolbar-menu-administration"><ul class="toolbar-menu claro-toolbar-menu"><?php foreach ($sections as $slug => [$label, $description]): ?><li class="menu-item"><a href="/admin/<?php echo $slug; ?>" title="<?php echo $description; ?>" id="toolbar-link-admin-<?php echo $slug; ?>"<?php echo $slug === $section ? ' aria-current="true"' : ''; ?>><?php echo $label; ?></a></li><?php endforeach; ?></ul></div></nav></div>
    </div>
      <div class="page-wrapper dialog-off-canvas-main-canvas" data-off-canvas-main-canvas>
  <main>
  <div class="visually-hidden"><a id="main-content" tabindex="-1"></a></div>
  <header class="content-header clearfix"><div class="layout-container">
    <div class="region region-breadcrumb"><nav class="breadcrumb" aria-label="Breadcrumb"><a href="/" class="breadcrumb__link">Home</a><?php echo $section !== '' ? ' &rsaquo; <a href="/admin" class="breadcrumb__link">Administration</a>' : ''; ?></nav></div>
    <div class="region region-header"><div id="block-claro-page-title" class="block block-core block-page-title-block"><h1 class="page-title"><?php echo $title; ?></h1></div></div>
  </div></header>
  <div class="layout-container"><div class="page-content clearfix"><div class="region region-content"><div id="block-claro-content" class="block block-system block-system-main-block">
<?php if (!empty($upload_failed)): ?>
    <div class="messages messages--error" role="alert"><h2 class="visually-hidden">Error message</h2>The specified file could not be uploaded. Only files with the following extensions are allowed: <em class="placeholder">txt</em>.</div>
<?php endif; ?>
<?php if ($section === 'content'): ?>
    <div class="table-scroll"><table class="views-table views-view-table"><thead><tr><th scope="col">Title</th><th scope="col">Content type</th><th scope="col">Author</th><th scope="col">Status</th><th scope="col">Updated</th></tr></thead><tbody>
<?php foreach ($entries as $item): ?>
      <tr><td><a href="<?php echo $e($item['url']); ?>"><?php echo $e($item['title']); ?></a></td><td><?php echo $item['content_type'] === 'page' ? 'Basic page' : 'Article'; ?></td><td><a href="/user/1"><?php echo $e($item['author']); ?></a></td><td>Published</td><td><?php echo date('m/d/Y - H:i', strtotime($item['published_date']) ?: 0); ?></td></tr>
<?php endforeach; ?>
    </tbody></table></div>
<?php elseif ($section === 'people'): ?>
    <div class="table-scroll"><table class="views-table views-view-table"><thead><tr><th scope="col">Username</th><th scope="col">Status</th><th scope="col">Roles</th></tr></thead><tbody>
      <tr><td><a href="/user/1">admin</a></td><td>Active</td><td>Administrator</td></tr>
      <tr><td><a href="/user/2">editor</a></td><td>Active</td><td>Content editor</td></tr>
    </tbody></table></div>
<?php elseif ($section === 'modules'): ?>
    <div class="table-scroll"><table class="package-listing"><thead><tr><th scope="col">Name</th><th scope="col">Description</th></tr></thead><tbody>
<?php foreach ($modules as $name => $description): ?>
      <tr><td><strong><?php echo $name; ?></strong></td><td><?php echo $description; ?></td></tr>
<?php endforeach; ?>
    </tbody></table></div>
<?php elseif ($section === ''): ?>
    <dl class="admin-list">
<?php foreach ($sections as $slug => [$label, $description]): ?>
      <div class="admin-item"><dt class="admin-item__title"><a href="/admin/<?php echo $slug; ?>" title="<?php echo $description; ?>" class="admin-item__link"><?php echo $label; ?></a></dt><dd class="admin-item__description"><?php echo $description; ?></dd></div>
<?php endforeach; ?>
    </dl>
<?php else: ?>
    <p>You do not have any administrative items.</p>
<?php endif; ?>
  </div></div></div></div>
  </main>
  </div>
    <script type="application/json" data-drupal-selector="drupal-settings-json"><?php echo $settings($current, true, false, 1); ?></script>
  </body>
</html>
