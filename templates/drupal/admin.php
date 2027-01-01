<?php

/**
 * Drupal administration (Claro with the toolbar).
 *
 * Variables: see parts/setup.php, plus $request_path, $upload_failed
 */

require __DIR__ . '/parts/setup.php';

$sections = [
    'content'    => [$t('Content', 'Inhalt'), $t('Find and manage content.', 'Inhalte suchen und verwalten.')],
    'structure'  => [$t('Structure', 'Struktur'), $t('Administer blocks, content types, menus, etc.', 'Blöcke, Inhaltstypen, Menüs usw. verwalten.')],
    'appearance' => [$t('Appearance', 'Design'), $t('Select and configure themes.', 'Themes auswählen und konfigurieren.')],
    'modules'    => [$t('Extend', 'Erweitern'), $t('Add and install modules to extend site functionality.', 'Module hinzufügen und installieren, um die Website zu erweitern.')],
    'config'     => [$t('Configuration', 'Konfiguration'), $t('Administer settings.', 'Einstellungen verwalten.')],
    'people'     => [$t('People', 'Benutzer'), $t('Manage user accounts, roles, and permissions.', 'Benutzerkonten, Rollen und Berechtigungen verwalten.')],
    'reports'    => [$t('Reports', 'Berichte'), $t('View reports, updates, and errors.', 'Berichte, Aktualisierungen und Fehler ansehen.')],
    'help'       => [$t('Help', 'Hilfe'), $t('Reference for usage, configuration, and modules.', 'Nachschlagewerk zu Nutzung, Konfiguration und Modulen.')],
];
$current = trim((string) ($request_path ?? '/admin'), '/');
$user_id = ($current_user ?? 'admin') === $second_user ? 2 : 1;
$section = explode('/', $current)[1] ?? '';
$title = $sections[$section][0] ?? $t('Administration', 'Verwaltung');
$modules = [
    'Block'        => $t('Controls the visual building blocks a page is constructed with.', 'Steuert die Blöcke, aus denen eine Seite aufgebaut ist.'),
    'CKEditor 5'   => $t('Provides the CKEditor 5 rich text editor.', 'Stellt den Texteditor CKEditor 5 bereit.'),
    'Comment'      => $t('Allows users to comment on content.', 'Ermöglicht es Benutzern, Inhalte zu kommentieren.'),
    'Contact'      => $t('Enables site-wide and personal contact forms.', 'Ermöglicht Kontaktformulare für die Website und für Benutzer.'),
    'JSON:API'     => $t('Exposes entities as a JSON:API-specification-compliant web API.', 'Stellt Entitäten über eine Web-API nach der JSON:API-Spezifikation bereit.'),
    'Node'         => $t('Manages the creation, configuration, and display of the main site content.', 'Verwaltet das Erstellen, Konfigurieren und Anzeigen der Hauptinhalte.'),
    'Path'         => $t('Allows users to create custom URL aliases for existing system paths.', 'Ermöglicht eigene URL-Aliase für vorhandene Systempfade.'),
    'Search'       => $t('Allows users to create search pages based on plugins provided by other modules.', 'Ermöglicht Suchseiten auf Basis der Plugins anderer Module.'),
    'Views'        => $t('Creates customized lists and queries from your database.', 'Erstellt eigene Listen und Abfragen aus der Datenbank.'),
];
?>
<!DOCTYPE html>
<html lang="<?php echo $lang; ?>" dir="ltr">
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
        <a href="#main-content" class="visually-hidden focusable skip-link"><?php echo $t('Skip to main content', 'Direkt zum Inhalt'); ?></a>
    <div id="toolbar-administration" role="group" aria-label="<?php echo $t('Site administration toolbar', 'Verwaltungsleiste'); ?>" data-drupal-claro-processed-toolbar class="toolbar claro-toolbar">
      <nav id="toolbar-bar" role="navigation" aria-label="<?php echo $t('Toolbar items', 'Einträge der Leiste'); ?>" class="toolbar-bar clearfix">
        <div class="home-toolbar-tab toolbar-tab"><a href="/" class="toolbar-icon toolbar-icon-escape-admin toolbar-item" title="<?php echo $t('Return to site content', 'Zurück zum Inhalt der Website'); ?>" data-toolbar-escape-admin><?php echo $t('Back to site', 'Zurück zur Website'); ?></a></div>
        <div class="toolbar-tab"><a href="/admin" class="toolbar-icon toolbar-icon-menu trigger toolbar-item is-active" title="<?php echo $t('Admin menu', 'Verwaltungsmenü'); ?>" id="toolbar-item-administration"><?php echo $t('Manage', 'Verwalten'); ?></a></div>
        <div class="toolbar-tab"><a href="/user/<?php echo $user_id; ?>" class="toolbar-icon toolbar-icon-user trigger toolbar-item" title="<?php echo $t('My account', 'Mein Benutzerkonto'); ?>" id="toolbar-item-user"><?php echo $e($current_user ?? 'admin'); ?></a></div>
      </nav>
      <div id="toolbar-item-administration-tray" class="toolbar-tray toolbar-tray-horizontal is-active"><nav class="toolbar-lining clearfix" role="navigation" aria-label="<?php echo $t('Administration menu', 'Verwaltungsmenü'); ?>"><div class="toolbar-menu-administration"><ul class="toolbar-menu claro-toolbar-menu"><?php foreach ($sections as $slug => [$label, $description]): ?><li class="menu-item"><a href="/admin/<?php echo $slug; ?>" title="<?php echo $description; ?>" id="toolbar-link-admin-<?php echo $slug; ?>"<?php echo $slug === $section ? ' aria-current="true"' : ''; ?>><?php echo $label; ?></a></li><?php endforeach; ?></ul></div></nav></div>
    </div>
      <div class="page-wrapper dialog-off-canvas-main-canvas" data-off-canvas-main-canvas>
  <main>
  <div class="visually-hidden"><a id="main-content" tabindex="-1"></a></div>
  <header class="content-header clearfix"><div class="layout-container">
    <div class="region region-breadcrumb"><nav class="breadcrumb" aria-label="<?php echo $t('Breadcrumb', 'Pfadnavigation'); ?>"><a href="/" class="breadcrumb__link"><?php echo $t('Home', 'Startseite'); ?></a><?php echo $section !== '' ? ' &rsaquo; <a href="/admin" class="breadcrumb__link">' . $t('Administration', 'Verwaltung') . '</a>' : ''; ?></nav></div>
    <div class="region region-header"><div id="block-claro-page-title" class="block block-core block-page-title-block"><h1 class="page-title"><?php echo $title; ?></h1></div></div>
  </div></header>
  <div class="layout-container"><div class="page-content clearfix"><div class="region region-content"><div id="block-claro-content" class="block block-system block-system-main-block">
<?php if (!empty($upload_failed)): ?>
    <div class="messages messages--error" role="alert"><h2 class="visually-hidden"><?php echo $t('Error message', 'Fehlermeldung'); ?></h2><?php echo $t('The specified file could not be uploaded. Only files with the following extensions are allowed:', 'Die angegebene Datei konnte nicht hochgeladen werden. Nur Dateien mit den folgenden Erweiterungen sind erlaubt:'); ?> <em class="placeholder">txt</em>.</div>
<?php endif; ?>
<?php if ($section === 'content'): ?>
    <div class="table-scroll"><table class="views-table views-view-table"><thead><tr><th scope="col"><?php echo $t('Title', 'Titel'); ?></th><th scope="col"><?php echo $t('Content type', 'Inhaltstyp'); ?></th><th scope="col"><?php echo $t('Author', 'Autor'); ?></th><th scope="col">Status</th><th scope="col"><?php echo $t('Updated', 'Aktualisiert'); ?></th></tr></thead><tbody>
<?php foreach ($entries as $item): ?>
      <tr><td><a href="<?php echo $e($item['url']); ?>"><?php echo $e($item['title']); ?></a></td><td><?php echo $item['content_type'] === 'page' ? $t('Basic page', 'Einfache Seite') : $t('Article', 'Artikel'); ?></td><td><a href="/user/1"><?php echo $e($item['author']); ?></a></td><td><?php echo $t('Published', 'Veröffentlicht'); ?></td><td><?php echo date($t('m/d/Y - H:i', 'd.m.Y - H:i'), strtotime($item['published_date']) ?: 0); ?></td></tr>
<?php endforeach; ?>
    </tbody></table></div>
<?php elseif ($section === 'people'): ?>
    <div class="table-scroll"><table class="views-table views-view-table"><thead><tr><th scope="col"><?php echo $t('Username', 'Benutzername'); ?></th><th scope="col">Status</th><th scope="col"><?php echo $t('Roles', 'Rollen'); ?></th></tr></thead><tbody>
      <tr><td><a href="/user/1">admin</a></td><td><?php echo $t('Active', 'Aktiv'); ?></td><td>Administrator</td></tr>
      <tr><td><a href="/user/2"><?php echo $e($second_user); ?></a></td><td><?php echo $t('Active', 'Aktiv'); ?></td><td>Administrator</td></tr>
    </tbody></table></div>
<?php elseif ($section === 'modules'): ?>
    <div class="table-scroll"><table class="package-listing"><thead><tr><th scope="col">Name</th><th scope="col"><?php echo $t('Description', 'Beschreibung'); ?></th></tr></thead><tbody>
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
    <p><?php echo $t('You do not have any administrative items.', 'Es gibt keine Verwaltungseinträge.'); ?></p>
<?php endif; ?>
  </div></div></div></div>
  </main>
  </div>
    <script type="application/json" data-drupal-selector="drupal-settings-json"><?php echo $settings($current, true, false, $user_id); ?></script>
  </body>
</html>
