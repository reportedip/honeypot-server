<?php

/**
 * Drupal "page not found" and "access denied".
 *
 * Variables: see parts/setup.php, plus $is_denied
 */

require __DIR__ . '/parts/setup.php';

$isDenied = !empty($is_denied);
$pageTitle = $headTitle = $isDenied ? $t('Access denied', 'Zugriff verweigert') : $t('Page not found', 'Seite nicht gefunden');
$currentPath = $isDenied ? 'system/403' : 'system/404';
$bodyClass = '';

require __DIR__ . '/parts/header.php';

echo $isDenied
    ? $t('You are not authorized to access this page.', 'Sie haben keine Zugriffsberechtigung für diese Seite.')
    : $t('The requested page could not be found.', 'Die angeforderte Seite konnte nicht gefunden werden.');

require __DIR__ . '/parts/footer.php';
