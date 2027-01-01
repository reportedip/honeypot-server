<?php

/**
 * Drupal "page not found".
 *
 * Variables: see parts/setup.php
 */

require __DIR__ . '/parts/setup.php';

$pageTitle = $headTitle = $t('Page not found', 'Seite nicht gefunden');
$currentPath = 'system/404';
$bodyClass = '';

require __DIR__ . '/parts/header.php';

echo $t('The requested page could not be found.', 'Die angeforderte Seite konnte nicht gefunden werden.');

require __DIR__ . '/parts/footer.php';
