<?php
/**
 * Document head of every panel page and of the installer.
 *
 * Styles are included inline on purpose: a style sheet with its own address
 * would be fetchable without login and give the honeypot away.
 *
 * Variables: $page_title, $nonce, $neutral (set: page must not show the brand)
 */

use ReportedIp\Honeypot\Admin\Html;

?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="robots" content="noindex, nofollow">
    <title><?= Html::e($page_title) ?></title>
    <?php if (!isset($neutral)): ?>
    <link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64' fill='%234F46E5'%3E%3Crect x='4.75' y='23.5' width='17' height='17' rx='2.5'/%3E%3Crect x='17.25' y='36' width='17' height='17' rx='2.5'/%3E%3Crect x='29.75' y='23.5' width='17' height='17' rx='2.5'/%3E%3Crect x='42.25' y='11' width='17' height='17' rx='2.5'/%3E%3C/svg%3E">
    <?php endif; ?>
    <style nonce="<?= Html::e($nonce) ?>">
<?php readfile(__DIR__ . '/assets/outfit.css'); ?>
<?php readfile(__DIR__ . '/assets/panel.css'); ?>
    </style>
</head>
