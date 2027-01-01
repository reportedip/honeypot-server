<?php

/**
 * Shared values and helpers of the Joomla pages.
 *
 * Templates are included inside a closure, so everything defined here is local
 * to the page that requires it.
 *
 * Variables in: $site_name, $site_url, $language, $content_language, $site_content
 */

$e = static fn ($value): string => htmlspecialchars((string) $value, ENT_QUOTES, 'UTF-8');

$base = rtrim((string) ($site_url ?? ''), '/');
$isGerman = ($content_language ?? 'en') === 'de';
$t = static fn (string $en, string $de): string => $isGerman ? $de : $en;
$siteName = $e($site_name ?? '');
$lang = $e(strtolower($language ?? 'en-GB'));
$token = bin2hex(random_bytes(16));
$tokenField = '<input type="hidden" name="' . $token . '" value="1">';

$date = static function (string $value) use ($isGerman): string {
    $time = strtotime($value) ?: 0;
    if (!$isGerman) {
        return date('d F Y', $time);
    }
    $months = ['Januar', 'Februar', 'März', 'April', 'Mai', 'Juni', 'Juli', 'August', 'September', 'Oktober', 'November', 'Dezember'];

    return date('d. ', $time) . $months[(int) date('n', $time) - 1] . date(' Y', $time);
};

$entries = $site_content ?? [];
$posts = array_values(array_filter($entries, static fn (array $entry): bool => $entry['content_type'] === 'post'));
$pages = array_values(array_filter($entries, static fn (array $entry): bool => $entry['content_type'] === 'page'));

// Same structure as Joomla\CMS\Document\HtmlDocument prints it.
$scriptOptions = static fn (string $path = ''): string => json_encode([
    'joomla.jtext' => [
        'JSHOWPASSWORD' => $t('Show Password', 'Passwort anzeigen'),
        'JHIDEPASSWORD' => $t('Hide Password', 'Passwort ausblenden'),
        'ERROR' => $t('Error', 'Fehler'),
        'MESSAGE' => $t('Message', 'Nachricht'),
        'NOTICE' => $t('Notice', 'Hinweis'),
        'WARNING' => $t('Warning', 'Warnung'),
        'JCLOSE' => $t('Close', 'Schließen'),
        'JOK' => 'OK',
        'JOPEN' => $t('Open', 'Öffnen'),
    ],
    'system.paths' => ['root' => '', 'rootFull' => $base . '/', 'base' => $path, 'baseFull' => $base . $path . '/'],
    'csrf.token' => $token,
], JSON_HEX_TAG | JSON_HEX_AMP | JSON_INVALID_UTF8_SUBSTITUTE);

// Article details block.
$articleInfo = static fn (array $item): string => '<dl class="article-info text-muted">
    <dt class="article-info-term">' . $t('Details', 'Details') . '</dt>
    <dd class="createdby"><span class="icon-user icon-fw" aria-hidden="true"></span> ' . $t('Written by:', 'Geschrieben von:') . ' <span>' . $e($item['author']) . '</span></dd>
    <dd class="category-name"><span class="icon-folder-open icon-fw" aria-hidden="true"></span> ' . $t('Category:', 'Kategorie:') . ' ' . $e($item['category'] ?: $t('Uncategorised', 'Allgemein')) . '</dd>
    <dd class="published"><span class="icon-calendar icon-fw" aria-hidden="true"></span> <time datetime="' . date('c', strtotime($item['published_date']) ?: 0) . '">' . $t('Published:', 'Veröffentlicht:') . ' ' . $date($item['published_date']) . '</time></dd>
</dl>';

// Renders one labelled field of a component form.
$field = static function (string $type, string $name, string $label, string $attributes = '') use ($t): string {
    $id = trim(str_replace(['[', ']'], '_', $name), '_');
    $input = $type === 'textarea'
        ? '<textarea name="' . $name . '" id="' . $id . '" cols="50" rows="10" class="form-control required" required></textarea>'
        : '<input type="' . $type . '" name="' . $name . '" id="' . $id . '" class="form-control required" size="30" required ' . $attributes . '>';

    return '<div class="control-group"><div class="control-label"><label id="' . $id . '-lbl" for="' . $id . '" class="required">' . $label
        . '<span class="star" aria-hidden="true">&#160;*</span></label></div><div class="controls">' . $input . "</div></div>\n";
};

$alert = static fn (string $type, string $text): string => '<div class="alert alert-' . $type . '" role="alert"><div class="alert-message">' . $text . '</div></div>';
