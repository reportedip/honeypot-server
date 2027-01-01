<?php

/**
 * Shared values and helpers of the Drupal front pages.
 *
 * Templates are included inside a closure, so everything defined here is local
 * to the page that requires it.
 *
 * Variables in: $site_name, $site_url, $language, $content_language, $site_content
 */

use ReportedIp\Honeypot\Core\SiteSeed;
use ReportedIp\Honeypot\Profile\CmsVersion;

$e = static fn ($value): string => htmlspecialchars((string) $value, ENT_QUOTES, 'UTF-8');

$base = rtrim((string) ($site_url ?? ''), '/');
$isGerman = ($content_language ?? 'en') === 'de';
$t = static fn (string $en, string $de): string => $isGerman ? $de : $en;
$siteName = $e($site_name ?? '');
$lang = $e($language ?? 'en');

// Drupal only ever shows the major version.
$generator = 'Drupal ' . (int) CmsVersion::DRUPAL . ' (https://www.drupal.org)';

$date = static function (string $value) use ($isGerman): string {
    $time = strtotime($value) ?: 0;
    if (!$isGerman) {
        return date('j F Y', $time);
    }
    $months = ['Januar', 'Februar', 'März', 'April', 'Mai', 'Juni', 'Juli', 'August', 'September', 'Oktober', 'November', 'Dezember'];

    return date('j. ', $time) . $months[(int) date('n', $time) - 1] . date(' Y', $time);
};

$formId = static fn (): string => 'form-' . strtr(rtrim(base64_encode(random_bytes(32)), '='), '+/', '-_');

$entries = $site_content ?? [];
$posts = array_values(array_filter($entries, static fn (array $entry): bool => $entry['content_type'] === 'post'));
$pages = array_values(array_filter($entries, static fn (array $entry): bool => $entry['content_type'] === 'page'));

// Same flags as Drupal\Component\Serialization\Json.
$settings = static fn (string $path, bool $isAdmin = false, bool $isFront = false, int $uid = 0): string => json_encode([
    'path' => [
        'baseUrl' => '/',
        'pathPrefix' => '',
        'currentPath' => $path,
        'currentPathIsAdmin' => $isAdmin,
        'isFront' => $isFront,
        'currentLanguage' => $language ?? 'en',
    ],
    'pluralDelimiter' => "\u{3}",
    'suppressDeprecationErrors' => true,
    'ajaxTrustedUrl' => ['/search/node' => true],
    'user' => ['uid' => $uid, 'permissionsHash' => SiteSeed::hex('permissions-' . $uid)],
], JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_AMP | JSON_HEX_QUOT | JSON_INVALID_UTF8_SUBSTITUTE);

// Renders one labelled form element.
$field = static function (string $type, string $name, string $label, string $value = '', string $attributes = '') use ($e): string {
    $id = 'edit-' . trim(preg_replace('/[^a-z0-9]+/', '-', $name), '-');
    $class = trim(preg_replace('/[^a-z0-9]+/', '-', $name), '-');
    $input = $type === 'textarea'
        ? '<div><textarea class="js-text-full text-full form-textarea required resize-vertical form-element form-element--type-textarea form-element--api-textarea" data-drupal-selector="' . $id . '" id="' . $id . '" name="' . $name . '" rows="12" cols="60" required="required"></textarea></div>'
        : '<input ' . $attributes . ' data-drupal-selector="' . $id . '" type="' . $type . '" id="' . $id . '" name="' . $name . '" value="' . $e($value) . '" size="60" maxlength="254" class="form-' . $type . ' required form-element form-element--type-' . $type . '" required="required" />';

    return '<div class="js-form-item form-item js-form-type-' . $type . ' form-item-' . $class . ' js-form-item-' . $class . '"><label for="' . $id . '" class="form-item__label js-form-required form-required">' . $label . '</label>' . $input . '</div>' . "\n";
};

// Renders hidden ids and the submit button that end every form.
$formEnd = static function (string $id, string $submit) use ($formId): string {
    $build = $formId();

    return '<input autocomplete="off" data-drupal-selector="' . strtolower($build) . '" type="hidden" name="form_build_id" value="' . $build . '" />' . "\n"
        . '<input data-drupal-selector="edit-' . str_replace('_', '-', $id) . '" type="hidden" name="form_id" value="' . $id . '" />' . "\n"
        . '<div data-drupal-selector="edit-actions" class="form-actions js-form-wrapper form-wrapper" id="edit-actions"><input class="button--primary button js-form-submit form-submit" data-drupal-selector="edit-submit" type="submit" id="edit-submit" name="op" value="' . $submit . '" />' . "\n</div>\n";
};

// Renders a status or error message.
$message = static fn (string $type, string $html): string => '<div data-drupal-messages class="messages-list"><div class="messages__wrapper layout-container"><div class="messages-list__item messages messages--' . $type . '" data-drupal-selector="messages" role="contentinfo" aria-label="' . ($type === 'error' ? $t('Error message', 'Fehlermeldung') : $t('Status message', 'Statusmeldung')) . '"><div class="messages__container" data-drupal-selector="messages-container"' . ($type === 'error' ? ' role="alert"' : '') . '><div class="messages__content">' . $html . '</div></div></div></div></div>';
