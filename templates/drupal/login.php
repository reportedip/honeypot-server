<?php

/**
 * Drupal login, registration and password reset.
 *
 * Drupal renders them in the front theme, not in the administration theme.
 *
 * Variables: see parts/setup.php, plus
 * $errors (codes, see LoginTrap), $username_value, $request_path, $is_registration_page, $registration_success
 */

require __DIR__ . '/parts/setup.php';

$tabs = [
    'user/login'    => $t('Log in', 'Anmelden'),
    'user/register' => $t('Create new account', 'Neues Benutzerkonto erstellen'),
    'user/password' => $t('Reset your password', 'Passwort zurücksetzen'),
];
$currentPath = match (true) {
    !empty($is_registration_page)                                => 'user/register',
    str_starts_with((string) ($request_path ?? ''), '/user/password') => 'user/password',
    default                                                      => 'user/login',
};
$pageTitle = $headTitle = $tabs[$currentPath];
$bodyClass = 'path-user';
$failed = !empty($errors);

$status = match (true) {
    !empty($registration_success) => $message('status', $t(
        'A welcome message with further instructions has been sent to your email address.',
        'Eine Willkommensnachricht mit weiteren Anweisungen wurde an Ihre E-Mail-Adresse gesendet.'
    )),
    $failed && $currentPath === 'user/password' => $message('status', $t(
        'If <em class="placeholder">' . $e($username_value ?? '') . '</em> is a valid account, an email will be sent with instructions to reset your password.',
        'Wenn <em class="placeholder">' . $e($username_value ?? '') . '</em> ein gültiges Konto ist, wird eine E-Mail mit einer Anleitung zum Zurücksetzen des Passworts gesendet.'
    )),
    $failed => $message('error', $t('Unrecognized username or password.', 'Unbekannter Benutzername oder falsches Passwort.')
        . ' <a href="/user/password">' . $t('Forgot your password?', 'Passwort vergessen?') . '</a>'),
    default => null,
};
$nameAttributes = 'autocorrect="none" autocapitalize="none" spellcheck="false" autocomplete="username"';

require __DIR__ . '/parts/header.php';
?>
<?php if ($currentPath === 'user/register'): ?>
<form class="user-register-form user-form" data-user-info-from-browser data-drupal-selector="user-register-form" action="/user/register" method="post" id="user-register-form" accept-charset="UTF-8">
<?php echo $field('email', 'mail', $t('Email address', 'E-Mail-Adresse'), '', 'autocomplete="email"'),
    $field('text', 'name', $t('Username', 'Benutzername'), '', $nameAttributes),
    $formEnd('user_register_form', $t('Create new account', 'Neues Benutzerkonto erstellen')); ?>
</form>
<?php elseif ($currentPath === 'user/password'): ?>
<form class="user-pass" data-drupal-selector="user-pass" action="/user/password" method="post" id="user-pass" accept-charset="UTF-8">
<?php echo $field('text', 'name', $t('Username or email address', 'Benutzername oder E-Mail-Adresse'), '', $nameAttributes); ?>
<p><?php echo $t('Password reset instructions will be sent to your registered email address.', 'Die Anleitung zum Zurücksetzen des Passworts wird an Ihre hinterlegte E-Mail-Adresse gesendet.'); ?></p>
<?php echo $formEnd('user_pass', $t('Submit', 'Absenden')); ?>
</form>
<?php else: ?>
<form class="user-login-form" data-drupal-selector="user-login-form" action="/user/login" method="post" id="user-login-form" accept-charset="UTF-8">
<?php echo $field('text', 'name', $t('Username', 'Benutzername'), (string) ($username_value ?? ''), $nameAttributes . ' autofocus="autofocus"'),
    $field('password', 'pass', $t('Password', 'Passwort'), '', 'autocomplete="current-password"'),
    $formEnd('user_login_form', $t('Log in', 'Anmelden')); ?>
</form>
<?php endif; ?>
<?php require __DIR__ . '/parts/footer.php'; ?>
