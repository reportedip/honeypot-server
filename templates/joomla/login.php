<?php

/**
 * Joomla administrator login (Atum) and the member forms of the site (Cassiopeia).
 *
 * Variables: see parts/setup.php, plus
 * $errors (codes, see LoginTrap), $request_path, $request_query, $is_registration_page, $registration_success
 */

require __DIR__ . '/parts/setup.php';

$failed = !empty($errors);
$mismatch = $t(
    'Username and password do not match or you do not have an account yet.',
    'Benutzername und Passwort falsch oder das Benutzerkonto existiert noch nicht.'
);

if (!str_starts_with((string) ($request_path ?? ''), '/administrator')) {
    $view = match (true) {
        !empty($is_registration_page) => 'registration',
        default => preg_match('#/(reset|remind)/?$#', (string) ($request_path ?? ''), $match) ? $match[1] : ($request_query['view'] ?? 'login'),
    };
    $view = in_array($view, ['registration', 'reset', 'remind'], true) ? $view : 'login';
    $pageTitle = match ($view) {
        'registration' => $t('User Registration', 'Benutzerregistrierung'),
        'reset'        => $t('Forgot your password?', 'Passwort vergessen?'),
        'remind'       => $t('Forgot your username?', 'Benutzername vergessen?'),
        default        => $t('Log in', 'Anmelden'),
    };
    $bodyClass = 'com_users wrapper-static view-' . $view . ' no-layout no-task itemid-101 has-sidebar-right';
    $notice = match (true) {
        !empty($registration_success) => $alert('success', $t(
            'Your account has been created and an activation link has been sent to the email address you entered.',
            'Ihr Benutzerkonto wurde angelegt. Ein Aktivierungslink wurde an die angegebene E-Mail-Adresse gesendet.'
        )),
        $failed && $view === 'login' => $alert('warning', $mismatch),
        $failed => $alert('success', $t(
            'If the email address you entered is registered on this site you will shortly receive an email with further instructions.',
            'Wenn die angegebene E-Mail-Adresse auf dieser Website registriert ist, erhalten Sie in Kürze eine E-Mail mit weiteren Anweisungen.'
        )),
        default => '',
    };

    require __DIR__ . '/parts/header.php';
    ?>
<div class="com-users-<?php echo $view === 'remind' ? 'reset' : $view; ?> <?php echo $view; ?>">
	<div class="page-header"><h1><?php echo $pageTitle; ?></h1></div>
<?php if ($view === 'registration'): ?>
	<form id="member-registration" action="/index.php/component/users/registration?task=registration.register" method="post" class="com-users-registration__form form-validate">
		<fieldset>
			<?php echo $field('text', 'jform[name]', $t('Name', 'Name'), 'autocomplete="name"'),
                $field('text', 'jform[username]', $t('Username', 'Benutzername'), 'autocomplete="username"'),
                $field('password', 'jform[password1]', $t('Password', 'Passwort'), 'autocomplete="new-password"'),
                $field('password', 'jform[password2]', $t('Confirm Password', 'Passwort bestätigen'), 'autocomplete="new-password"'),
                $field('email', 'jform[email1]', $t('Email Address', 'E-Mail-Adresse'), 'autocomplete="email"'); ?>
		</fieldset>
		<button type="submit" class="com-users-registration__register btn btn-primary validate"><?php echo $t('Register', 'Registrieren'); ?></button>
		<input type="hidden" name="option" value="com_users">
		<input type="hidden" name="task" value="registration.register">
		<?php echo $tokenField; ?>

	</form>
<?php elseif ($view !== 'login'): ?>
	<form id="user-registration" action="/index.php/component/users/<?php echo $view; ?>?task=<?php echo $view === 'reset' ? 'reset.request' : 'remind.remind'; ?>" method="post" class="com-users-<?php echo $view; ?>__form form-validate">
		<fieldset>
			<p><?php echo $t('Please enter the email address for your account.', 'Bitte geben Sie die E-Mail-Adresse Ihres Benutzerkontos ein.'); ?></p>
			<?php echo $field('email', 'jform[email]', $t('Email Address', 'E-Mail-Adresse'), 'autocomplete="email"'); ?>
		</fieldset>
		<button type="submit" class="btn btn-primary validate"><?php echo $t('Submit', 'Absenden'); ?></button>
		<?php echo $tokenField; ?>

	</form>
<?php else: ?>
	<form action="/index.php/component/users/login?task=user.login" method="post" id="com-users-login__form" class="com-users-login__form form-validate form-horizontal well">
		<fieldset>
			<div class="com-users-login__input control-group"><div class="control-label"><label id="username-lbl" for="username" class="required"><?php echo $t('Username', 'Benutzername'); ?><span class="star" aria-hidden="true">&#160;*</span></label></div><div class="controls"><input type="text" name="username" id="username" value="" class="validate-username required form-control" size="25" required autocomplete="username"></div></div>
			<?php echo $field('password', 'password', $t('Password', 'Passwort'), 'autocomplete="current-password"'); ?>
			<button type="submit" class="btn btn-primary"><?php echo $t('Log in', 'Anmelden'); ?></button>
			<input type="hidden" name="return" value="">
			<?php echo $tokenField; ?>

		</fieldset>
	</form>
<?php endif; ?>
</div>
<?php
    require __DIR__ . '/parts/footer.php';

    return;
}
?>
<!DOCTYPE html>
<html lang="<?php echo $lang; ?>" dir="ltr" data-color-scheme-os>
<head>
	<meta charset="utf-8">
	<meta name="viewport" content="width=device-width, initial-scale=1">
	<meta name="generator" content="Joomla! - Open Source Content Management">
	<title><?php echo $siteName; ?> - Administration</title>
	<link href="/media/system/images/joomla-favicon.svg" rel="icon" type="image/svg+xml">
	<link href="/media/system/images/favicon.ico" rel="alternate icon" type="image/vnd.microsoft.icon">
	<style>:root {
		--hue: 214;
		--template-bg-light: #f0f4fb;
		--template-text-dark: #495057;
		--template-text-light: #ffffff;
		--link-color: #2a69b8;
		--template-special-color: #001b4c;
	}</style>
	<?php require __DIR__ . '/parts/admin-styles.php'; ?>

	<script type="application/json" class="joomla-script-options new"><?php echo $scriptOptions('/administrator'); ?></script>
</head>
<body class="admin com_login view-login layout-default">
	<header id="header" class="header d-flex">
		<div class="header-title d-flex"><div class="d-flex align-items-center"><div class="logo">Joomla!</div></div></div>
		<div class="header-items d-flex ms-auto"><div class="header-item"><a href="<?php echo $base; ?>/" class="header-item-content" title="<?php echo $t('Open frontend of', 'Frontend öffnen:'), ' ', $siteName; ?>" target="_blank"><span class="header-item-icon"><span class="icon-external-link-alt" aria-hidden="true"></span></span><span class="header-item-text"><?php echo $siteName; ?></span></a></div></div>
	</header>
	<div id="wrapper" class="wrapper flex-grow-1">
		<div class="container-fluid container-main">
			<section id="content" class="content h-100">
				<div class="login_message"><div id="system-message-container" aria-live="polite"><?php echo $failed ? $alert('warning', $mismatch) : ''; ?></div></div>
				<main class="d-flex justify-content-center align-items-center h-100">
					<div class="login">
						<form class="form-validate" action="/administrator/index.php" method="post" id="form-login">
							<fieldset>
								<legend class="visually-hidden"><?php echo $t('Login Form', 'Anmeldeformular'); ?></legend>
								<div class="form-group"><label for="mod-login-username"><?php echo $t('Username', 'Benutzername'); ?></label><div class="input-group"><input name="username" id="mod-login-username" type="text" class="form-control" value="" required="required" autofocus autocomplete="username"></div></div>
								<div class="form-group"><label for="mod-login-password"><?php echo $t('Password', 'Passwort'); ?></label><div class="input-group"><input name="passwd" id="mod-login-password" type="password" class="form-control input-full" required="required" autocomplete="current-password"><button type="button" class="btn btn-secondary input-password-toggle" aria-label="<?php echo $t('Show Password', 'Passwort anzeigen'); ?>" onclick="var i=this.previousElementSibling;i.type=i.type==='password'?'text':'password'"><svg width="20" height="20" viewBox="0 0 20 20" aria-hidden="true"><path fill="currentColor" fill-rule="evenodd" d="M10 4c4 0 7 3 8.5 6-1.5 3-4.5 6-8.5 6s-7-3-8.5-6C3 7 6 4 10 4zm0 2a4 4 0 1 0 0 8 4 4 0 0 0 0-8zm0 2a2 2 0 1 1 0 4 2 2 0 0 1 0-4z"/></svg></button></div></div>
								<div class="mt-4">
									<button type="submit" id="btn-login-submit" class="btn btn-primary w-100 btn-lg"><?php echo $t('Log in', 'Anmelden'); ?></button>
									<input type="hidden" name="option" value="com_login">
									<input type="hidden" name="task" value="login">
									<input type="hidden" name="return" value="aW5kZXgucGhw">
									<?php echo $tokenField; ?>

								</div>
							</fieldset>
						</form>
						<div class="text-center"><a href="https://docs.joomla.org/Special:MyLanguage/How_do_you_recover_or_reset_your_admin_password%3F" target="_blank" rel="noopener nofollow"><?php echo $t('Forgot your login details?', 'Zugangsdaten vergessen?'); ?></a></div>
					</div>
				</main>
			</section>
		</div>
		<div id="sidebar-wrapper" class="sidebar-wrapper px-3 pb-3">
			<div id="main-brand" class="main-brand"><h1><?php echo $siteName; ?></h1><h2><?php echo $t('Joomla Administrator Login', 'Joomla-Administrator-Anmeldung'); ?></h2></div>
			<div id="sidebar"><div class="card pt-3">
				<h3 class="card-header"><?php echo $t('Need Support?', 'Benötigen Sie Hilfe?'); ?></h3>
				<section class="loginsupport"><p><?php echo $t('You can find help here:', 'Hier finden Sie Hilfe:'); ?></p>
					<ul class="list-unstyled">
						<li><a href="https://forum.joomla.org/" target="_blank" rel="nofollow noopener"><?php echo $t('Joomla! Support Forum', 'Joomla!-Support-Forum'); ?></a></li>
						<li><a href="https://docs.joomla.org/" target="_blank" rel="nofollow noopener"><?php echo $t('Joomla! Documentation', 'Joomla!-Dokumentation'); ?></a></li>
						<li><a href="https://www.joomla.org/announcements.html" target="_blank" rel="nofollow noopener"><?php echo $t('Joomla! News', 'Joomla!-Neuigkeiten'); ?></a></li>
					</ul>
				</section>
			</div></div>
		</div>
	</div>
</body>
</html>
