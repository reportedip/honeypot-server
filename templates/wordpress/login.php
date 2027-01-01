<?php

/**
 * WordPress login, lost password and registration.
 *
 * Variables: see parts/setup.php, plus
 * $errors (codes, see LoginTrap), $username_value, $is_lost_password, $is_registration_page,
 * $request_query
 */

require __DIR__ . '/parts/setup.php';

$isRegister = !empty($is_registration_page);
$isLost = !empty($is_lost_password);
$isLogin = !$isRegister && !$isLost;
$user = $e($username_value ?? '');
$prefix = '<strong>' . $t('Error:', 'Fehler:') . '</strong> ';
$lostLink = ' <a href="' . $base . '/wp-login.php?action=lostpassword">' . $t('Lost your password?', 'Passwort vergessen?') . '</a>';
$errors = array_map(static fn (string $code): string => match ($code) {
    'empty_username'     => $prefix . $t('The username field is empty.', 'Das Feld „Benutzername“ ist leer.'),
    'empty_password'     => $prefix . $t('The password field is empty.', 'Das Feld „Passwort“ ist leer.'),
    'incorrect_password' => $prefix . $t(
        "The password you entered for the username <strong>{$user}</strong> is incorrect.",
        "Das Passwort, das du für den Benutzernamen <strong>{$user}</strong> eingegeben hast, ist nicht korrekt."
    ) . $lostLink,
    'invalid_email'      => $t(
        'Unknown email address. Check again or try your username.',
        'Unbekannte E-Mail-Adresse. Überprüfe sie noch einmal oder versuche es mit deinem Benutzernamen.'
    ),
    'empty_reset'        => $prefix . $t('Please enter a username or email address.', 'Bitte gib einen Benutzernamen oder eine E-Mail-Adresse ein.'),
    'unknown_reset'      => $prefix . $t(
        'There is no account with that username or email address.',
        'Es gibt kein Konto mit diesem Benutzernamen oder dieser E-Mail-Adresse.'
    ),
    default              => $prefix . $t(
        "The username <strong>{$user}</strong> is not registered on this site. If you are unsure of your username, try your email address instead.",
        "Der Benutzername <strong>{$user}</strong> ist auf dieser Website nicht registriert. Falls du deinen Benutzernamen nicht mehr weißt, versuche es mit deiner E-Mail-Adresse."
    ),
}, $codes = $errors ?? []);
$describedBy = $errors !== [] ? ' aria-describedby="login_error"' : '';
// WordPress only repeats the name of an account that exists
$userValue = in_array($codes[0] ?? '', ['incorrect_password', 'empty_password'], true) ? $user : '';

[$title, $action] = match (true) {
    $isRegister => [$t('Registration Form', 'Registrierungsformular'), 'register'],
    $isLost     => [$t('Lost Password', 'Passwort vergessen'), 'lostpassword'],
    default     => [$t('Log In', 'Anmelden'), 'login'],
};
$loginLink = '<a href="' . $base . '/wp-login.php">' . $t('login page', 'Anmeldeseite') . '</a>';
$sent = $isLogin ? ($request_query['checkemail'] ?? '') : '';
$isDone = in_array($sent, ['confirm', 'registered'], true);
$notice = match (true) {
    $sent === 'confirm'    => $t("Check your email for the confirmation link, then visit the {$loginLink}.", "Überprüfe deinen E-Mail-Posteingang auf den Bestätigungslink, dann besuche die {$loginLink}."),
    $sent === 'registered' => $t("Registration complete. Please check your email, then visit the {$loginLink}.", "Registrierung vollständig. Bitte prüfe deinen E-Mail-Posteingang und besuche dann die {$loginLink}."),
    $isRegister            => $t('Register For This Site', 'Registriere dich für diese Website'),
    $isLost                => $t(
        'Please enter your username or email address. You will receive an email message with instructions on how to reset your password.',
        'Bitte gib deinen Benutzernamen oder deine E-Mail-Adresse ein. Du erhältst eine E-Mail mit Anweisungen zum Zurücksetzen deines Passworts.'
    ),
    default                => '',
};
?>
<!DOCTYPE html>
	<html lang="<?php echo $t('en-US', 'de-DE'); ?>">
	<head>
	<meta http-equiv="Content-Type" content="text/html; charset=UTF-8" />
	<title><?php echo $title; ?> &lsaquo; <?php echo $siteName; ?> &#8212; WordPress</title>
	<meta name='robots' content='max-image-preview:large, noindex, noarchive' />
<link rel='stylesheet' id='dashicons-css' href='<?php echo $base; ?>/wp-includes/css/dashicons.min.css?ver=<?php echo $version; ?>' media='all' />
<link rel='stylesheet' id='buttons-css' href='<?php echo $base; ?>/wp-includes/css/buttons.min.css?ver=<?php echo $version; ?>' media='all' />
<style id="login-inline-css">
html{background:#f0f0f1}body{background:#f0f0f1;color:#3c434a;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Oxygen-Sans,Ubuntu,Cantarell,"Helvetica Neue",sans-serif;font-size:13px;line-height:1.4;margin:0;min-width:0}
a{color:#3858e9}.screen-reader-text{border:0;clip-path:inset(50%);height:1px;margin:-1px;overflow:hidden;padding:0;position:absolute;width:1px}
#login{box-sizing:border-box;margin:auto;max-width:100%;padding:5% 0 0;width:320px}
.wp-login-logo{margin:0 0 24px;text-align:center}.wp-login-logo a{background:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 120 120'%3E%3Cpath fill='%23444' d='<?php echo rawurlencode(require __DIR__ . '/parts/logo.php'); ?>'/%3E%3C/svg%3E") center/84px no-repeat;display:block;height:84px;overflow:hidden;text-indent:-9999px}
.login form{background:#fff;border:1px solid #c3c4c7;box-shadow:0 1px 3px rgba(0,0,0,.04);margin:0;overflow:hidden;padding:26px 24px}.login form p{margin:0}
.login label{display:inline-block;font-size:14px;line-height:1.5;margin-bottom:3px}
.login .input{background:#fff;border:1px solid #949494;border-radius:2px;box-sizing:border-box;color:#1e1e1e;font-family:inherit;font-size:24px;line-height:1.33333333;margin:0 0 16px;max-height:none;min-height:40px;padding:3px 5px;width:100%}
.login .input:focus,.login input[type=checkbox]:focus-visible,.login .button:focus-visible,.login a:focus-visible{border-color:#3858e9;box-shadow:0 0 0 1px #3858e9;outline:2px solid transparent}
.login .forgetmenot{align-items:center;display:flex;float:left;min-height:40px}.login .forgetmenot label{margin:0}.login .forgetmenot input{accent-color:#3858e9;height:16px;margin:0 8px 0 0;width:16px}
.login .submit{text-align:right}.button-primary{background:#3858e9;border:1px solid #3858e9;border-radius:2px;color:#fff;cursor:pointer;font-family:inherit;font-size:13px;font-weight:500;line-height:1.5;min-height:40px;padding:0 16px}.button-primary:hover{background:#183ad6;border-color:#183ad6}
.login .notice{background:#fff;border-left:4px solid #3858e9;margin:0 0 20px;padding:8px 12px;word-wrap:break-word}.login .notice p{line-height:1.54;margin:.5em 0}.login .notice-error{background:#fcf0f0;border-left-color:#cc1818}
.login #nav,.login #backtoblog{margin:24px 0 0;padding:0 24px}.login #backtoblog{margin:16px 0}.login #nav a,.login #backtoblog a,.privacy-policy-page-link a{color:#50575e}.login #nav a:hover,.login #backtoblog a:hover{color:#183ad6}.privacy-policy-page-link{margin:3em 0 2em;text-align:center}
.wp-pwd{position:relative}.login .password-input{padding-right:40px}.wp-hide-pw{align-items:center;background:0 0;border:1px solid transparent;color:#3858e9;cursor:pointer;display:flex;height:40px;justify-content:center;padding:0;position:absolute;right:0;top:0;width:40px}.no-js .hide-if-no-js{display:none}
#reg_passmail{margin-bottom:16px!important}
</style>
	<meta name='referrer' content='strict-origin-when-cross-origin' />
		<meta name="viewport" content="width=device-width, initial-scale=1.0" />
		</head>
	<body class="login no-js login-action-<?php echo $action; ?> wp-core-ui admin-color-modern locale-<?php echo $t('en-us', 'de-de'); ?>">
	<script>
document.body.className = document.body.className.replace('no-js','js');
</script>
				<h1 class="screen-reader-text"><?php echo $title; ?></h1>
			<div id="login">
		<div role="presentation" class="wp-login-logo"><a href="<?php echo $t('https://wordpress.org/', 'https://de.wordpress.org/'); ?>">Powered by WordPress</a></div>
<?php if ($errors !== []): ?>
	<div id="login_error" class="notice notice-error" role="alert"><?php echo count($errors) === 1 ? "<p>{$errors[0]}</p>" : '<ul class="login-error-list"><li>' . implode('</li><li>', $errors) . '</li></ul>'; ?></div>
<?php endif; ?>
<?php if ($notice !== ''): ?>
	<div id="login-message" class="notice notice-info message"><p><?php echo $notice; ?></p></div>
<?php endif; ?>
<?php if ($isLogin && !$isDone): ?>
		<form name="loginform" id="loginform" action="<?php echo $base; ?>/wp-login.php" method="post">
			<p>
				<label for="user_login"><?php echo $t('Username or Email Address', 'Benutzername oder E-Mail-Adresse'); ?></label>
				<input type="text" name="log" id="user_login"<?php echo $describedBy; ?> class="input ltr" value="<?php echo $userValue; ?>" size="20" autocapitalize="off" autocomplete="username" required="required" />
			</p>
			<div class="user-pass-wrap">
				<label for="user_pass"><?php echo $t('Password', 'Passwort'); ?></label>
				<div class="wp-pwd">
					<input type="password" name="pwd" id="user_pass"<?php echo $describedBy; ?> class="input password-input ltr" value="" size="20" autocomplete="current-password" spellcheck="false" required="required" />
					<button type="button" class="button wp-hide-pw hide-if-no-js" data-toggle="0" aria-label="<?php echo $t('Show password', 'Passwort anzeigen'); ?>" onclick="var i=document.getElementById('user_pass');i.type=i.type==='password'?'text':'password'"><svg width="20" height="20" viewBox="0 0 20 20" aria-hidden="true"><path fill="currentColor" fill-rule="evenodd" d="M10 4c4 0 7 3 8.5 6-1.5 3-4.5 6-8.5 6s-7-3-8.5-6C3 7 6 4 10 4zm0 2a4 4 0 1 0 0 8 4 4 0 0 0 0-8zm0 2a2 2 0 1 1 0 4 2 2 0 0 1 0-4z"/></svg></button>
				</div>
			</div>
			<p class="forgetmenot">
				<input name="rememberme" type="checkbox" id="rememberme" value="forever"  />
				<label for="rememberme"><?php echo $t('Remember Me', 'Angemeldet bleiben'); ?></label>
			</p>
			<p class="submit">
				<input type="submit" name="wp-submit" id="wp-submit" class="button button-primary button-large" value="<?php echo $t('Log In', 'Anmelden'); ?>" />
									<input type="hidden" name="redirect_to" value="<?php echo $base; ?>/wp-admin/" />
									<input type="hidden" name="testcookie" value="1" />
			</p>
		</form>
<?php elseif ($isLost): ?>
		<form name="lostpasswordform" id="lostpasswordform" action="<?php echo $base; ?>/wp-login.php?action=lostpassword" method="post">
			<p>
				<label for="user_login"><?php echo $t('Username or Email Address', 'Benutzername oder E-Mail-Adresse'); ?></label>
				<input type="text" name="user_login" id="user_login" class="input ltr" value="" size="20" autocapitalize="off" autocomplete="username" required="required" />
			</p>
						<input type="hidden" name="redirect_to" value="" />
			<p class="submit">
				<input type="submit" name="wp-submit" id="wp-submit" class="button button-primary button-large" value="<?php echo $t('Get New Password', 'Neues Passwort'); ?>" />
			</p>
		</form>
<?php elseif ($isRegister): ?>
		<form name="registerform" id="registerform" action="<?php echo $base; ?>/wp-login.php?action=register" method="post" novalidate="novalidate">
			<p>
				<label for="user_login"><?php echo $t('Username', 'Benutzername'); ?></label>
				<input type="text" name="user_login" id="user_login" class="input" value="" size="20" autocapitalize="off" autocomplete="username" required="required" />
			</p>
			<p>
				<label for="user_email"><?php echo $t('Email', 'E-Mail-Adresse'); ?></label>
				<input type="email" name="user_email" id="user_email" class="input" value="" size="25" autocomplete="email" required="required" />
			</p>
			<p id="reg_passmail"><?php echo $t('Registration confirmation will be emailed to you.', 'Die Registrierungsbestätigung wird dir per E-Mail zugeschickt.'); ?></p>
			<input type="hidden" name="redirect_to" value="" />
			<p class="submit">
				<input type="submit" name="wp-submit" id="wp-submit" class="button button-primary button-large" value="<?php echo $t('Register', 'Registrieren'); ?>" />
			</p>
		</form>
<?php endif; ?>
<?php if (!$isDone): ?>
		<p id="nav">
<?php if (!$isLogin): ?>
				<a class="wp-login-log-in" href="<?php echo $base; ?>/wp-login.php"><?php echo $t('Log in', 'Anmelden'); ?></a>
<?php endif; ?>
<?php if (!$isLost): ?>
				<?php echo $isRegister ? '| ' : ''; ?><a class="wp-login-lost-password" href="<?php echo $base; ?>/wp-login.php?action=lostpassword"><?php echo $t('Lost your password?', 'Passwort vergessen?'); ?></a>
<?php endif; ?>
		</p>
<?php endif; ?>
		<p id="backtoblog">
			<a href="<?php echo $base; ?>/">&larr; <?php echo $t("Go to {$siteName}", "Zu {$siteName} gehen"); ?></a>		</p>
<?php if ($privacyPage !== null): ?>
		<div class="privacy-policy-page-link"><a class="privacy-policy-link" href="<?php echo $e($url($privacyPage)); ?>" rel="privacy-policy"><?php echo $e($privacyPage['title']); ?></a></div>
<?php endif; ?>
			</div>
	<script>
try{document.getElementById('<?php echo $userValue !== '' ? 'user_pass' : 'user_login'; ?>').focus();}catch(e){}
</script>
	</body>
	</html>
