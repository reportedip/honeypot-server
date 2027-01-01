<?php

/**
 * WordPress login, lost password and registration.
 *
 * Variables: see parts/setup.php, plus
 * $error (HTML, escaped by the trap), $username_value, $is_lost_password, $lost_password_sent,
 * $is_registration_page, $registration_success, $registration_message
 */

require __DIR__ . '/parts/setup.php';

$isRegister = !empty($is_registration_page);
$isLost = !empty($is_lost_password);
$isLogin = !$isRegister && !$isLost;
$error = $isLogin ? (string) ($error ?? '') : '';
$describedBy = $error !== '' ? ' aria-describedby="login_error"' : '';

[$title, $action] = match (true) {
    $isRegister => ['Registration Form', 'register'],
    $isLost     => ['Lost Password', 'lostpassword'],
    default     => ['Log In', 'login'],
};
$notice = match (true) {
    !empty($registration_success) => $e($registration_message ?? ''),
    !empty($lost_password_sent)   => 'Check your email for the confirmation link, then visit the <a href="' . $base . '/wp-login.php">login page</a>.',
    $isRegister                   => 'Register For This Site',
    $isLost                       => 'Please enter your username or email address. You will receive an email message with instructions on how to reset your password.',
    default                       => '',
};
$isDone = !empty($registration_success) || !empty($lost_password_sent);
?>
<!DOCTYPE html>
	<html lang="en-US">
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
#reg_passmail{margin-bottom:16px!important}
</style>
	<meta name='referrer' content='strict-origin-when-cross-origin' />
		<meta name="viewport" content="width=device-width, initial-scale=1.0" />
		</head>
	<body class="login no-js login-action-<?php echo $action; ?> wp-core-ui admin-color-modern locale-en-us">
	<script>
document.body.className = document.body.className.replace('no-js','js');
</script>
				<h1 class="screen-reader-text"><?php echo $title; ?></h1>
			<div id="login">
		<div role="presentation" class="wp-login-logo"><a href="https://wordpress.org/">Powered by WordPress</a></div>
<?php if ($error !== ''): ?>
	<div id="login_error" class="notice notice-error" role="alert"><p><?php echo $error; ?></p></div>
<?php endif; ?>
<?php if ($notice !== ''): ?>
	<div class="notice notice-info message"><p><?php echo $notice; ?></p></div>
<?php endif; ?>
<?php if ($isLogin): ?>
		<form name="loginform" id="loginform" action="<?php echo $base; ?>/wp-login.php" method="post">
			<p>
				<label for="user_login">Username or Email Address</label>
				<input type="text" name="log" id="user_login"<?php echo $describedBy; ?> class="input ltr" value="<?php echo $e($username_value ?? ''); ?>" size="20" autocapitalize="off" autocomplete="username" required="required" />
			</p>
			<div class="user-pass-wrap">
				<label for="user_pass">Password</label>
				<div class="wp-pwd">
					<input type="password" name="pwd" id="user_pass"<?php echo $describedBy; ?> class="input password-input ltr" value="" size="20" autocomplete="current-password" spellcheck="false" required="required" />
				</div>
			</div>
			<p class="forgetmenot">
				<input name="rememberme" type="checkbox" id="rememberme" value="forever"  />
				<label for="rememberme">Remember Me</label>
			</p>
			<p class="submit">
				<input type="submit" name="wp-submit" id="wp-submit" class="button button-primary button-large" value="Log In" />
									<input type="hidden" name="redirect_to" value="<?php echo $base; ?>/wp-admin/" />
									<input type="hidden" name="testcookie" value="1" />
			</p>
		</form>
<?php elseif ($isLost && !$isDone): ?>
		<form name="lostpasswordform" id="lostpasswordform" action="<?php echo $base; ?>/wp-login.php?action=lostpassword" method="post">
			<p>
				<label for="user_login">Username or Email Address</label>
				<input type="text" name="user_login" id="user_login" class="input ltr" value="" size="20" autocapitalize="off" autocomplete="username" required="required" />
			</p>
						<input type="hidden" name="redirect_to" value="" />
			<p class="submit">
				<input type="submit" name="wp-submit" id="wp-submit" class="button button-primary button-large" value="Get New Password" />
			</p>
		</form>
<?php elseif (!$isDone): ?>
		<form name="registerform" id="registerform" action="<?php echo $base; ?>/wp-login.php?action=register" method="post" novalidate="novalidate">
			<p>
				<label for="user_login">Username</label>
				<input type="text" name="user_login" id="user_login" class="input" value="" size="20" autocapitalize="off" autocomplete="username" required="required" />
			</p>
			<p>
				<label for="user_email">Email</label>
				<input type="email" name="user_email" id="user_email" class="input" value="" size="25" autocomplete="email" required="required" />
			</p>
			<p id="reg_passmail">Registration confirmation will be emailed to you.</p>
			<input type="hidden" name="redirect_to" value="" />
			<p class="submit">
				<input type="submit" name="wp-submit" id="wp-submit" class="button button-primary button-large" value="Register" />
			</p>
		</form>
<?php endif; ?>
		<p id="nav">
<?php if (!$isLogin): ?>
				<a class="wp-login-log-in" href="<?php echo $base; ?>/wp-login.php">Log in</a>
<?php endif; ?>
<?php if (!$isLost): ?>
				<?php echo $isRegister ? '| ' : ''; ?><a class="wp-login-lost-password" href="<?php echo $base; ?>/wp-login.php?action=lostpassword">Lost your password?</a>
<?php endif; ?>
		</p>
		<p id="backtoblog">
			<a href="<?php echo $base; ?>/">&larr; Go to <?php echo $siteName; ?></a>		</p>
<?php if ($privacyPage !== null): ?>
		<div class="privacy-policy-page-link"><a class="privacy-policy-link" href="<?php echo $e($url($privacyPage)); ?>" rel="privacy-policy"><?php echo $e($privacyPage['title']); ?></a></div>
<?php endif; ?>
			</div>
	<script>
try{document.getElementById('<?php echo $error !== '' ? 'user_pass' : 'user_login'; ?>').focus();}catch(e){}
</script>
	</body>
	</html>
