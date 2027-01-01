<?php

/**
 * Sidebar with the login module and the end of the page (Cassiopeia).
 *
 * Variables in: everything from setup.php, $isError
 */
?>
<?php if (!$isError): ?>
			</main>
		</div>
		<div class="grid-child container-sidebar-right">
			<div class="sidebar-right card">
				<h3 class="card-header"><?php echo $t('Login Form', 'Anmeldung'); ?></h3>
				<div class="card-body">
<form id="login-form-16" class="mod-login" action="/index.php/component/users/login?task=user.login" method="post">
	<div class="mod-login__userdata userdata">
		<div class="mod-login__username form-group"><div class="input-group">
			<input id="modlgn-username-16" type="text" name="username" class="form-control" autocomplete="username" placeholder="<?php echo $t('Username', 'Benutzername'); ?>">
			<label for="modlgn-username-16" class="visually-hidden"><?php echo $t('Username', 'Benutzername'); ?></label>
			<span class="input-group-text" title="<?php echo $t('Username', 'Benutzername'); ?>"><span class="icon-user icon-fw" aria-hidden="true"></span></span>
		</div></div>
		<div class="mod-login__password form-group">
			<input id="modlgn-passwd-16" type="password" name="password" autocomplete="current-password" class="form-control" placeholder="<?php echo $t('Password', 'Passwort'); ?>">
			<label for="modlgn-passwd-16" class="visually-hidden"><?php echo $t('Password', 'Passwort'); ?></label>
		</div>
		<div class="mod-login__remember form-group"><div id="form-login-remember-16" class="form-check"><input type="checkbox" name="remember" class="form-check-input" value="yes" id="form-login-input-remember-16"><label class="form-check-label" for="form-login-input-remember-16"><?php echo $t('Remember Me', 'Angemeldet bleiben'); ?></label></div></div>
		<div class="mod-login__submit form-group"><button type="submit" name="Submit" class="btn btn-primary w-100"><?php echo $t('Log in', 'Anmelden'); ?></button></div>
		<ul class="mod-login__options list-unstyled">
			<li><a href="/index.php/component/users/reset"><?php echo $t('Forgot your password?', 'Passwort vergessen?'); ?></a></li>
			<li><a href="/index.php/component/users/remind"><?php echo $t('Forgot your username?', 'Benutzername vergessen?'); ?></a></li>
			<li><a href="/index.php/component/users/registration"><?php echo $t('Create an account', 'Registrieren'); ?> <span class="icon-chevron-right" aria-hidden="true"></span></a></li>
		</ul>
		<input type="hidden" name="option" value="com_users">
		<input type="hidden" name="task" value="user.login">
		<input type="hidden" name="return" value="<?php echo base64_encode($base . '/'); ?>">
		<?php echo $tokenField; ?>

	</div>
</form>
				</div>
			</div>
<?php endif; ?>
		</div>
	</div>
</body>
</html>
