<?php

/**
 * Joomla error page.
 *
 * Variables: see parts/setup.php
 */

require __DIR__ . '/parts/setup.php';

$pageTitle = $t('Error: 404 Page not found', 'Fehler: 404 Seite nicht gefunden');
$bodyClass = 'error_site wrapper-static view- no-layout no-task';
$isError = true;

require __DIR__ . '/parts/header.php';
?>
			<h1 class="page-header"><?php echo $t("The requested page can't be found.", 'Die angeforderte Seite kann nicht gefunden werden.'); ?></h1>
			<div class="card"><div class="card-body">
				<div id="system-message-container" aria-live="polite"></div>
				<main>
					<p><strong><?php echo $t('An error has occurred while processing your request.', 'Bei der Verarbeitung Ihrer Anfrage ist ein Fehler aufgetreten.'); ?></strong></p>
					<p><?php echo $t('You may not be able to visit this page because of:', 'Mögliche Gründe, warum Sie diese Seite nicht aufrufen können:'); ?></p>
					<ul>
						<li><?php echo $t('an <strong>out-of-date bookmark/favourite</strong>', 'ein <strong>veraltetes Lesezeichen</strong>'); ?></li>
						<li><?php echo $t('a <strong>mistyped address</strong>', 'eine <strong>falsch eingegebene Adresse</strong>'); ?></li>
						<li><?php echo $t('a search engine that has an <strong>out-of-date listing for this site</strong>', 'eine Suchmaschine mit einem <strong>veralteten Eintrag für diese Website</strong>'); ?></li>
						<li><?php echo $t('you have <strong>no access</strong> to this page', '<strong>kein Zugriff</strong> auf diese Seite'); ?></li>
					</ul>
					<p><?php echo $t('Go to the Home Page', 'Zur Startseite wechseln'); ?></p>
					<p><a href="/index.php" class="btn btn-secondary"><span class="icon-home" aria-hidden="true"></span> <?php echo $t('Home Page', 'Startseite'); ?></a></p>
					<hr>
					<p><?php echo $t('If difficulties persist, please contact the website administrator and report the error below.', 'Bei anhaltenden Schwierigkeiten wenden Sie sich bitte an den Administrator dieser Website und nennen den folgenden Fehler.'); ?></p>
					<blockquote><span class="badge bg-secondary">404</span> <?php echo $t('Page not found', 'Seite nicht gefunden'); ?></blockquote>
				</main>
			</div></div>
<?php require __DIR__ . '/parts/footer.php'; ?>
