<?php

/**
 * Joomla front page (featured articles), search and contact form.
 *
 * Variables: see parts/setup.php, plus
 * $search_term (escaped), $is_search_page, $is_contact_page, $contact_success
 */

require __DIR__ . '/parts/setup.php';

$isSearch = !empty($is_search_page);
$isContact = !empty($is_contact_page);
$isFront = !$isSearch && !$isContact;
$layout = ' wrapper-static %s no-layout no-task itemid-%d has-sidebar-right';

if ($isSearch) {
    $term = (string) ($search_term ?? '');
    $needle = html_entity_decode($term, ENT_QUOTES, 'UTF-8');
    $results = $needle === '' ? [] : array_values(array_filter(
        $entries,
        static fn (array $item): bool => stripos($item['title'] . ' ' . strip_tags($item['content']), $needle) !== false
    ));
    $pageTitle = $t('Search', 'Suche');
    $bodyClass = 'com_finder' . sprintf($layout, 'view-search', 101);
} elseif ($isContact) {
    $pageTitle = $t('Contact', 'Kontakt');
    $currentUrl = '/contact';
    $bodyClass = 'com_contact' . sprintf($layout, 'view-contact', 101 + count($pages) + 1);
    $notice = !empty($contact_success) ? $alert('success', $t('Thank you for your email.', 'Vielen Dank für Ihre E-Mail.')) : '';
} else {
    $pageTitle = $t('Home', 'Startseite');
    $bodyClass = 'com_content' . sprintf($layout, 'view-featured', 101);
}

require __DIR__ . '/parts/header.php';
?>
<?php if ($isSearch): ?>
<div class="com-finder finder">
	<h1><?php echo $pageTitle; ?></h1>
	<div id="search-form" class="com-finder__form">
		<form action="/index.php/component/finder/search" method="get" class="js-finder-searchform">
			<fieldset class="com-finder__search word mb-3">
				<legend class="com-finder__search-legend visually-hidden"><?php echo $t('Search Form', 'Suchformular'); ?></legend>
				<div class="form-inline">
					<label for="q" class="me-2"><?php echo $t('Search Terms:', 'Suchbegriffe:'); ?></label>
					<div class="input-group"><input type="text" name="q" id="q" class="js-finder-search-query form-control" value="<?php echo $term; ?>"><button type="submit" class="btn btn-primary"><span class="icon-search icon-white" aria-hidden="true"></span> <?php echo $t('Search', 'Suchen'); ?></button></div>
				</div>
			</fieldset>
		</form>
	</div>
<?php if ($term !== ''): ?>
	<div id="search-results" class="com-finder__results">
<?php if ($results === []): ?>
		<div id="search-result-empty" class="com-finder__empty">
			<h2><?php echo $t('No Results Found', 'Keine Ergebnisse gefunden'); ?></h2>
			<p><?php echo $t('No search results could be found for query:', 'Es konnten keine Suchergebnisse gefunden werden für:'); ?> <?php echo $term; ?>.</p>
		</div>
<?php else: ?>
		<ol id="search-result-list" class="com-finder__results-list js-highlight list-unstyled" start="1">
<?php foreach ($results as $item): ?>
			<li class="result__item">
				<h2 class="result__title"><a href="<?php echo $e($item['url']); ?>" class="result__title-link"><span class="result__title-text"><?php echo $e($item['title']); ?></span></a></h2>
				<p class="result__description"><time class="result__date" datetime="<?php echo date('c', strtotime($item['published_date']) ?: 0); ?>"><?php echo $date($item['published_date']); ?></time> <?php echo $e($item['excerpt']); ?></p>
			</li>
<?php endforeach; ?>
		</ol>
		<div class="search-results-counter"><?php echo $t('Results 1 - ', 'Ergebnisse 1 - '), count($results), $t(' of ', ' von '), count($results); ?></div>
<?php endif; ?>
	</div>
<?php endif; ?>
</div>
<?php elseif ($isContact): ?>
<div class="com-contact contact">
	<div class="page-header"><h1><?php echo $siteName; ?></h1></div>
<?php if (empty($contact_success)): ?>
	<h2><?php echo $t('Contact Form', 'Kontaktformular'); ?></h2>
	<div class="com-contact__form contact-form">
		<form id="contact-form" action="/contact" method="post" class="form-validate form-horizontal well">
			<fieldset class="m-0">
				<legend><?php echo $t('Send an Email', 'E-Mail senden'); ?></legend>
				<?php echo $field('text', 'jform[contact_name]', $t('Name', 'Name'), 'autocomplete="name"'),
                    $field('email', 'jform[contact_email]', $t('Email', 'E-Mail-Adresse'), 'autocomplete="email"'),
                    $field('text', 'jform[contact_subject]', $t('Subject', 'Betreff')),
                    $field('textarea', 'jform[contact_message]', $t('Message', 'Nachricht')); ?>
			</fieldset>
			<div class="control-group"><div class="controls">
				<button class="btn btn-primary validate" type="submit"><?php echo $t('Send Email', 'E-Mail senden'); ?></button>
				<input type="hidden" name="option" value="com_contact">
				<input type="hidden" name="task" value="contact.submit">
				<input type="hidden" name="return" value="">
				<input type="hidden" name="id" value="1">
				<?php echo $tokenField; ?>

			</div></div>
		</form>
	</div>
<?php endif; ?>
</div>
<?php else: ?>
<div class="blog-featured">
	<div class="page-header"><h1><?php echo $pageTitle; ?></h1></div>
	<div class="blog-items">
<?php foreach (array_slice($posts, 0, 10) as $item): ?>
		<div class="blog-item">
			<div class="item-content">
				<h2 class="item-title"><a href="<?php echo $e($item['url']); ?>"><?php echo $e($item['title']); ?></a></h2>
				<?php echo $articleInfo($item); ?>

				<p><?php echo $e($item['excerpt']); ?></p>
				<p class="readmore"><a class="btn btn-secondary" href="<?php echo $e($item['url']); ?>" aria-label="<?php echo $t('Read more', 'Weiterlesen'), ': ', $e($item['title']); ?>"><span class="icon-chevron-right" aria-hidden="true"></span> <?php echo $t('Read more', 'Weiterlesen'), ': ', $e($item['title']); ?></a></p>
			</div>
		</div>
<?php endforeach; ?>
	</div>
</div>
<?php endif; ?>
<?php require __DIR__ . '/parts/footer.php'; ?>
