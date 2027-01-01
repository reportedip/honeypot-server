<?php

/**
 * Drupal front page, search, contact form and user profile.
 *
 * Variables: see parts/setup.php, plus
 * $search_term (escaped), $is_search_page, $is_contact_page, $show_contact_form,
 * $contact_success, $is_user_profile, $user_name, $user_id
 */

use ReportedIp\Honeypot\Core\SiteSeed;

require __DIR__ . '/parts/setup.php';

$isSearch = !empty($is_search_page);
$isContact = !empty($is_contact_page);
$isProfile = !empty($is_user_profile);
$isFront = !$isSearch && !$isContact && !$isProfile;

if ($isSearch) {
    $term = (string) ($search_term ?? '');
    $needle = html_entity_decode($term, ENT_QUOTES, 'UTF-8');
    $results = $needle === '' ? [] : array_values(array_filter(
        $entries,
        static fn (array $item): bool => stripos($item['title'] . ' ' . strip_tags($item['content']), $needle) !== false
    ));
    $pageTitle = $term === '' ? $t('Search', 'Suche') : $t('Search for ', 'Suche nach ') . $term;
    $currentPath = 'search/node';
    $bodyClass = 'path-search';
} elseif ($isContact) {
    $pageTitle = $t('Website feedback', 'Website-Feedback');
    $currentPath = 'contact';
    $bodyClass = 'path-contact';
    $status = !empty($contact_success) ? $message('status', $t('Your message has been sent.', 'Ihre Nachricht wurde gesendet.')) : null;
} elseif ($isProfile) {
    $pageTitle = $e($user_name ?? 'admin');
    $years = SiteSeed::int('member-years', 2, 7);
    $months = SiteSeed::int('member-months', 2, 11);
    $currentPath = 'user/' . (int) ($user_id ?? 1);
    $bodyClass = 'path-user';
} else {
    $pageTitle = $siteName;
    $currentPath = 'node';
    $bodyClass = 'path-frontpage';
}
$headTitle = $isFront ? $t('Home', 'Startseite') : $pageTitle;

require __DIR__ . '/parts/header.php';
?>
<?php if ($isSearch): ?>
<form class="search-form" data-drupal-selector="search-form" action="/search/node" method="get" id="search-form" accept-charset="UTF-8">
  <div class="container-inline js-form-wrapper form-wrapper" data-drupal-selector="edit-basic" id="edit-basic"><div class="js-form-item form-item js-form-type-search form-item-keys js-form-item-keys">
      <label for="edit-keys" class="form-item__label"><?php echo $t('Enter your keywords', 'Geben Sie Ihre Schlüsselwörter ein'); ?></label>
        <input placeholder="<?php echo $t('Search by keyword or phrase.', 'Nach Stichwort oder Ausdruck suchen.'); ?>" data-drupal-selector="edit-keys" type="search" id="edit-keys" name="keys" value="<?php echo $term; ?>" size="30" maxlength="255" class="form-search form-element form-element--type-search form-element--api-search" />
        </div>
<button class="button--primary button js-form-submit form-submit" data-drupal-selector="edit-submit" type="submit" id="edit-submit"><?php echo $t('Search', 'Suche'); ?></button>
</div>
</form>
<?php if ($term !== ''): ?>
<h2><?php echo $t('Search results', 'Suchergebnisse'); ?></h2><?php if ($results === []): ?><p><?php echo $t('Your search yielded no results.', 'Ihre Suche ergab keine Treffer.'); ?></p><?php else: ?><ol class="search-results node_search-results"><?php foreach ($results as $item): ?><li class="search-results__item">
  <div class="search-result__meta"><span><?php echo $t('By', 'Von'); ?> <span class="search-result__author"><?php echo $e($item['author']); ?></span></span><span class="search-result__date">, <?php echo $date($item['published_date']); ?></span></div>
  <h3 class="search-result__title"><a href="<?php echo $base, $e($item['url']); ?>"><?php echo $e($item['title']); ?></a></h3>
  <div class="search-result__snippet text-content"><?php echo $e($item['excerpt']); ?></div>
</li><?php endforeach; ?></ol><?php endif; ?>
<?php endif; ?>
<?php elseif ($isContact): ?>
<?php if (empty($contact_success)): ?>
<form class="contact-message-feedback-form contact-message-form contact-form" data-drupal-selector="contact-message-feedback-form" action="/contact" method="post" id="contact-message-feedback-form" accept-charset="UTF-8">
<?php echo $field('text', 'name', $t('Your name', 'Ihr Name'), '', 'autocomplete="name"'),
    $field('email', 'mail', $t('Your email address', 'Ihre E-Mail-Adresse'), '', 'autocomplete="email"'),
    $field('text', 'subject[0][value]', $t('Subject', 'Betreff')),
    $field('textarea', 'message[0][value]', $t('Message', 'Nachricht')),
    $formEnd('contact_message_feedback_form', $t('Send message', 'Nachricht senden')); ?>
</form>
<?php endif; ?>
<?php elseif ($isProfile): ?>
<article class="profile"><h2><?php echo $t('Member for', 'Mitglied seit'); ?></h2><p><?php echo $t("{$years} years {$months} months", "{$years} Jahre {$months} Monate"); ?></p></article>
<?php else: ?>
<div class="views-element-container"><div class="view view-frontpage view-id-frontpage view-display-id-page_1 grid-full layout--pass--content-narrow js-view-dom-id-<?php echo SiteSeed::hex('view-frontpage'); ?>">
    <div class="view-content">
<?php if ($posts === []): ?>
      <p><?php echo $t('No front page content has been created yet.', 'Bisher wurde kein Startseiteninhalt erstellt.'); ?></p>
<?php endif; ?>
<?php foreach (array_slice($posts, 0, 10) as $item): ?>
        <div class="views-row">
<article data-history-node-id="<?php echo (int) $item['id']; ?>" class="node node--type-article node--promoted node--view-mode-teaser teaser" data-component-id="olivero:teaser">
  <header>
      <div class="teaser__meta"><div class="node__meta"><span><?php echo $t('By', 'Von'); ?> <span class="node__author"><span><?php echo $e($item['author']); ?></span></span>, <?php echo $date($item['published_date']); ?></span></div></div>
    <div class="teaser__top"><h2 class="node__title teaser__title"><a href="<?php echo $e($item['url']); ?>" rel="bookmark"><span><?php echo $e($item['title']); ?></span></a></h2></div>
  </header>
  <div class="teaser__content">
    <div class="text-content clearfix field field--name-body field--type-text-with-summary field--label-hidden field__item"><p><?php echo $e($item['excerpt']); ?></p></div>
    <ul class="links inline"><li><a href="<?php echo $e($item['url']); ?>" rel="tag" title="<?php echo $e($item['title']); ?>" hreflang="<?php echo $lang; ?>"><?php echo $t('Read more', 'Weiterlesen'); ?><span class="visually-hidden"> <?php echo $t('about', 'über'), ' ', $e($item['title']); ?></span></a></li></ul>
  </div>
</article>
</div>
<?php endforeach; ?>
    </div>
</div></div>
<?php endif; ?>
<?php require __DIR__ . '/parts/footer.php'; ?>
