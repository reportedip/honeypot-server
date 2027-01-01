<?php

/**
 * WordPress front page, search results, author archive and contact page.
 *
 * Variables: see parts/setup.php, plus
 * $search_term (escaped), $is_search_page, $is_author_page, $author_name,
 * $is_contact_page, $show_contact_form, $contact_success
 */

use ReportedIp\Honeypot\Core\SiteSeed;
use ReportedIp\Honeypot\Trap\Data\WordPressPluginRegistry;

require __DIR__ . '/parts/setup.php';

$isSearch = !empty($is_search_page);
$isAuthor = !empty($is_author_page);
$isContact = !empty($is_contact_page);
$term = $isSearch ? (string) ($search_term ?? '') : '';
$noindex = $isSearch;
$canonical = null;

if ($isSearch) {
    $needle = html_entity_decode($term, ENT_QUOTES, 'UTF-8');
    $posts = $needle === '' ? $posts : array_values(array_filter(
        $entries,
        static fn (array $item): bool => stripos($item['title'] . ' ' . strip_tags($item['content']), $needle) !== false
    ));
    $heading = ($posts === [] ? $t('No results found for: ', 'Keine Ergebnisse gefunden für: ') : $t('Search results for: ', 'Suchergebnisse für: '))
        . $t('&#8220;', '&#8222;') . $term . $t('&#8221;', '&#8220;');
    $pageTitle = $t('Search Results for &#8220;', 'Suchergebnisse für &#8222;') . $term . $t('&#8221;', '&#8220;') . ' &#8211; ' . $siteName;
    $bodyClass = 'search ' . ($posts === [] ? 'search-no-results' : 'search-results');
} elseif ($isAuthor) {
    $author = $e($author_name ?? 'admin');
    $heading = $t('Author: ', 'Autor: ') . '<span>' . $author . '</span>';
    $pageTitle = $author . ' &#8211; ' . $siteName;
    $bodyClass = 'archive author author-' . $author;
    $canonical = $base . '/author/' . rawurlencode((string) ($author_name ?? 'admin')) . '/';
} elseif ($isContact) {
    $heading = $t('Contact', 'Kontakt');
    $pageTitle = $heading . ' &#8211; ' . $siteName;
    $bodyClass = 'wp-singular page-template-default page';
    $canonical = $base . '/contact/';
} else {
    $heading = 'Blog';
    $pageTitle = $siteName . ($siteTagline !== '' ? ' &#8211; ' . $siteTagline : '');
    $bodyClass = 'home blog';
}

if ($isContact) {
    $formVersion = $e(WordPressPluginRegistry::getPlugin('contact-form-7')['version'] ?? '');
    $formId = SiteSeed::int('form-id', 5, 400);
    $formPage = SiteSeed::int('form-page', 2, 90);
    $formTag = "wpcf7-f{$formId}-p{$formPage}-o1";
    $formUrl = $base . '/wp-content/plugins/contact-form-7/includes';
    $extraHead = "<link rel='stylesheet' id='contact-form-7-css' href='{$formUrl}/css/styles.css?ver={$formVersion}' media='all' />\n"
        . '<style>.wpcf7-form-control:not(.wpcf7-submit){border:1px solid #767676;box-sizing:border-box;font:inherit;font-size:1rem;padding:calc(.667em + 2px);width:100%}.wpcf7 label{display:block}.wpcf7-response-output{border:2px solid #46b450;margin:2em 0 1em;padding:.2em 1em}</style>' . "\n";
}

require __DIR__ . '/parts/header.php';
?>
<main id="wp--skip-link--target" class="wp-block-group has-global-padding is-layout-constrained wp-block-group-is-layout-constrained" style="margin-top:var(--wp--preset--spacing--60)">
<?php if ($isContact): ?>
	<div class="wp-block-group alignfull has-global-padding is-layout-constrained wp-block-group-is-layout-constrained" style="padding-top:var(--wp--preset--spacing--60);padding-bottom:var(--wp--preset--spacing--60)">
		<h1 class="wp-block-post-title"><?php echo $heading; ?></h1>
		<div class="entry-content alignfull wp-block-post-content has-global-padding is-layout-constrained wp-block-post-content-is-layout-constrained">
<p class="wp-block-paragraph"><?php echo $t('Write to us, we usually answer on the next working day.', 'Schreiben Sie uns, wir antworten in der Regel am nächsten Werktag.'); ?></p>
<div class="wpcf7 no-js" id="<?php echo $formTag; ?>" lang="<?php echo $e($language ?? 'en-US'); ?>" dir="ltr">
<form action="<?php echo $base; ?>/contact/#<?php echo $formTag; ?>" method="post" class="wpcf7-form <?php echo !empty($contact_success) ? 'sent' : 'init'; ?>" aria-label="<?php echo $t('Contact form', 'Kontaktformular'); ?>" data-status="<?php echo !empty($contact_success) ? 'sent' : 'init'; ?>">
<input type="hidden" name="_wpcf7" value="<?php echo $formId; ?>" />
<input type="hidden" name="_wpcf7_version" value="<?php echo $formVersion; ?>" />
<input type="hidden" name="_wpcf7_locale" value="<?php echo $t('en_US', 'de_DE'); ?>" />
<input type="hidden" name="_wpcf7_unit_tag" value="<?php echo $formTag; ?>" />
<input type="hidden" name="_wpcf7_container_post" value="<?php echo $formPage; ?>" />
<p><label> <?php echo $t('Your name', 'Ihr Name'); ?><br />
<span class="wpcf7-form-control-wrap" data-name="your-name"><input size="40" class="wpcf7-form-control wpcf7-text wpcf7-validates-as-required" autocomplete="name" required value="" type="text" name="your-name" /></span> </label></p>
<p><label> <?php echo $t('Your email', 'Ihre E-Mail-Adresse'); ?><br />
<span class="wpcf7-form-control-wrap" data-name="your-email"><input size="40" class="wpcf7-form-control wpcf7-email wpcf7-validates-as-required wpcf7-text wpcf7-validates-as-email" autocomplete="email" required value="" type="email" name="your-email" /></span> </label></p>
<p><label> <?php echo $t('Subject', 'Betreff'); ?><br />
<span class="wpcf7-form-control-wrap" data-name="your-subject"><input size="40" class="wpcf7-form-control wpcf7-text wpcf7-validates-as-required" required value="" type="text" name="your-subject" /></span> </label></p>
<p><label> <?php echo $t('Your message (optional)', 'Ihre Nachricht (optional)'); ?><br />
<span class="wpcf7-form-control-wrap" data-name="your-message"><textarea cols="40" rows="8" class="wpcf7-form-control wpcf7-textarea" name="your-message"></textarea></span> </label></p>
<?php echo $decoyField; ?>

<p><input class="wpcf7-form-control wpcf7-submit wp-element-button wp-block-button__link" type="submit" value="<?php echo $t('Submit', 'Senden'); ?>" /></p>
<?php if (!empty($contact_success)): ?>
<div class="wpcf7-response-output" role="status"><?php echo $t('Thank you for your message. It has been sent.', 'Vielen Dank für Ihre Nachricht. Sie wurde gesendet.'); ?></div>
<?php endif; ?>
</form>
</div>
		</div>
	</div>
<?php else: ?>
	<h1 class="<?php echo $isSearch || $isAuthor ? 'wp-block-query-title' : 'wp-block-heading has-text-align-left'; ?>"><?php echo $heading; ?></h1>
	<?php echo $isSearch ? $searchForm($term) : ''; ?>

	<div class="wp-block-query alignfull is-layout-flow wp-block-query-is-layout-flow">
<?php if ($posts === []): ?>
		<div class="wp-block-group has-global-padding is-layout-constrained wp-block-group-is-layout-constrained" style="padding-top:var(--wp--preset--spacing--60);padding-bottom:var(--wp--preset--spacing--60)">
			<p class="wp-block-paragraph"><?php echo $t('Sorry, but nothing was found. Please try a search with different keywords.', 'Leider wurde nichts gefunden. Bitte versuche es mit anderen Suchbegriffen.'); ?></p>
		</div>
<?php else: ?>
		<ul class="alignfull wp-block-post-template is-layout-flow wp-block-post-template-is-layout-flow"><?php foreach (array_slice($posts, 0, 10) as $item): ?><li class="wp-block-post post-<?php echo (int) $item['id']; ?> <?php echo $item['content_type'] === 'page' ? 'page type-page status-publish' : 'post type-post status-publish format-standard'; ?> hentry">
		<div class="wp-block-group alignfull has-global-padding is-layout-constrained wp-block-group-is-layout-constrained" style="padding-top:var(--wp--preset--spacing--60);padding-bottom:var(--wp--preset--spacing--60)">
			<h2 class="wp-block-post-title has-x-large-font-size"><a href="<?php echo $e($url($item)); ?>" target="_self"><?php echo $e($item['title']); ?></a></h2>
			<div class="entry-content alignfull wp-block-post-content has-medium-font-size has-global-padding is-layout-constrained wp-block-post-content-is-layout-constrained">
<?php echo str_replace(['<h2 ', '</h2>'], ['<h3 ', '</h3>'], $blocks($item['content'])); ?>

			</div>
			<div style="margin-top:var(--wp--preset--spacing--40)" class="wp-block-post-date has-small-font-size"><a href="<?php echo $e($url($item)); ?>"><time datetime="<?php echo date('c', strtotime($item['published_date']) ?: 0); ?>"><?php echo $date($item['published_date']); ?></time></a></div>
		</div>
		</li><?php endforeach; ?></ul>
<?php endif; ?>
	</div>
<?php endif; ?>
</main>
<?php require __DIR__ . '/parts/footer.php'; ?>
