<?php

/**
 * WordPress single post or page.
 *
 * Variables: see parts/setup.php, plus $post
 */

require __DIR__ . '/parts/setup.php';

$entry = $post;
$id = (int) $entry['id'];
$isPage = $entry['content_type'] === 'page';
$pageTitle = $e($entry['title']) . ' &#8211; ' . $siteName;
$bodyClass = $isPage
    ? "wp-singular page-template-default page page-id-{$id}"
    : "wp-singular post-template-default single single-post postid-{$id} single-format-standard";

// Newest first: the previous post is the next one in the list.
$position = array_search($id, array_map('intval', array_column($posts, 'id')), true);
$older = $position === false ? null : ($posts[$position + 1] ?? null);
$newer = $position === false ? null : ($posts[$position - 1] ?? null);

require __DIR__ . '/parts/header.php';
?>
<main id="wp--skip-link--target" class="wp-block-group has-global-padding is-layout-constrained wp-block-group-is-layout-constrained" style="margin-top:var(--wp--preset--spacing--60)">
	<div class="wp-block-group alignfull has-global-padding is-layout-constrained wp-block-group-is-layout-constrained" style="padding-top:var(--wp--preset--spacing--60);padding-bottom:var(--wp--preset--spacing--60)">
		<h1 class="wp-block-post-title"><?php echo $e($entry['title']); ?></h1>
<?php if (!$isPage): ?>
		<div class="wp-block-group has-small-font-size is-layout-flex wp-container-core-group-is-layout-fd1a9a6d wp-block-group-is-layout-flex" style="margin-bottom:var(--wp--preset--spacing--60)">
			<p class="wp-block-paragraph"><?php echo $t('Written by', 'Geschrieben von'); ?></p>
			<div class="wp-block-post-author-name"><?php echo $e($entry['author']); ?></div>
			<p class="wp-block-paragraph"><?php echo $t('on', 'am'); ?></p>
			<div class="wp-block-post-date"><time datetime="<?php echo date('c', strtotime($entry['published_date']) ?: 0); ?>"><?php echo $date($entry['published_date']); ?></time></div>
		</div>
<?php endif; ?>
		<div class="entry-content alignfull wp-block-post-content has-global-padding is-layout-constrained wp-block-post-content-is-layout-constrained">
<?php echo $blocks($entry['content']); ?>

		</div>
<?php if (!$isPage): ?>
		<div class="wp-block-group alignwide is-layout-flow wp-block-group-is-layout-flow" style="margin-top:var(--wp--preset--spacing--60);margin-bottom:var(--wp--preset--spacing--60)">
			<nav class="wp-block-group alignwide is-content-justification-space-between is-nowrap is-layout-flex wp-block-group-is-layout-flex" aria-label="<?php echo $t('Post navigation', 'Beitragsnavigation'); ?>" style="border-top:1px solid var(--wp--preset--color--accent-6);padding-top:var(--wp--preset--spacing--40);padding-bottom:var(--wp--preset--spacing--40)">
				<div class="post-navigation-link-previous wp-block-post-navigation-link"><?php if ($older !== null): ?><span class="wp-block-post-navigation-link__arrow-previous is-arrow-arrow" aria-hidden="true">&larr;</span><a href="<?php echo $e($url($older)); ?>" rel="prev"><?php echo $e($older['title']); ?></a><?php endif; ?></div>
				<div class="post-navigation-link-next wp-block-post-navigation-link"><?php if ($newer !== null): ?><a href="<?php echo $e($url($newer)); ?>" rel="next"><?php echo $e($newer['title']); ?></a><span class="wp-block-post-navigation-link__arrow-next is-arrow-arrow" aria-hidden="true">&rarr;</span><?php endif; ?></div>
			</nav>
		</div>
		<div class="wp-block-comments wp-block-comments-query-loop" style="margin-top:var(--wp--preset--spacing--70);margin-bottom:var(--wp--preset--spacing--70)">
			<h2 class="wp-block-heading has-x-large-font-size"><?php echo $t('Comments', 'Kommentare'); ?></h2>
<?php if ($entry['slug'] === 'hello-world'): ?>
			<h3 id="comments" class="wp-block-comments-title has-large-font-size"><?php echo $t('One response to', 'Eine Antwort zu'), $t(' &#8220;', ' &#8222;'), $e($entry['title']), $t('&#8221;', '&#8220;'); ?></h3>
			<ol class="wp-block-comment-template"><li id="comment-1" class="comment even thread-even depth-1">
				<div class="wp-block-comment-date"><time datetime="<?php echo date('c', strtotime($entry['published_date']) ?: 0); ?>"><a href="<?php echo $e($url($entry)); ?>#comment-1"><?php echo $date($entry['published_date']); ?></a></time></div>
				<div class="wp-block-comment-author-name"><a rel="external nofollow ugc" href="https://wordpress.org/" target="_self"><?php echo $t('A WordPress Commenter', 'Ein WordPress-Kommentator'); ?></a></div>
				<div class="wp-block-comment-content"><p><?php echo $t(
                    'Hi, this is a comment.<br />To get started with moderating, editing, and deleting comments, please visit the Comments screen in the dashboard.',
                    'Hallo, dies ist ein Kommentar.<br />Um mit dem Freischalten, Bearbeiten und Löschen von Kommentaren zu beginnen, besuche bitte die Kommentare-Ansicht im Dashboard.'
                ); ?></p></div>
			</li></ol>
<?php endif; ?>
			<div id="respond" class="comment-respond wp-block-post-comments-form">
				<h3 id="reply-title" class="comment-reply-title"><?php echo $t('Leave a Reply', 'Schreibe einen Kommentar'); ?></h3><form action="<?php echo $base; ?>/wp-comments-post.php" method="post" id="commentform" class="comment-form"><p class="comment-notes"><span id="email-notes"><?php echo $t('Your email address will not be published.', 'Deine E-Mail-Adresse wird nicht veröffentlicht.'); ?></span> <span class="required-field-message"><?php echo $t('Required fields are marked', 'Erforderliche Felder sind mit'); ?> <span class="required">*</span><?php echo $t('', ' markiert'); ?></span></p><p class="comment-form-comment"><label for="comment"><?php echo $t('Comment', 'Kommentar'); ?> <span class="required">*</span></label> <textarea id="comment" name="comment" cols="45" rows="8" maxlength="65525" required></textarea></p><p class="comment-form-author"><label for="author">Name <span class="required">*</span></label> <input id="author" name="author" type="text" value="" size="30" maxlength="245" autocomplete="name" required /></p>
<p class="comment-form-email"><label for="email"><?php echo $t('Email', 'E-Mail-Adresse'); ?> <span class="required">*</span></label> <input id="email" name="email" type="email" value="" size="30" maxlength="100" aria-describedby="email-notes" autocomplete="email" required /></p>
<p class="comment-form-url"><label for="url">Website</label> <input id="url" name="url" type="url" value="" size="30" maxlength="200" autocomplete="url" /></p>
<p class="comment-form-cookies-consent"><input id="wp-comment-cookies-consent" name="wp-comment-cookies-consent" type="checkbox" value="yes" /> <label for="wp-comment-cookies-consent"><?php echo $t('Save my name, email, and website in this browser for the next time I comment.', 'Meinen Namen, meine E-Mail-Adresse und meine Website in diesem Browser für die nächste Kommentierung speichern.'); ?></label></p>
<div style="position:absolute;left:-9999px" aria-hidden="true"><label>Leave this field empty <input type="text" name="url_verify" value="" tabindex="-1" autocomplete="off" /></label></div>
<p class="form-submit wp-block-button"><input name="submit" type="submit" id="submit" class="wp-block-button__link wp-element-button" value="<?php echo $t('Post Comment', 'Kommentar abschicken'); ?>" /> <input type='hidden' name='comment_post_ID' value='<?php echo $id; ?>' id='comment_post_ID' />
<input type='hidden' name='comment_parent' id='comment_parent' value='0' />
</p></form>	</div><!-- #respond -->
		</div>
<?php endif; ?>
	</div>
<?php if (!$isPage && count($posts) > 1): ?>
	<div class="wp-block-group alignwide has-global-padding is-layout-constrained wp-block-group-is-layout-constrained" style="padding-top:var(--wp--preset--spacing--60);padding-bottom:var(--wp--preset--spacing--60)">
		<h2 class="wp-block-heading alignwide has-small-font-size" style="font-style:normal;font-weight:700;letter-spacing:1.4px;text-transform:uppercase"><?php echo $t('More posts', 'Weitere Beiträge'); ?></h2>
		<div class="wp-block-query alignwide is-layout-flow wp-block-query-is-layout-flow">
			<ul class="alignfull wp-block-post-template is-layout-flow wp-container-core-post-template-is-layout-b4d04ffe wp-block-post-template-is-layout-flow"><?php foreach (array_slice($posts, 0, 4) as $item): ?><li class="wp-block-post post-<?php echo (int) $item['id']; ?> post type-post status-publish format-standard hentry">
				<div class="wp-block-group alignfull is-content-justification-space-between is-nowrap is-layout-flex wp-block-group-is-layout-flex" style="border-bottom:1px solid var(--wp--preset--color--accent-6);padding-top:var(--wp--preset--spacing--30);padding-bottom:var(--wp--preset--spacing--30)">
					<h3 class="wp-block-post-title has-large-font-size"><a href="<?php echo $e($url($item)); ?>" target="_self"><?php echo $e($item['title']); ?></a></h3>
					<div class="has-text-align-right wp-block-post-date"><a href="<?php echo $e($url($item)); ?>"><time datetime="<?php echo date('c', strtotime($item['published_date']) ?: 0); ?>"><?php echo $date($item['published_date']); ?></time></a></div>
				</div>
			</li><?php endforeach; ?></ul>
		</div>
	</div>
<?php endif; ?>
</main>
<?php require __DIR__ . '/parts/footer.php'; ?>
