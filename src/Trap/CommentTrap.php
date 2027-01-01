<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Trap;

use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Core\Response;
use ReportedIp\Honeypot\Profile\CmsProfile;

/**
 * Comment submission trap.
 *
 * Accepts spam comments and sends the visitor back to the commented post, as
 * the real systems do with a comment that waits for moderation.
 */
class CommentTrap implements TrapInterface
{
    public function getName(): string
    {
        return 'comment';
    }

    public function handle(Request $request, Response $response, CmsProfile $profile): Response
    {
        foreach ($profile->getDefaultHeaders() as $name => $value) {
            $response->setHeader($name, $value);
        }

        if (!$request->isPost()) {
            return $response->setStatusCode(405)->setHeader('Allow', 'POST')->setContentType('text/plain;charset=UTF-8')->setBody('');
        }

        $isWordPress = $profile->getName() === 'wordpress';
        $postId = $isWordPress
            ? (int) $request->getPostParam('comment_post_ID')
            : (preg_match('#^/comment/reply/node/(\d+)#', $request->getPath(), $match) === 1 ? (int) $match[1] : 0);
        $commentId = random_int(100, 9999);

        foreach ($profile->getSiteContent() as $entry) {
            if ((int) $entry['id'] === $postId) {
                return $isWordPress
                    ? $response->redirect($entry['url'] . '?unapproved=' . $commentId . '&moderation-hash=' . bin2hex(random_bytes(16)) . '#comment-' . $commentId)
                    : $response->redirect($entry['url'], 303);
            }
        }

        // WordPress answers a comment on an unknown post with an empty page
        return $isWordPress
            ? $response->setContentType('text/html; charset=UTF-8')->setBody('')
            : (new NotFoundTrap())->handle($request, $response, $profile);
    }
}
