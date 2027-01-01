<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Trap;

use ReportedIp\Honeypot\Core\SiteSeed;
use ReportedIp\Honeypot\Profile\CmsProfile;

/**
 * Pages the web server writes itself: refusals and directory listings, in the
 * style of the server that answers the requests.
 */
final class ServerPage
{
    public static function forbidden(CmsProfile $profile): string
    {
        if (CmsProfile::runsOnNginx()) {
            return "<html>\r\n<head><title>403 Forbidden</title></head>\r\n<body>\r\n<center><h1>403 Forbidden</h1></center>\r\n"
                . "<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n";
        }
        $address = self::address($profile);

        return <<<HTML
<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">
<html><head>
<title>403 Forbidden</title>
</head><body>
<h1>Forbidden</h1>
<p>You don't have permission to access this resource.</p>
<hr>
{$address}
</body></html>

HTML;
    }

    /**
     * @param list<string> $directories
     */
    public static function listing(CmsProfile $profile, string $path, array $directories): string
    {
        $isNginx = CmsProfile::runsOnNginx();
        $title = htmlspecialchars('Index of ' . ($isNginx ? $path : rtrim($path, '/')), ENT_QUOTES, 'UTF-8');
        $rows = '';
        foreach ($directories as $directory) {
            $name = $directory . '/';
            // Any time in the two years before this release
            $time = SiteSeed::int('file-' . $path . $name, 1718000000, 1781000000);
            if (preg_match('#/(20\d\d)/(?:(\d\d)/)?$#', $path . $name, $match) === 1) {
                // Uploads belong to their month, and to the past
                $time = min((int) gmmktime(8, 0, $time % 30000, (int) ($match[2] ?? 1), $time % 27 + 1, (int) $match[1]), (int) gmmktime(0, 0, 0));
            }
            $link = '<a href="' . $name . '">' . $name . '</a>' . str_repeat(' ', max(1, ($isNginx ? 51 : 24) - strlen($name)));
            $rows .= $isNginx
                ? $link . gmdate('d-M-Y H:i', $time) . str_repeat(' ', 19) . "-\r\n"
                : '<img src="/icons/folder.gif" alt="[DIR]"> ' . $link . gmdate('Y-m-d H:i', $time) . "    -   \n";
        }

        if ($isNginx) {
            return "<html>\r\n<head><title>{$title}</title></head>\r\n<body>\r\n<h1>{$title}</h1><hr><pre><a href=\"../\">../</a>\r\n"
                . $rows . "</pre><hr></body>\r\n</html>\r\n";
        }
        $address = self::address($profile);

        return <<<HTML
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN">
<html>
 <head>
  <title>{$title}</title>
 </head>
 <body>
<h1>{$title}</h1>
<pre><img src="/icons/blank.gif" alt="Icon "> <a href="?C=N;O=D">Name</a>                    <a href="?C=M;O=A">Last modified</a>      <a href="?C=S;O=A">Size</a>  <a href="?C=D;O=A">Description</a><hr><img src="/icons/back.gif" alt="[PARENTDIR]"> <a href="../">Parent Directory</a>                             -   
{$rows}<hr></pre>
{$address}
</body></html>

HTML;
    }

    /**
     * Signature line of Apache with the name and port of the site.
     */
    public static function address(CmsProfile $profile): string
    {
        $url = parse_url($profile->getSiteUrl()) ?: [];
        $port = $url['port'] ?? (($url['scheme'] ?? '') === 'https' ? 443 : 80);

        return '<address>Apache/2.4.58 (Ubuntu) Server at ' . htmlspecialchars($url['host'] ?? 'localhost', ENT_QUOTES, 'UTF-8') . ' Port ' . $port . '</address>';
    }
}
