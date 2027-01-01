<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Tests\Unit;

use ReportedIp\Honeypot\Core\App;
use ReportedIp\Honeypot\Core\Config;
use ReportedIp\Honeypot\Core\Response;
use ReportedIp\Honeypot\Core\Router;
use ReportedIp\Honeypot\Detection\BotDetector;
use ReportedIp\Honeypot\Detection\DetectionPipeline;
use ReportedIp\Honeypot\Detection\DetectionResult;
use ReportedIp\Honeypot\Detection\SpiderTrap;
use ReportedIp\Honeypot\Profile\CmsProfile;
use ReportedIp\Honeypot\Tests\TestCase;

/**
 * Walks through the three emulated sites the way honest clients do. Whoever only
 * follows the links we print, or asks for what such a client always asks for,
 * must never be reported.
 */
final class OrdinaryVisitorsTest extends TestCase
{
    private const SITES = ['wordpress', 'drupal', 'joomla'];

    private const BROWSER = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36';

    /** Crawlers that follow robots.txt and open everything it allows. */
    private const CRAWLERS = [
        'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
        'Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Mobile Safari/537.36 (compatible; GoogleOther)',
        'Mozilla/5.0 (compatible; PetalBot;+https://webmaster.petalsearch.com/site/petalbot)',
        'Mozilla/5.0 (compatible; ExampleSearch/1.0; small search engine bot; +https://search.example/bot)',
        'Mozilla/5.0 (compatible; SiteAuditBot/0.97; +http://www.semrush.com/bot.html)',
        'W3C-checklink/5.0.0 [4.3] libwww-perl/6.72',
    ];

    private const FEED_READERS = [
        'Feedly/1.0 (+http://www.feedly.com/fetcher.html; 12 subscribers; like FeedFetcher-Google)',
        'Mozilla/5.0 (compatible; Miniflux/2.2.3; +https://miniflux.app)',
        'FreshRSS/1.25.0 (Linux; https://freshrss.org)',
        'Tiny Tiny RSS/24.11 (https://tt-rss.org/)',
        'NetNewsWire (RSS Reader; https://netnewswire.com/)',
        'Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Thunderbird/128.5.0',
        'SimplePie/1.8.0 (Feed Parser; http://simplepie.org; Allow like Gecko) Build/1729159200',
        'Example Feed Bot/1.0 (+https://reader.example/bot)',
    ];

    private const UPTIME_MONITORS = [
        'Mozilla/5.0+(compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)',
        'Pingdom.com_bot_version_1.4_(http://www.pingdom.com/)',
        'Better Uptime Bot Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/88.0.4324.96 Safari/537.36',
        'HetrixTools Uptime Monitoring Bot. https://hetrix.tools/uptime-monitoring-bot.html',
        'Uptime-Kuma/1.23.16',
        'check_http/v2.4.0 (monitoring-plugins 2.4.0)',
        'Blackbox Exporter/0.25.0',
        'jetmon/1.0 (Jetpack Site Uptime Monitor by WordPress.com)',
        'Mozilla/5.0 (compatible; StatusCake; +https://www.statuscake.com)',
    ];

    /** Mail clients, messengers and networks that show a preview of a link. */
    private const LINK_PREVIEWS = [
        'Mastodon/4.3.1 (http.rb/5.2.0; +https://social.example/) Bot',
        'Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)',
        'facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)',
        'WhatsApp/2.24.25.78 A',
        'TelegramBot (like TwitterBot)',
        'Mozilla/5.0 (Windows NT 6.1; WOW64) SkypeUriPreview Preview/0.5 skype-url-preview@microsoft.com',
        'Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)',
        'Synapse (bot; +https://github.com/matrix-org/synapse)',
        'Mozilla/5.0 (Windows NT 5.1; rv:11.0) Gecko Firefox/11.0 (via ggpht.com GoogleImageProxy)',
        'YahooMailProxy; https://help.yahoo.com/kb/yahoo-mail-proxy-SLN28749.html',
        'Iframely/1.3.1 (+https://iframely.com/docs/about)',
        'WordPress/6.8.1; https://blog.example',
    ];

    private const ACCESSIBILITY_CHECKERS = [
        'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/141.0.0.0 Safari/537.36 pa11y/8.0.0',
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36 Chrome-Lighthouse',
        'W3C_Validator/1.3 http://validator.w3.org/services',
        'Validator.nu/LV http://validator.w3.org/services',
        'Mozilla/5.0 (compatible; MSIE 10.0; Windows NT 6.1; Trident/6.0) LinkCheck by Siteimprove.com',
        'Example Accessibility Bot/2.0 (+https://a11y.example/bot)',
    ];

    /** What browsers, crawlers and apps ask every site for without a link to it. */
    private const USUAL_FILES = [
        '/robots.txt', '/sitemap.xml', '/sitemap_index.xml', '/wp-sitemap.xml', '/wp-sitemap-users-1.xml', '/author-sitemap.xml',
        '/favicon.ico', '/apple-touch-icon.png', '/apple-touch-icon-precomposed.png', '/apple-touch-icon-120x120.png',
        '/manifest.json', '/site.webmanifest', '/browserconfig.xml', '/ads.txt', '/app-ads.txt', '/humans.txt', '/llms.txt',
        '/security.txt', '/.well-known/security.txt', '/.well-known/traffic-advice', '/.well-known/change-password',
        '/.well-known/assetlinks.json', '/.well-known/apple-app-site-association', '/apple-app-site-association',
        '/.well-known/acme-challenge/8303', '/.well-known/host-meta', '/.well-known/webfinger?resource=acct:admin@example.com',
        '/.well-known/nodeinfo', '/login', '/login/', '/nicht-mehr-da/',
    ];

    private string $dir = '';
    private CmsProfile $profile;
    private Router $router;

    /** @var array<string, \ReportedIp\Honeypot\Trap\TrapInterface> */
    private array $traps;

    public function tearDown(): void
    {
        // Release the SQLite file before deleting it (Windows).
        unset($this->traps, $this->router, $this->profile);
        gc_collect_cycles();
        foreach (array_merge(glob($this->dir . '/*') ?: [], glob($this->dir . '/.*') ?: []) as $file) {
            if (is_file($file)) {
                @unlink($file);
            }
        }
        @rmdir($this->dir);
    }

    public function testWhoFollowsOurLinksIsNotReported(): void
    {
        $agents = [
            self::BROWSER, ...self::CRAWLERS, ...self::ACCESSIBILITY_CHECKERS, ...self::LINK_PREVIEWS, ...self::UPTIME_MONITORS,
        ];
        foreach (self::SITES as $cms) {
            $this->boot($cms);
            $uris = $this->linkedUris();
            $this->t->assertGreaterThan(7, count($uris), $cms . ': ' . implode(' ', $uris));
            foreach ($agents as $agent) {
                foreach ($uris as $uri) {
                    $this->assertNotReported($cms, $agent, ['uri' => $uri]);
                }
            }
            $this->tearDown();
        }
    }

    public function testUsualFilesAndFeeds(): void
    {
        $feeds = [
            'wordpress' => ['/feed/', '/feed', '/feed/atom/', '/comments/feed/', '/?feed=rss2', '/hello-world/feed/', '/category/news/feed/'],
            'drupal'    => ['/rss.xml', '/feed', '/taxonomy/term/1/feed'],
            'joomla'    => ['/?format=feed&type=rss', '/index.php?format=feed&type=atom'],
        ];
        foreach (self::SITES as $cms) {
            $this->boot($cms);
            foreach ([self::BROWSER, ...self::CRAWLERS, ...self::LINK_PREVIEWS, ...self::ACCESSIBILITY_CHECKERS] as $agent) {
                foreach (self::USUAL_FILES as $uri) {
                    $this->assertNotReported($cms, $agent, ['uri' => $uri]);
                }
            }
            foreach ([self::BROWSER, ...self::FEED_READERS] as $agent) {
                foreach (['/', '/favicon.ico', '/atom.xml', '/index.xml', '/rss', ...$feeds[$cms]] as $uri) {
                    $this->assertNotReported($cms, $agent, ['uri' => $uri, 'headers' => ['If-None-Match' => '"5e-61"', 'Accept' => 'application/rss+xml, */*;q=0.1']]);
                }
            }
            foreach (self::UPTIME_MONITORS as $agent) {
                foreach (['GET', 'HEAD'] as $method) {
                    $this->assertNotReported($cms, $agent, ['uri' => '/', 'method' => $method]);
                }
            }
            $this->tearDown();
        }
    }

    public function testFormsOfAVisitor(): void
    {
        $forms = [
            'wordpress' => [
                ['GET', '/?s=' . rawurlencode('東京：レストラン／カフェ'), []],
                ['GET', '/?s=' . rawurlencode('می‌خواهم'), []],
                ['POST', '/wp-comments-post.php', [
                    'comment' => "Sehr schön 👨‍👩‍👧, danke!\nGrüße aus Köln", 'author' => 'Jürgen', 'email' => 'j@example.org', 'url' => '',
                    'submit' => 'Post Comment', 'comment_post_ID' => '1', 'comment_parent' => '0',
                ]],
                ['POST', '/contact', ['name' => 'Erika', 'email' => 'erika@example.org', 'subject' => 'Offer', 'message' => 'Please call me (0171 1234567).']],
            ],
            'drupal' => [
                ['GET', '/user', []],
                ['GET', '/user/login', []],
                ['GET', '/user/register', []],
                ['POST', '/contact', [
                    'name' => 'Erika', 'mail' => 'erika@example.org', 'subject' => [['value' => 'Offer']],
                    'message' => [['value' => 'What does it cost & when can you start?']], 'form_id' => 'contact_message_feedback_form', 'op' => 'Send message',
                ]],
                ['POST', '/user/password', ['name' => 'erika@example.org', 'form_id' => 'user_pass', 'op' => 'Submit']],
            ],
            'joomla' => [
                ['GET', '/index.php/component/users/login', []],
                ['POST', '/contact', ['jform' => [
                    'contact_name' => 'Erika', 'contact_email' => 'erika@example.org', 'contact_subject' => 'Offer', 'contact_message' => 'Hello, "how much" is it?',
                ], 'option' => 'com_contact', 'task' => 'contact.submit']],
            ],
        ];
        foreach ($forms as $cms => $requests) {
            $this->boot($cms);
            foreach ($requests as [$method, $uri, $post]) {
                $this->assertNotReported($cms, self::BROWSER, [
                    'uri' => $uri, 'method' => $method, 'postData' => $post, 'body' => http_build_query($post),
                    'headers' => $post === [] ? [] : ['Content-Type' => 'application/x-www-form-urlencoded', 'Origin' => 'https://example.com'],
                ]);
            }
            $this->tearDown();
        }
    }

    public function testWordPressPingback(): void
    {
        $this->boot('wordpress');
        $agent = 'The Incutio XML-RPC PHP Library -- WordPress/6.8.1';
        $ping = self::pingback('https://blog.example/my-article/', 'https://example.com/hello-world/');
        $this->assertNotReported('wordpress', $agent, $ping);
        // The other side checks the link of a pingback it got from us.
        $this->assertNotReported('wordpress', 'WordPress/6.8.1; https://blog.example; verifying pingback from 203.0.113.5', ['uri' => '/hello-world/']);

        foreach ([
            'foreign target'  => self::pingback('https://blog.example/a/', 'https://victim.example/'),
            'internal source' => self::pingback('http://127.0.0.1:8080/', 'https://example.com/hello-world/'),
            'own source'      => self::pingback('https://example.com/x/', 'https://example.com/hello-world/'),
            'several calls'   => ['body' => str_repeat($ping['body'], 2)] + $ping,
        ] as $label => $request) {
            $this->t->assertNotEmpty($this->reported($agent, $request), $label);
        }
        $this->t->assertNotEmpty($this->reported('Mozilla/5.0 (Windows NT 10.0)', $ping), 'not sent by WordPress');
    }

    /**
     * @return array{uri: string, method: string, headers: array<string, string>, body: string}
     */
    private static function pingback(string $source, string $target): array
    {
        return [
            'uri' => '/xmlrpc.php', 'method' => 'POST', 'headers' => ['Content-Type' => 'text/xml'],
            'body' => '<?xml version="1.0"?><methodCall><methodName>pingback.ping</methodName><params>'
                . "<param><value><string>{$source}</string></value></param>\n<param><value><string>{$target}</string></value></param>"
                . '</params></methodCall>',
        ];
    }

    private function boot(string $cms): void
    {
        $this->dir = sys_get_temp_dir() . '/hp-visitors-' . bin2hex(random_bytes(4));
        mkdir($this->dir);
        $config = new Config(['cms_profile' => $cms, 'db_path' => $this->dir . '/' . $cms . '.sqlite']);
        $app = new App($config);
        [$this->profile, $this->traps] = (fn (): array => [$this->profile, $this->traps])->call($app);
        $this->profile->setSiteUrl('https://example.com');
        $this->router = new Router($this->profile, $config);
    }

    /**
     * Every address the site links to, loads or sends a search form to, as far as
     * robots.txt allows it. The bait links are disallowed there.
     *
     * @return list<string>
     */
    private function linkedUris(): array
    {
        $robots = $this->open('/robots.txt')->getBody();
        preg_match_all('/^Disallow: (\S+)$/m', $robots, $disallowed);
        foreach (SpiderTrap::all() as $bait) {
            $this->t->assertTrue(in_array($bait, $disallowed[1], true), $bait . ' in robots.txt');
        }

        $seen = [];
        $queue = ['/', '/sitemap.xml', '/wp-sitemap.xml'];
        while ($queue !== []) {
            $uri = explode('#', (string) array_shift($queue))[0];
            foreach (array_diff($disallowed[1], ['/wp-admin/']) as $prefix) {
                if (str_starts_with($uri, $prefix)) {
                    continue 2;
                }
            }
            if ($uri === '' || isset($seen[$uri])) {
                continue;
            }
            $seen[$uri] = true;
            $response = $this->open($uri);
            $html = $response->getBody();
            preg_match_all('#(?:\b(?:href|src)=["\']|<loc>|<link>)([^"\'<]+)#i', $html, $links);
            preg_match_all('#<form\b(?=[^>]*\bmethod=["\']get)[^>]*\baction=["\']([^"\']*)[^>]*>.*?<input\b(?=[^>]*type=["\'](?:search|text))[^>]*\bname=["\']([^"\']+)#is', $html, $searches, PREG_SET_ORDER);
            foreach ($searches as [, $action, $field]) {
                $links[1][] = $action . (str_contains($action, '?') ? '&' : '?') . $field . '=opening+hours';
            }
            foreach ([...$links[1], $response->getHeaders()['Location'] ?? ''] as $link) {
                $link = preg_replace('#^https://example\.com(?=/|$)#', '', html_entity_decode($link, ENT_QUOTES, 'UTF-8'));
                if (str_starts_with((string) $link, '/') && !str_starts_with((string) $link, '//')) {
                    $queue[] = (string) $link;
                }
            }
        }

        return array_map(strval(...), array_keys($seen));
    }

    private function open(string $uri): Response
    {
        $request = $this->createRequest(['uri' => $uri]);

        return $this->traps[$this->router->route($request)['trap']]->handle($request, new Response(), $this->profile);
    }

    /**
     * @param array<string, mixed> $request
     */
    private function assertNotReported(string $cms, string $agent, array $request): void
    {
        $results = array_map(
            static fn (DetectionResult $r): string => $r->getAnalyzerName() . ' ' . $r->getScore() . ': ' . $r->getComment(),
            $this->reported($agent, $request)
        );
        $this->t->assertEquals('', implode(' | ', $results), sprintf('%s: "%s" asks for %s: %s', $cms, $agent, $request['uri'], implode(' | ', $results)));
    }

    /**
     * The detections App::handle() would log for this request.
     *
     * @param array<string, mixed> $options
     * @return DetectionResult[]
     */
    private function reported(string $agent, array $options): array
    {
        static $pipeline = null;
        $pipeline ??= DetectionPipeline::createDefault();

        $options['headers'] = ($options['headers'] ?? []) + ['User-Agent' => $agent, 'Accept' => '*/*'];
        $request = $this->createRequest($options);
        if (App::isPageAsset($request)) {
            return [];
        }
        $route = $this->profile->matchRoute($request->getPath(), $request->getMethod(), $request->getQueryParams());
        $results = $pipeline->analyze($request);
        $isCrawler = in_array($route, ['content', 'home', 'misc'], true) && BotDetector::isLegitimateBot($agent);

        return $isCrawler || ($route === 'login' && !$request->isPost()) ? App::dropWeakSignals($results) : $results;
    }
}
