<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Tests\Unit;

use ReportedIp\Honeypot\Core\App;
use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Detection\DetectionPipeline;
use ReportedIp\Honeypot\Detection\DetectionResult;
use ReportedIp\Honeypot\Tests\TestCase;

/**
 * Gate against false reports: what visitors and crawlers do on an ordinary
 * website must not produce a single detection.
 */
final class OrdinaryTrafficTest extends TestCase
{
    private const BROWSER = [
        'User-Agent'      => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36',
        'Accept'          => 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
        'Accept-Language' => 'de-DE,de;q=0.9,en;q=0.8',
        'Accept-Encoding' => 'gzip, deflate, br',
        'Connection'      => 'keep-alive',
    ];

    public function testPageViews(): void
    {
        foreach ([
            '/', '/index.php', '/about/', '/contact/', '/services/', '/sample-page/', '/privacy-policy/',
            '/hello-world/', '/2024/09/responsive-web-design-2024/', '/2024/09/', '/category/security/',
            '/category/health/', '/category/dashboard/', '/category/garten-&-natur/', '/tag/login/',
            '/author/admin/', '/author/maximilian+m%C3%BCller/', '/page/2/', '/?p=12', '/?page_id=2', '/?cat=3',
            '/?s=wordpress+security', '/?s=O%27Connor+and+sons', '/?s=%22select+wine%22+or+beer',
            '/?s=union+jack+select+committee', '/?s=rock+%26+roll+--', '/?utm_source=newsletter&utm_medium=email',
            '/?fbclid=IwAR0abcdefghijklmnop0123456789', '/?gclid=EAIaIQobChMI0x0123456789abcdef',
            '/?ref=https://www.example.org/', '/?a[]=1&a[]=2&b[c][d]=3', '/?0=x&1=y',
            '/feed/', '/comments/feed/', '/?feed=rss2', '/sitemap.xml', '/wp-sitemap.xml', '/wp-sitemap-posts-post-1.xml',
            '/robots.txt', '/favicon.ico', '/ads.txt', '/security.txt', '/.well-known/security.txt',
            '/.well-known/traffic-advice', '/.well-known/acme-challenge/abc123', '/.well-known/change-password',
            '/wp-json/', '/wp-json/wp/v2/posts?per_page=5',
            '/wp-json/oembed/1.0/embed?url=https%3A%2F%2Fexample.com%2Fhello-world%2F',
            '/user/login', '/user/register', '/node/1', '/nicht-vorhanden/',
        ] as $uri) {
            $this->assertOrdinary($uri, $this->createRequest(['uri' => $uri, 'headers' => self::BROWSER]));
        }
    }

    public function testLoginAndPasswordResetPages(): void
    {
        foreach ([
            '/wp-login.php',
            '/wp-login.php?redirect_to=https%3A%2F%2Fexample.com%2Fwp-admin%2F&reauth=1',
            '/wp-login.php?redirect_to=%2Fwp-admin%2F',
            '/wp-login.php?action=lostpassword',
            '/wp-login.php?action=register',
            '/wp-login.php?checkemail=confirm',
            '/wp-login.php?action=rp&key=abcDEF123456&login=erika',
            '/wp-login.php?loggedout=true&wp_lang=de_DE',
        ] as $uri) {
            $this->assertOrdinary($uri, $this->createRequest(['uri' => $uri, 'headers' => self::BROWSER]));
        }

        $this->assertOrdinary('password reset', $this->createRequest([
            'uri'      => '/wp-login.php?action=lostpassword',
            'method'   => 'POST',
            'headers'  => self::BROWSER + ['Referer' => 'https://example.com/wp-login.php?action=lostpassword'],
            'body'     => 'user_login=erika%40example.org&redirect_to=&wp-submit=Get+New+Password',
            'postData' => ['user_login' => 'erika@example.org', 'redirect_to' => '', 'wp-submit' => 'Get New Password'],
        ]));
    }

    public function testComments(): void
    {
        $texts = [
            'Thanks, great post! I use `npm run build` and `composer install` every day.',
            "Nice article.\n--\nErika Mustermann",
            'Our system (Windows 11) works; update the page /* soon */ please, order by 24 December or later.',
            'Call me: 0049 171 1234567 or 0171234567890. The "best" and the rest = fine.',
            "Don't panic, it's O'Connor's idea and mine",
            'Please select a date from the list (select one of three) and drop me a line; delete the old one.',
            'Danke für den Beitrag, sehr hilfreich. Viele Grüße aus München',
        ];
        foreach ($texts as $text) {
            $post = [
                'comment' => $text, 'author' => 'Łukasz Żółć', 'email' => 'erika@example.org',
                'url' => 'https://erika.example.org', 'hp_field' => '', 'submit' => 'Post Comment',
                'comment_post_ID' => '1', 'comment_parent' => '0',
            ];
            $this->assertOrdinary($text, $this->createRequest([
                'uri'      => '/wp-comments-post.php',
                'method'   => 'POST',
                'headers'  => self::BROWSER + [
                    'Content-Type' => 'application/x-www-form-urlencoded',
                    'Referer'      => 'https://example.com/hello-world/?replytocom=3',
                ],
                'body'     => http_build_query($post),
                'postData' => $post,
            ]));
        }
    }

    public function testEverydayHeaders(): void
    {
        $cookies = [
            '_ga'     => 'GA1.1.1234567890.1735689600',
            '_fbp'    => 'fb.1.1735689600000.1234567890',
            '__cf_bm' => 'abcDEF123456789.xyz-1735689600-1.0.1.1-AbCdEf',
            'prefs'   => ['theme' => 'dark'],
        ];
        $this->assertOrdinary('analytics cookies', $this->createRequest([
            'headers' => self::BROWSER + ['Cookie' => '_ga=GA1.1.1234567890.1735689600; _fbp=fb.1.1735689600000.1234567890'],
            'cookies' => $cookies,
        ]));
        $this->assertOrdinary('company proxy', $this->createRequest([
            'headers' => self::BROWSER + ['X-Forwarded-For' => '192.168.1.23, 10.0.0.5', 'Via' => '1.1 proxy (squid/5.7)'],
        ]));
        $this->assertOrdinary('internationalized domain', $this->createRequest([
            'headers' => ['Host' => 'xn--mller-kva.example'] + self::BROWSER,
        ]));
        $this->assertOrdinary('own search page as referer', $this->createRequest([
            'uri'     => '/hello-world/',
            'headers' => self::BROWSER + ['Referer' => 'https://example.com/?s=%3Cscript%3E+union+select'],
        ]));
    }

    public function testCrawlers(): void
    {
        foreach ([
            'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
            'Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)',
            'DuckDuckBot/1.1; (+http://duckduckgo.com/duckduckbot.html)',
            'facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)',
            'Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)',
            'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)',
        ] as $agent) {
            foreach (['/', '/hello-world/', '/category/security/', '/robots.txt', '/wp-sitemap.xml', '/feed/'] as $uri) {
                $request = $this->createRequest(['uri' => $uri, 'headers' => ['User-Agent' => $agent, 'Accept' => '*/*']]);
                $results = App::dropWeakSignals(DetectionPipeline::createDefault()->analyze($request));
                $this->t->assertEquals('', self::describe($results), $agent . ' on ' . $uri);
            }
        }
    }

    public function testAssetsOfOwnPagesAreSkipped(): void
    {
        foreach ([
            '/wp-includes/js/jquery/jquery.min.js?ver=3.7.1', '/wp-includes/css/dist/block-library/style.min.css',
            '/wp-content/plugins/woocommerce/assets/css/woocommerce-layout.css?ver=8.3.1', '/favicon.ico',
        ] as $uri) {
            $this->t->assertTrue(App::isPageAsset($this->createRequest(['uri' => $uri])), $uri);
        }
        foreach ([
            '/x.png?id=1+UNION+SELECT+1', '/a.css?x=sleep(1)', '/a.js?ver=%3Cscript%3E',
            '/wp-content/themes/Avada/style.css', '/wp-content/plugins/example/assets/app.js',
        ] as $uri) {
            $this->t->assertFalse(App::isPageAsset($this->createRequest(['uri' => $uri])), $uri);
        }
        $this->t->assertFalse(App::isPageAsset($this->createRequest(['uri' => '/a.css', 'method' => 'POST'])));
        $this->t->assertTrue(App::isPageAsset($this->createRequest([
            'uri'     => '/wp-content/plugins/example/assets/icon.svg',
            'headers' => ['Referer' => 'https://example.com/hello-world/'],
        ])));
    }

    public function testCrawlerNameOrLoginViewDoesNotHideAnAttack(): void
    {
        $results = App::dropWeakSignals(DetectionPipeline::createDefault()->analyze($this->createRequest([
            'uri'     => '/?cat=1+UNION+SELECT+user_pass+FROM+wp_users',
            'headers' => ['User-Agent' => 'Mozilla/5.0 (compatible; Googlebot/2.1)'],
        ])));
        $this->t->assertContains('SqlInjection', self::describe($results));
        foreach (["/wp-login.php?action='", '/wp-login.php?log=admin&pwd=x'] as $uri) {
            $results = DetectionPipeline::createDefault()->analyze($this->createRequest(['uri' => $uri, 'headers' => self::BROWSER]));
            $this->t->assertNotEmpty(App::dropWeakSignals($results), $uri);
        }
    }

    private function assertOrdinary(string $label, Request $request): void
    {
        $results = [];
        // public/index.php turns every warning into an exception. An analyzer that
        // trips over unusual input would fail silently otherwise.
        set_error_handler(static function (int $severity, string $message): never {
            throw new \ErrorException($message, 0, $severity);
        });
        // A fault that was logged a moment ago would stay quiet.
        array_map(unlink(...), glob(sys_get_temp_dir() . '/hp-analyzer-*') ?: []);
        $log = (string) tempnam(sys_get_temp_dir(), 'hp');
        $previous = ini_set('error_log', $log);
        try {
            $results = DetectionPipeline::createDefault()->analyze($request);
        } finally {
            restore_error_handler();
            ini_set('error_log', (string) $previous);
            $errors = (string) file_get_contents($log);
            unlink($log);
        }
        $this->t->assertEquals('', $errors, 'Analyzer failed: ' . $label);
        $this->t->assertEquals('', self::describe($results), 'False positive: ' . $label);
    }

    /**
     * @param DetectionResult[] $results
     */
    private static function describe(array $results): string
    {
        return implode(' | ', array_map(
            static fn (DetectionResult $r): string => $r->getAnalyzerName() . ' ' . $r->getScore() . ': ' . $r->getComment(),
            $results
        ));
    }
}
