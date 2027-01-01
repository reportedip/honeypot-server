<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Tests\Unit;

use ReportedIp\Honeypot\Core\Response;
use ReportedIp\Honeypot\Detection\SpiderTrap;
use ReportedIp\Honeypot\Profile\DrupalProfile;
use ReportedIp\Honeypot\Profile\JoomlaProfile;
use ReportedIp\Honeypot\Profile\WordPressProfile;
use ReportedIp\Honeypot\Tests\TestCase;
use ReportedIp\Honeypot\Trap\LoginTrap;
use ReportedIp\Honeypot\Trap\MiscTrap;
use ReportedIp\Honeypot\Trap\SearchTrap;

final class TrapInputTest extends TestCase
{
    public function testArrayParametersDoNotBreakThePage(): void
    {
        set_error_handler(static function (int $severity, string $message): never {
            throw new \ErrorException($message, 0, $severity);
        });
        try {
            $login = (new LoginTrap())->handle($this->createRequest([
                'uri' => '/wp-login.php?action[]=x', 'method' => 'POST', 'postData' => ['log' => ['a'], 'pwd' => ['b']],
            ]), new Response(), new WordPressProfile());
            $search = (new SearchTrap())->handle($this->createRequest(['uri' => '/?s[]=x']), new Response(), new WordPressProfile());
        } finally {
            restore_error_handler();
        }
        $this->t->assertEquals(200, $login->getStatusCode());
        $this->t->assertEquals(200, $search->getStatusCode());
    }

    public function testRobotsTxtDisallowsEveryBaitPath(): void
    {
        foreach ([new WordPressProfile(), new DrupalProfile(), new JoomlaProfile()] as $profile) {
            $body = (new MiscTrap())->handle($this->createRequest(['uri' => '/robots.txt']), new Response(), $profile)->getBody();
            foreach (SpiderTrap::all() as $path) {
                $this->t->assertContains("Disallow: {$path}\n", $body);
            }
        }
    }
}
