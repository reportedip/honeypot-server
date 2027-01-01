<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Tests\Unit;

use ReportedIp\Honeypot\Installer\WebInstaller;
use ReportedIp\Honeypot\Persistence\Database;
use ReportedIp\Honeypot\Persistence\Whitelist;
use ReportedIp\Honeypot\Tests\TestCase;

final class WebInstallerTest extends TestCase
{
    private string $dir;
    private WebInstaller $installer;

    public function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/honeypot_install_test_' . uniqid();
        mkdir($this->dir . '/config', 0775, true);
        $this->installer = new WebInstaller($this->dir);
    }

    public function tearDown(): void
    {
        $files = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($this->dir, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::CHILD_FIRST
        );
        foreach ($files as $file) {
            $file->isDir() ? rmdir($file->getPathname()) : @unlink($file->getPathname());
        }
        @rmdir($this->dir);
    }

    private function token(): string
    {
        $this->installer->respond('GET', []);

        return trim((string) file_get_contents($this->dir . '/data/setup-token.txt'));
    }

    /**
     * @param array<string, mixed> $changes
     * @return array<string, mixed>
     */
    private function form(array $changes = []): array
    {
        return $changes + [
            'setup_token'      => $this->token(),
            'api_key'          => str_repeat('a', 64),
            'cms_profile'      => 'wordpress',
            'content_language' => 'en',
            'admin_path'       => '/my-panel-77',
            'admin_password'   => 'a long password',
        ];
    }

    private function isInstalled(): bool
    {
        return file_exists($this->dir . '/config/config.php');
    }

    public function testFirstPageAsksForTheTokenAndDoesNotNameTheProduct(): void
    {
        $body = $this->installer->respond('GET', [])->getBody();

        $this->t->assertContains('data/setup-token.txt', $body);
        $this->t->assertEquals(0, preg_match('/honeypot|reportedip/i', $body));
        $this->t->assertNotContains($this->token(), $body);
        $this->t->assertTrue(strlen($this->token()) === 32);
    }

    public function testNothingIsInstalledWithoutTheRightToken(): void
    {
        foreach ([[], ['setup_token' => ''], ['setup_token' => 'wrong'], ['setup_token' => ['x']]] as $token) {
            $this->installer->respond('POST', $token + ['setup_token' => null] + $this->form());
        }
        $withoutToken = $this->form();
        unset($withoutToken['setup_token']);
        $this->installer->respond('POST', $withoutToken);

        $this->t->assertFalse($this->isInstalled());
        $this->t->assertFalse(file_exists($this->dir . '/data/honeypot.sqlite'));
    }

    public function testInstallsAndRemovesTheToken(): void
    {
        $this->t->assertContains('name="admin_password"', $this->installer->respond('POST', ['setup_token' => $this->token()])->getBody());
        $form = $this->form();
        $response = $this->installer->respond('POST', $form);

        $this->t->assertEquals(200, $response->getStatusCode());
        $config = require $this->dir . '/config/config.php';
        $this->t->assertEquals('/my-panel-77', $config['admin_path']);
        $this->t->assertTrue(password_verify('a long password', $config['admin_password_hash']));
        $this->t->assertEquals([], $config['trusted_proxies'], 'only what the operator names');
        $this->t->assertFalse(file_exists($this->dir . '/data/setup-token.txt'));
        $this->t->assertTrue((new Whitelist(new Database($this->dir . '/data/honeypot.sqlite')))->isWhitelisted('127.0.0.1'));

        $this->t->assertEquals(302, $this->installer->respond('POST', $form)->getStatusCode(), 'only once');
    }

    public function testNamesTheProxyThatHasToBeTrusted(): void
    {
        $server = $_SERVER;
        try {
            $_SERVER['REMOTE_ADDR'] = '10.0.0.2';
            $this->t->assertNotContains('10.0.0.2', $this->installer->respond('POST', ['setup_token' => $this->token()])->getBody(), 'no proxy, no warning');

            $_SERVER['HTTP_X_FORWARDED_FOR'] = '203.0.113.9';
            $this->t->assertContains('<code>10.0.0.2</code>', $this->installer->respond('POST', ['setup_token' => $this->token()])->getBody());
            $this->t->assertContains("<code>'10.0.0.2'</code>", $this->installer->respond('POST', $this->form())->getBody());
            $this->t->assertEquals([], (require $this->dir . '/config/config.php')['trusted_proxies'], 'only the operator can know this');
        } finally {
            $_SERVER = $server;
        }
    }

    public function testTrustsTheProxiesThatTheOperatorNames(): void
    {
        $server = $_SERVER;
        try {
            $_SERVER['REMOTE_ADDR'] = '10.0.0.2';
            $_SERVER['HTTP_X_FORWARDED_FOR'] = '203.0.113.9';
            $body = $this->installer->respond('POST', $this->form(['trusted_proxies' => " 10.0.0.2, fd00::/8\n"]))->getBody();
        } finally {
            $_SERVER = $server;
        }
        $this->t->assertNotContains('One step is missing', $body);
        $this->t->assertEquals(['10.0.0.2', 'fd00::/8'], (require $this->dir . '/config/config.php')['trusted_proxies']);
    }

    public function testSaysWhichSecretsHaveToBeEnteredAgain(): void
    {
        $body = $this->installer->respond('POST', $this->form(['api_key' => '', 'openai_key' => 'sk-test']))->getBody();
        $this->t->assertContains('Please enter the password and the OpenAI key again.', $body);
        $this->t->assertNotContains('sk-test', $body);
        $this->t->assertContains('Please enter the password again.', $this->installer->respond('POST', $this->form(['api_key' => '']))->getBody());
    }

    public function testRefusesWhenOnlyTheConfigIsMissing(): void
    {
        $form = $this->form();
        file_put_contents($this->dir . '/data/honeypot.sqlite', '');
        $log = ini_set('error_log', $this->dir . '/error.log');
        $response = $this->installer->respond('POST', $form);
        ini_set('error_log', (string) $log);

        $this->t->assertEquals(503, $response->getStatusCode());
        $this->t->assertEquals('Service Unavailable', $response->getBody());
        $this->t->assertFalse($this->isInstalled());
    }

    public function testRejectsUnsafeInput(): void
    {
        $unsafe = [
            'admin_path'      => ['/wp-admin', '/', '/a b c', "/x'y'z", '/admin/panel'],
            'admin_password'  => ['', 'short', str_repeat('x', 73)],
            'cms_profile'     => ['typo3', ['wordpress']],
            'api_key'         => ['', "key\nkey"],
            'trusted_proxies' => ['my-proxy', '10.0.0.2/99', "10.0.0.2, x' => 1"],
            'openai_base_url' => [
                'http://example.com/v1', 'https://127.0.0.1/v1', 'https://10.0.0.5/', 'https://169.254.169.254/latest',
                'https://[::1]/', 'https://user@8.8.8.8/', 'file:///etc/passwd', 'https://',
            ],
        ];
        foreach ($unsafe as $field => $values) {
            foreach ($values as $value) {
                $response = $this->installer->respond('POST', $this->form([$field => $value, 'openai_key' => 'sk-test']));
                $this->t->assertEquals(422, $response->getStatusCode(), $field . ' = ' . json_encode($value));
            }
        }
        $this->t->assertFalse($this->isInstalled());

        $response = $this->installer->respond('POST', $this->form(['openai_key' => 'sk-test', 'openai_base_url' => 'https://8.8.8.8/v1']));
        $this->t->assertEquals(200, $response->getStatusCode(), 'a public https address is accepted');
    }
}
