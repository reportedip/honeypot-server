<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Tests\Unit;

use ReportedIp\Honeypot\Content\ContentRepository;
use ReportedIp\Honeypot\Persistence\Database;
use ReportedIp\Honeypot\Persistence\WebhookRepository;
use ReportedIp\Honeypot\Tests\TestCase;

/**
 * Forms of the panel as a logged-in operator sends them. Each request runs in a
 * PHP process of its own, because pages send headers and start a session.
 */
final class AdminControllerTest extends TestCase
{
    private string $dir;
    private Database $db;

    public function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/honeypot_controller_test_' . uniqid();
        mkdir($this->dir);
        $this->db = new Database($this->dir . '/honeypot.sqlite');
        $this->db->initialize();
    }

    public function tearDown(): void
    {
        unset($this->db);
        array_map('unlink', glob($this->dir . '/*') ?: []);
        @rmdir($this->dir);
    }

    /**
     * @param array<string, mixed> $post
     * @return array{int, string} Status code, and the page or the message after a redirect.
     */
    private function post(string $path, array $post): array
    {
        file_put_contents($this->dir . '/request.json', json_encode(['path' => $path, 'post' => $post]));
        file_put_contents($this->dir . '/request.php', strtr(<<<'PHP'
            <?php
            use ReportedIp\Honeypot\{Admin\AdminController, Core\Config, Core\Request, Persistence\Database, Persistence\Whitelist};
            spl_autoload_register(static function (string $class): void {
                require %src% . str_replace('\\', '/', substr($class, strlen('ReportedIp\\Honeypot\\'))) . '.php';
            });
            ob_start();
            $sent = json_decode(file_get_contents(__DIR__ . '/request.json'), true);
            session_save_path(__DIR__);
            session_start();
            $_SESSION = ['hp_admin_auth' => ['ip' => '192.0.2.1', 'expires' => time() + 60], 'csrf_token' => 'token'];
            $config = new Config(['admin_path' => '/panel', 'db_path' => __DIR__ . '/honeypot.sqlite', 'auto_update' => false]);
            $db = new Database(__DIR__ . '/honeypot.sqlite');
            (new AdminController($config, $db, new Whitelist($db)))->handle(new Request(
                ['REMOTE_ADDR' => '192.0.2.1', 'REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/panel' . $sent['path']],
                [],
                $sent['post'] + ['csrf_token' => 'token']
            ));
            $page = ob_get_clean();
            echo json_encode([http_response_code(), $page !== '' ? $page : ($_SESSION['flash_message'] ?? '')]);
            PHP, ['%src%' => var_export(dirname(__DIR__, 2) . '/src/', true)]));

        $output = (string) shell_exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($this->dir . '/request.php') . ' 2>&1');

        return json_decode($output, true) ?? [0, $output];
    }

    public function testRefusedPostIsShownAgainWithItsText(): void
    {
        $posts = new ContentRepository($this->db);
        $saved = [
            'title' => 'Old title', 'slug' => 'old-post', 'content' => 'Old text', 'excerpt' => '', 'author' => 'admin', 'category' => '',
            'status' => 'published', 'published_date' => '2026-05-31 09:30:00', 'meta_description' => '',
        ];
        $id = $posts->insert($saved + ['cms_profile' => 'wordpress']);
        $posts->insert(['slug' => 'taken'] + $saved + ['cms_profile' => 'wordpress']);

        $edited = ['title' => 'New title', 'content' => 'An hour of <b>work</b>'] + $saved;
        $refused = [
            ['slug' => 'Ein Slug mit Leer/ä?'], ['slug' => ''], ['slug' => "line\nbreak"], ['slug' => 'taken'],
            ['published_date' => '31st of Foo'], ['title' => ''],
        ];
        foreach ($refused as $change) {
            [$status, $page] = $this->post('/content/edit/' . $id, $change + $edited);
            $this->t->assertEquals(422, $status, json_encode($change));
            $this->t->assertContains('Not saved: ', $page);
            $this->t->assertContains('An hour of &lt;b&gt;work&lt;/b&gt;', $page, 'the text is still there');
            $this->t->assertContains('action="/panel/content/edit/' . $id . '"', $page);
        }
        $this->t->assertEquals('Old text', $posts->getById($id)['content']);

        $this->t->assertEquals([302, 'Post "New title" saved.'], $this->post('/content/edit/' . $id, ['slug' => 'foo--bar_2'] + $edited), 'reachable, as the generator writes them');
        $this->t->assertEquals('foo--bar_2', $posts->getById($id)['slug']);
        $this->t->assertEquals(404, $this->post('/content/edit/99', $edited)[0]);
    }

    public function testRefusedWebhookIsShownAgainWithItsValues(): void
    {
        $typed = ['name' => 'My "log"', 'url' => 'logs.example.com', 'headers' => "Key: abc\nno header", 'body_format' => 'custom', 'body_template' => '{"a":1}', 'categories' => ['16']];
        $webhooks = new WebhookRepository($this->db);

        [$status, $page] = $this->post('/webhooks', $typed);
        $this->t->assertEquals(422, $status);
        foreach (['My &quot;log&quot;', 'logs.example.com', "Key: abc\nno header", '{&quot;a&quot;:1}', 'value="16" checked', 'action="/panel/webhooks"', 'Not saved: '] as $text) {
            $this->t->assertContains($text, $page);
        }
        $this->t->assertEquals([], $webhooks->getAll());

        $this->t->assertEquals(302, $this->post('/webhooks', ['url' => 'https://logs.example.com/{{ip_url}}'] + $typed)[0]);
        $webhook = $webhooks->getAll()[0];
        $this->t->assertEquals('Key: abc', $webhook['headers'], 'only valid header lines are stored');

        [$status, $page] = $this->post('/webhooks/edit/' . $webhook['id'], ['name' => '', 'body_template' => 'changed'] + $typed);
        $this->t->assertEquals(422, $status);
        $this->t->assertContains('>changed</textarea>', $page);
        $this->t->assertContains('action="/panel/webhooks/edit/' . $webhook['id'] . '"', $page);
        $this->t->assertEquals('{"a":1}', $webhooks->getById((int) $webhook['id'])['body_template']);
    }
}
