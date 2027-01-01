<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Trap;

use ReportedIp\Honeypot\Core\Request;
use ReportedIp\Honeypot\Core\Response;
use ReportedIp\Honeypot\Core\SiteSeed;
use ReportedIp\Honeypot\Detection\Honeytoken;
use ReportedIp\Honeypot\Persistence\Database;
use ReportedIp\Honeypot\Profile\CmsProfile;

/**
 * Source-code and secret disclosure trap.
 *
 * Serves convincing fake responses for the most-scanned disclosure paths:
 * .env environment files, credential files of common tools and exposed .git / .svn
 * repository metadata, and database dumps. The
 * leaked credentials are unique per source IP (honeytokens); if the attacker
 * later replays one of them it is caught by {@see Honeytoken::detectReuse()}
 * as a confirmed-malicious event.
 */
final class SourceLeakTrap implements TrapInterface, DatabaseAwareInterface
{
    private ?Database $db = null;

    public function getName(): string
    {
        return 'source_leak';
    }

    public function setDatabase(Database $db): void
    {
        $this->db = $db;
    }

    public function handle(Request $request, Response $response, CmsProfile $profile): Response
    {
        foreach ($profile->getDefaultHeaders() as $name => $value) {
            $response->setHeader($name, $value);
        }

        $path = $request->getPath();
        $ip = $request->getIp();
        $domain = $profile->getDomain();

        if (in_array($path, self::looseFiles(), true)) {
            $response->setContentType(str_ends_with($path, '.json') ? 'application/json' : 'text/plain; charset=UTF-8');

            return $response->setStatusCode(200)->setBody($this->looseFile($path, $ip, $profile));
        }

        // .env and its common variants
        if (preg_match('#(?<![^/])\.env(\.[\w.-]+)?$#i', $path)) {
            $response->setStatusCode(200);
            $response->setContentType('text/plain; charset=UTF-8');
            $response->setBody($this->fakeEnvFile($ip, $path, $profile));
            return $response;
        }

        $credentials = match (true) {
            preg_match('#/\.aws/credentials$#i', $path) === 1  => $this->fakeAwsCredentials($ip, $path),
            preg_match('#/\.git-credentials$#i', $path) === 1  => 'https://ci-deploy:' . $this->token('git_token', $ip, $path) . "@git.{$domain}\n",
            preg_match('#/\.npmrc$#i', $path) === 1            => "registry=https://npm.{$domain}/\n//npm.{$domain}/:_authToken="
                . $this->token('npm_token', $ip, $path) . "\n",
            preg_match('#/docker-compose\.ya?ml$#i', $path) === 1 => $this->fakeComposeFile($ip, $path, $profile->getSystemName()),
            default => null,
        };
        if ($credentials !== null) {
            $response->setStatusCode(200);
            $response->setContentType('text/plain; charset=UTF-8');
            $response->setBody($credentials);
            return $response;
        }

        // .git/config — INI with a remote whose URL carries a honeytoken token
        if (preg_match('#/\.git/config$#i', $path)) {
            $response->setStatusCode(200);
            $response->setContentType('text/plain; charset=UTF-8');
            $response->setBody($this->fakeGitConfig($ip, $path, $profile));
            return $response;
        }

        // .git/HEAD
        if (preg_match('#/\.git/HEAD$#i', $path)) {
            $response->setStatusCode(200);
            $response->setContentType('text/plain; charset=UTF-8');
            $response->setBody("ref: refs/heads/main\n");
            return $response;
        }

        // .git/logs/HEAD — reflog with an author e-mail
        if (preg_match('#/\.git/logs/HEAD$#i', $path)) {
            $response->setStatusCode(200);
            $response->setContentType('text/plain; charset=UTF-8');
            $response->setBody($this->fakeGitReflog($profile));
            return $response;
        }

        // .git/index — binary-ish blob so DVCS-ripper tools keep going
        if (preg_match('#/\.git/index$#i', $path)) {
            $response->setStatusCode(200);
            $response->setContentType('application/octet-stream');
            $response->setBody($this->fakeGitIndex());
            return $response;
        }

        // .svn/entries and wc.db
        if (preg_match('#/\.svn/(entries|wc\.db)$#i', $path)) {
            $response->setStatusCode(200);
            $response->setContentType('text/plain; charset=UTF-8');
            // Since Subversion 1.7 "entries" holds the format only, the rest is in wc.db
            $response->setBody(str_ends_with(strtolower($path), 'wc.db')
                ? "SQLite format 3\0" . hex2bin('1000010100402020' . SiteSeed::hex('wc-db'))
                : "12\n");
            return $response;
        }

        $notFound = new NotFoundTrap();
        return $notFound->handle($request, $response, $profile);
    }

    /**
     * Configuration files and dumps somebody forgot on this site. A site with
     * every file of these lists would be a honeypot, so each one has its own.
     *
     * @return list<string>
     */
    public static function looseFiles(): array
    {
        return [
            ...array_slice(SiteSeed::shuffle('loose-json', ['/awsconfig.json', '/config.json', '/sftp-config.json']), 0, 2),
            SiteSeed::pick('loose-yaml', ['/app/config/parameters.yml', '/config/parameters.yml', '/parameters.yml']),
            ...array_slice(SiteSeed::shuffle('loose-sql', ['/backup.sql', '/database.sql', '/db.sql', '/dump.sql']), 0, 2),
        ];
    }

    private function looseFile(string $path, string $ip, CmsProfile $profile): string
    {
        $name = $profile->getSystemName();
        $domain = $profile->getDomain();
        $mail = self::mailServer($profile);
        $json = static fn (array $data): string => json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE) . "\n";

        return match (basename($path)) {
            'awsconfig.json' => $json([
                'accessKeyId'     => Honeytoken::asAwsKeyId($this->token('aws_key', $ip, $path)),
                'secretAccessKey' => $this->token('aws_secret', $ip, $path),
                'region'          => $this->awsRegion(),
            ]),
            'config.json' => $json([
                'env'      => 'production',
                'url'      => $profile->getSiteUrl(),
                'database' => ['host' => '127.0.0.1', 'port' => 3306, 'name' => $name . '_production', 'user' => $name . '_prod', 'password' => $this->token('db_password', $ip, $path)],
                'mail'     => ['host' => $mail['host'], 'port' => 587, 'user' => $mail['user'], 'password' => $this->token('mail_password', $ip, $path)],
            ]),
            'sftp-config.json' => $json([
                'type'            => 'sftp',
                'upload_on_save'  => true,
                'host'            => $domain,
                'user'            => $name,
                'password'        => $this->token('sftp_password', $ip, $path),
                'port'            => '22',
                'remote_path'     => '/var/www/html/',
                'connect_timeout' => 30,
            ]),
            'parameters.yml' => "parameters:\n    database_host: 127.0.0.1\n    database_port: 3306\n    database_name: {$name}_production\n"
                . "    database_user: {$name}_prod\n    database_password: {$this->token('db_password', $ip, $path)}\n"
                . "    mailer_transport: smtp\n    mailer_host: {$mail['host']}\n    mailer_user: {$mail['user']}\n"
                . "    mailer_password: {$this->token('mail_password', $ip, $path)}\n    secret: " . SiteSeed::hex('app-secret', 40) . "\n",
            default => (new FakeDatabase($this->db, $profile, $ip, $path, $name . match ($profile->getName()) {
                'joomla' => '_web',
                'drupal' => '_prod',
                default  => '_wp',
            }))->dump(),
        };
    }

    /**
     * Mail account of the application, the same in all its files and its database.
     *
     * @return array{host: string, user: string}
     */
    public static function mailServer(CmsProfile $profile): array
    {
        return [
            'host' => SiteSeed::pick('mail-host', ['smtp.mailgun.org', 'smtp.eu.mailgun.org', 'smtp.sendgrid.net', 'smtp.postmarkapp.com', 'smtp-relay.brevo.com', 'in-v3.mailjet.com']),
            'user' => 'postmaster@mg.' . $profile->getDomain(),
        ];
    }

    private function awsRegion(): string
    {
        return SiteSeed::pick('aws-region', ['eu-central-1', 'eu-west-1', 'eu-west-2', 'eu-west-3', 'eu-north-1', 'us-east-1', 'us-west-2']);
    }

    /**
     * Build a fake .env populated with per-IP honeytoken credentials.
     */
    private function fakeEnvFile(string $ip, string $path, CmsProfile $profile): string
    {
        $name = $profile->getSystemName();
        $domain = $profile->getDomain();
        $siteName = addcslashes($profile->getSiteName(), '"\\$');
        $mail = self::mailServer($profile);
        $region = $this->awsRegion();
        $dbPass    = $this->token('db_password', $ip, $path);
        $appKey    = 'base64:' . $this->token('app_key', $ip, $path);
        $awsKey    = Honeytoken::asAwsKeyId($this->token('aws_key', $ip, $path));
        $awsSecret = $this->token('aws_secret', $ip, $path);
        $mailPass  = $this->token('mail_password', $ip, $path);
        $jwtSecret = $this->token('jwt_secret', $ip, $path);

        return <<<ENV
        APP_NAME="{$siteName}"
        APP_ENV=production
        APP_KEY={$appKey}
        APP_DEBUG=false
        APP_URL={$profile->getSiteUrl()}

        LOG_CHANNEL=stack

        DB_CONNECTION=mysql
        DB_HOST=127.0.0.1
        DB_PORT=3306
        DB_DATABASE={$name}_production
        DB_USERNAME={$name}_prod
        DB_PASSWORD={$dbPass}

        BROADCAST_DRIVER=log
        CACHE_DRIVER=redis
        QUEUE_CONNECTION=redis
        SESSION_DRIVER=redis
        SESSION_LIFETIME=120

        REDIS_HOST=127.0.0.1
        REDIS_PASSWORD=null
        REDIS_PORT=6379

        MAIL_MAILER=smtp
        MAIL_HOST={$mail['host']}
        MAIL_PORT=587
        MAIL_USERNAME={$mail['user']}
        MAIL_PASSWORD={$mailPass}
        MAIL_ENCRYPTION=tls

        AWS_ACCESS_KEY_ID={$awsKey}
        AWS_SECRET_ACCESS_KEY={$awsSecret}
        AWS_DEFAULT_REGION={$region}
        AWS_BUCKET={$name}-prod-uploads

        JWT_SECRET={$jwtSecret}

        ENV;
    }

    private function fakeAwsCredentials(string $ip, string $path): string
    {
        return "[default]\naws_access_key_id = " . Honeytoken::asAwsKeyId($this->token('aws_key', $ip, $path))
            . "\naws_secret_access_key = " . $this->token('aws_secret', $ip, $path) . "\n";
    }

    private function fakeComposeFile(string $ip, string $path, string $name): string
    {
        $dbPass = $this->token('db_password', $ip, $path);

        return <<<YAML
        services:
          web:
            build: .
            restart: unless-stopped
            ports:
              - "127.0.0.1:8080:80"
            depends_on:
              - db
          db:
            image: mariadb:10.11
            restart: unless-stopped
            environment:
              MARIADB_DATABASE: {$name}_production
              MARIADB_USER: {$name}_prod
              MARIADB_PASSWORD: {$dbPass}
            volumes:
              - db:/var/lib/mysql
        volumes:
          db:

        YAML;
    }

    /**
     * Build a fake .git/config whose remote URL embeds a honeytoken.
     */
    private function fakeGitConfig(string $ip, string $path, CmsProfile $profile): string
    {
        $token = $this->token('git_token', $ip, $path);

        return <<<INI
        [core]
        \trepositoryformatversion = 0
        \tfilemode = true
        \tbare = false
        \tlogallrefupdates = true
        [remote "origin"]
        \turl = https://ci-deploy:{$token}@git.{$profile->getDomain()}/web/{$profile->getSystemName()}.git
        \tfetch = +refs/heads/*:refs/remotes/origin/*
        [branch "main"]
        \tremote = origin
        \tmerge = refs/heads/main

        INI;
    }

    /**
     * A clone and a few commits. Their hashes and dates belong to this site.
     */
    private function fakeGitReflog(CmsProfile $profile): string
    {
        $author = SiteSeed::pick('git-author', ['deploy', 'Deploy Bot', 'ci', 'root', 'webmaster', 'gitlab-runner', 'www-data'])
            . ' <' . SiteSeed::pick('git-user', ['deploy', 'root', 'ci', 'web']) . '@' . SiteSeed::pick('git-host', ['web', 'srv', 'vps', 'app']) . SiteSeed::int('git-host-number', 1, 40) . '>';
        $messages = SiteSeed::shuffle('git-messages', ['production hotfix', 'update dependencies', 'fix contact form', 'adjust footer', 'new opening hours', 'bump cache version', 'remove old backup script']);
        $time = SiteSeed::int('git-time', 1718000000, 1766000000);

        $previous = str_repeat('0', 40);
        $log = '';
        foreach (array_slice($messages, 0, SiteSeed::int('git-commits', 2, 6)) as $index => $message) {
            $hash = SiteSeed::hex('git-commit-' . $index, 40);
            $log .= "{$previous} {$hash} {$author} {$time} +0000\t"
                . ($index === 0 ? "clone: from https://git.{$profile->getDomain()}/web/{$profile->getSystemName()}.git" : 'commit: ' . $message) . "\n";
            $previous = $hash;
            $time += SiteSeed::int('git-pause-' . $index, 4000, 2400000);
        }

        return $log;
    }

    /**
     * A valid index (version 2) of three files.
     */
    private function fakeGitIndex(): string
    {
        $index = 'DIRC' . pack('NN', 2, 3);
        foreach (['.env', 'composer.json', 'index.php'] as $file) {
            $time = SiteSeed::int('git-time', 1718000000, 1766000000);
            $entry = pack('N10', $time, 0, $time, 0, 64769, SiteSeed::int('git-inode-' . $file, 100000, 9000000), 0100644, 33, 33, SiteSeed::int('git-size-' . $file, 300, 4000))
                . hex2bin(SiteSeed::hex('git-blob-' . $file, 40)) . pack('n', strlen($file)) . $file;
            // Padded with one to eight zero bytes to a multiple of eight
            $index .= $entry . str_repeat("\0", 8 - strlen($entry) % 8);
        }

        return $index . sha1($index, true);
    }

    /**
     * Issue (or reuse) a honeytoken for this IP, falling back to a random value
     * if no database is wired up.
     */
    private function token(string $type, string $ip, string $path): string
    {
        return Honeytoken::issueOrRandom($this->db, $type, $ip, $path);
    }
}
