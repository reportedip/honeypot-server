<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Persistence;

use PDO;
use PDOStatement;

/**
 * SQLite database connection and schema manager.
 *
 * Provides a thin wrapper around PDO with automatic table initialization
 * and convenience methods for common operations.
 */
final class Database
{
    private ?PDO $pdo = null;

    public function __construct(private readonly string $dbPath) {}

    /**
     * Get or create the PDO connection.
     */
    public function getConnection(): PDO
    {
        if ($this->pdo === null) {
            $dir = dirname($this->dbPath);
            if (!is_dir($dir)) {
                @mkdir($dir, 0775, true);
            }

            $this->pdo = new PDO(
                'sqlite:' . $this->dbPath,
                null,
                null,
                [
                    PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
                    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                    PDO::ATTR_EMULATE_PREPARES   => false,
                ]
            );

            // Enable WAL mode for better concurrent access
            $this->pdo->exec('PRAGMA journal_mode=WAL');
            $this->pdo->exec('PRAGMA foreign_keys=ON');
        }

        return $this->pdo;
    }

    /**
     * Initialize the database schema (creates tables if they do not exist).
     */
    public function initialize(): void
    {
        $pdo = $this->getConnection();

        $pdo->exec('
            CREATE TABLE IF NOT EXISTS honeypot_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                categories TEXT NOT NULL,
                comment TEXT NOT NULL,
                user_agent TEXT,
                request_uri TEXT,
                request_method TEXT DEFAULT \'GET\',
                post_data TEXT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                sent INTEGER DEFAULT 0,
                failed_attempts INTEGER DEFAULT 0,
                last_failure_at DATETIME,
                last_failure_reason TEXT
            )
        ');

        $this->ensureColumns('honeypot_logs', [
            'failed_attempts'     => 'INTEGER DEFAULT 0',
            'last_failure_at'     => 'DATETIME',
            'last_failure_reason' => 'TEXT',
            'severity'            => 'INTEGER DEFAULT 0',
            'analyzers'           => "TEXT DEFAULT ''",
            'cve'                 => "TEXT DEFAULT ''",
            'host'                => "TEXT DEFAULT ''",
        ]);

        $pdo->exec("CREATE INDEX IF NOT EXISTS idx_logs_cve ON honeypot_logs(cve) WHERE cve <> ''");
        $pdo->exec('CREATE INDEX IF NOT EXISTS idx_logs_ip ON honeypot_logs(ip)');
        $pdo->exec('CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON honeypot_logs(timestamp)');
        $pdo->exec('CREATE INDEX IF NOT EXISTS idx_logs_sent ON honeypot_logs(sent)');
        $pdo->exec('CREATE INDEX IF NOT EXISTS idx_logs_failure_at ON honeypot_logs(last_failure_at)');

        $pdo->exec('
            CREATE TABLE IF NOT EXISTS honeypot_whitelist (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT NOT NULL UNIQUE,
                description TEXT,
                added_date DATETIME DEFAULT CURRENT_TIMESTAMP,
                is_active INTEGER DEFAULT 1,
                expires_at DATETIME
            )
        ');

        // expires_at: NULL means a permanent (manually added) entry. Entries
        // mirrored from the API's own whitelist carry an expiry so an IP that
        // loses its upstream whitelisting is reported again afterwards.
        $this->ensureColumns('honeypot_whitelist', [
            'expires_at' => 'DATETIME',
        ]);

        $pdo->exec('
            CREATE TABLE IF NOT EXISTS honeypot_content (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cms_profile TEXT NOT NULL,
                title TEXT NOT NULL,
                slug TEXT NOT NULL,
                content TEXT NOT NULL,
                excerpt TEXT NOT NULL,
                author TEXT NOT NULL DEFAULT \'admin\',
                category TEXT NOT NULL DEFAULT \'Uncategorized\',
                status TEXT NOT NULL DEFAULT \'published\',
                content_type TEXT NOT NULL DEFAULT \'post\',
                published_date DATETIME NOT NULL,
                meta_description TEXT DEFAULT \'\',
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ');
        $pdo->exec('CREATE UNIQUE INDEX IF NOT EXISTS idx_content_profile_slug ON honeypot_content(cms_profile, slug)');
        $pdo->exec('CREATE INDEX IF NOT EXISTS idx_content_status ON honeypot_content(cms_profile, status)');

        $pdo->exec('
            CREATE TABLE IF NOT EXISTS honeypot_visitors (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                user_agent TEXT NOT NULL,
                visitor_type TEXT NOT NULL,
                bot_name TEXT DEFAULT \'\',
                request_uri TEXT NOT NULL,
                request_method TEXT DEFAULT \'GET\',
                route_type TEXT DEFAULT \'\',
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ');
        $pdo->exec('CREATE INDEX IF NOT EXISTS idx_visitors_type ON honeypot_visitors(visitor_type)');
        $pdo->exec('CREATE INDEX IF NOT EXISTS idx_visitors_timestamp ON honeypot_visitors(timestamp)');
        $pdo->exec('CREATE INDEX IF NOT EXISTS idx_visitors_ip ON honeypot_visitors(ip)');

        $pdo->exec('
            CREATE TABLE IF NOT EXISTS honeypot_webhooks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                url TEXT NOT NULL,
                secret TEXT DEFAULT \'\',
                categories TEXT DEFAULT \'\',
                analyzers TEXT DEFAULT \'\',
                enabled INTEGER DEFAULT 1,
                method TEXT DEFAULT \'POST\',
                headers TEXT DEFAULT \'\',
                body_format TEXT DEFAULT \'json\',
                body_template TEXT DEFAULT \'\',
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                last_triggered_at DATETIME,
                last_status TEXT DEFAULT \'\',
                failure_count INTEGER DEFAULT 0
            )
        ');
        $pdo->exec('CREATE INDEX IF NOT EXISTS idx_webhooks_enabled ON honeypot_webhooks(enabled)');

        $this->ensureColumns('honeypot_webhooks', [
            'method'        => "TEXT DEFAULT 'POST'",
            'headers'       => "TEXT DEFAULT ''",
            'body_format'   => "TEXT DEFAULT 'json'",
            'body_template' => "TEXT DEFAULT ''",
        ]);

        // Honeytokens: unique canary credentials leaked to attackers per source IP.
        // A later request that reuses one of these values is confirmed-malicious.
        $pdo->exec('
            CREATE TABLE IF NOT EXISTS honeypot_honeytokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                token TEXT NOT NULL UNIQUE,
                token_type TEXT NOT NULL,
                issued_to_ip TEXT NOT NULL,
                source_path TEXT NOT NULL,
                issued_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                triggered INTEGER DEFAULT 0,
                triggered_by_ip TEXT,
                triggered_at DATETIME,
                trigger_count INTEGER DEFAULT 0
            )
        ');
        $pdo->exec('CREATE INDEX IF NOT EXISTS idx_honeytokens_token ON honeypot_honeytokens(token)');
        $pdo->exec('CREATE INDEX IF NOT EXISTS idx_honeytokens_ip ON honeypot_honeytokens(issued_to_ip)');
        $pdo->exec('CREATE UNIQUE INDEX IF NOT EXISTS idx_honeytokens_ip_type ON honeypot_honeytokens(issued_to_ip, token_type)');

        // Every address that used a honeytoken; the token itself only names the last one
        $pdo->exec('
            CREATE TABLE IF NOT EXISTS honeypot_honeytoken_uses (
                token_id INTEGER NOT NULL,
                ip TEXT NOT NULL,
                uses INTEGER DEFAULT 1,
                first_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                last_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (token_id, ip)
            ) WITHOUT ROWID
        ');

        // Captured payloads: uploads and bodies collected from high-interaction traps
        // (fake admin plugin/theme upload, webshell POSTs). Threat-intel storage.
        $pdo->exec('
            CREATE TABLE IF NOT EXISTS honeypot_captures (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                capture_type TEXT NOT NULL,
                filename TEXT DEFAULT \'\',
                content_type TEXT DEFAULT \'\',
                size INTEGER DEFAULT 0,
                content_b64 TEXT DEFAULT \'\',
                request_uri TEXT DEFAULT \'\',
                user_agent TEXT DEFAULT \'\',
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ');
        $pdo->exec('CREATE INDEX IF NOT EXISTS idx_captures_ip ON honeypot_captures(ip)');
        $pdo->exec('CREATE INDEX IF NOT EXISTS idx_captures_timestamp ON honeypot_captures(timestamp)');
    }

    /**
     * Execute a prepared query and return the statement.
     *
     * @param array<int|string, mixed> $params
     */
    public function query(string $sql, array $params = []): PDOStatement
    {
        $stmt = $this->getConnection()->prepare($sql);
        $stmt->execute($params);
        return $stmt;
    }

    /**
     * Run reads and writes that belong together while no other process can write.
     */
    public function exclusive(callable $work): void
    {
        $pdo = $this->getConnection();
        $pdo->exec('BEGIN IMMEDIATE');

        try {
            $work();
            $pdo->exec('COMMIT');
        } catch (\Throwable $e) {
            try {
                $pdo->exec('ROLLBACK');
            } catch (\PDOException) {
                // SQLite has already rolled back itself, e.g. on a full disk
            }
            throw $e;
        }
    }

    /**
     * Insert a row into a table and return the last insert ID.
     *
     * @param array<string, mixed> $data Column => value pairs.
     */
    public function insert(string $table, array $data): int
    {
        // Validate table name: alphanumeric and underscores only
        if (!preg_match('/^[a-zA-Z_][a-zA-Z0-9_]*$/', $table)) {
            throw new \InvalidArgumentException('Invalid table name.');
        }

        // Validate column names: alphanumeric and underscores only
        $columnNames = [];
        foreach (array_keys($data) as $col) {
            if (!preg_match('/^[a-zA-Z_][a-zA-Z0-9_]*$/', $col)) {
                throw new \InvalidArgumentException('Invalid column name.');
            }
            $columnNames[] = $col;
        }

        $columns = implode(', ', $columnNames);
        $placeholders = implode(', ', array_fill(0, count($data), '?'));

        $sql = sprintf('INSERT INTO %s (%s) VALUES (%s)', $table, $columns, $placeholders);
        $stmt = $this->getConnection()->prepare($sql);
        $stmt->execute(array_values($data));

        return (int) $this->getConnection()->lastInsertId();
    }

    /**
     * Ensure the given columns exist on a table; add any missing ones via ALTER TABLE.
     *
     * Idempotent migration helper for upgrading existing databases.
     *
     * @param array<string, string> $columns Column name => SQL definition (e.g. "INTEGER DEFAULT 0").
     */
    private function ensureColumns(string $table, array $columns): void
    {
        if (!preg_match('/^[a-zA-Z_][a-zA-Z0-9_]*$/', $table)) {
            throw new \InvalidArgumentException('Invalid table name.');
        }

        $pdo = $this->getConnection();
        $existing = [];
        foreach ($pdo->query(sprintf('PRAGMA table_info(%s)', $table))->fetchAll() as $row) {
            $existing[$row['name']] = true;
        }

        foreach ($columns as $name => $definition) {
            if (!preg_match('/^[a-zA-Z_][a-zA-Z0-9_]*$/', $name)) {
                throw new \InvalidArgumentException('Invalid column name.');
            }
            if (isset($existing[$name])) {
                continue;
            }
            try {
                $pdo->exec(sprintf('ALTER TABLE %s ADD COLUMN %s %s', $table, $name, $definition));
            } catch (\PDOException $e) {
                // Two requests can run the migration at once right after an
                // update; the slower one finds the column already added.
                if (!str_contains($e->getMessage(), 'duplicate column')) {
                    throw $e;
                }
            }
        }
    }
}
