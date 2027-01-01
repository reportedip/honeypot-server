<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Trap;

use ReportedIp\Honeypot\Core\SiteSeed;
use ReportedIp\Honeypot\Detection\Honeytoken;
use ReportedIp\Honeypot\Persistence\Database;
use ReportedIp\Honeypot\Profile\CmsProfile;

/**
 * The made-up database behind the credentials the traps leak.
 *
 * Opened with a honeytoken in a fake database panel, or downloaded as a dump.
 * It holds the next honeytokens: a mail password and a login for the site.
 * There is no SQL engine, and nothing that is sent here is executed.
 *
 * @phpstan-type Table array{columns: list<string>, rows: list<list<?string>>}
 */
final class FakeDatabase
{
    private const HASH_CHARACTERS = './ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

    /** Database users named in the leaked files => name of their database, both after the system name. */
    private const USERS = ['_wp' => '_wp', '_prod' => '_production', '_web' => '_web'];

    private const INFORMATION_SCHEMA = 'information_schema';

    /** Answer to everything valid that is not understood. A syntax error would give the decoy away. */
    private const INTERRUPTED = 'Query execution was interrupted (max_statement_time exceeded)';

    private const MAX_RESULT_SIZE = 2_000_000;

    private readonly string $database;
    private readonly string $suffix;

    /**
     * @param string $user A user that {@see databaseOf} knows.
     */
    public function __construct(
        private readonly ?Database $db,
        private readonly CmsProfile $profile,
        private readonly string $ip,
        private readonly string $sourcePath,
        private readonly string $user,
    ) {
        $this->database = (string) self::databaseOf($user, $profile);
        $this->suffix = substr($user, strlen($profile->getSystemName()));
    }

    /**
     * Database of a user, or null if no leaked file names this user.
     */
    public static function databaseOf(string $user, CmsProfile $profile): ?string
    {
        foreach (self::USERS as $suffix => $database) {
            if ($user === $profile->getSystemName() . $suffix) {
                return $profile->getSystemName() . $database;
            }
        }

        return null;
    }

    /**
     * Value for a session cookie that only a login can create.
     */
    public static function startSession(string $user): string
    {
        $random = bin2hex(random_bytes(5));

        return $random . SiteSeed::hex('db-session' . $random . $user, 16);
    }

    /**
     * User of a session, or null if this installation did not issue it.
     */
    public static function userOfSession(string $session, CmsProfile $profile): ?string
    {
        foreach (array_keys(self::USERS) as $suffix) {
            $user = $profile->getSystemName() . $suffix;
            if (strlen($session) === 26 && hash_equals(SiteSeed::hex('db-session' . substr($session, 0, 10) . $user, 16), substr($session, 10))) {
                return $user;
            }
        }

        return null;
    }

    /**
     * Tables of the user's own database, or of information_schema.
     *
     * @param int $until Leave out what was published after this time.
     * @return array<string, Table>
     */
    public function tables(string $database, int $until = PHP_INT_MAX): array
    {
        if ($database === self::INFORMATION_SCHEMA) {
            return $this->informationSchema();
        }

        $rows = match ($this->suffix) {
            '_wp'   => $this->wordPressRows($until),
            '_web'  => $this->joomlaRows($until),
            default => $this->applicationRows(),
        };
        $tables = [];
        foreach ($this->definitions() as $name => $definition) {
            $columns = self::columns($definition);
            $tables[$this->prefix() . $name] = [
                'columns' => array_keys($columns),
                'rows'    => array_map(static fn (array $row): array => array_values(array_map(
                    static fn (string $column): ?string => array_key_exists($column, $row) ? $row[$column] : $columns[$column]['default'] ?? ($columns[$column]['nullable'] ? null : ''),
                    array_keys($columns)
                )), $rows[$name] ?? []),
            ];
        }

        return $tables;
    }

    /**
     * Answer to an SQL statement: a result table, or a text that is an error or not.
     *
     * The user may read only, so nobody can check whether a change was saved.
     *
     * @return array{table?: Table, error?: string, message?: string}
     */
    public function query(string $sql, string $current = ''): array
    {
        $sql = rtrim(trim((string) preg_replace('#/\*.*?\*/|^\s*(?:--|\#)[^\n]*$#ms', ' ', mb_scrub($sql, 'UTF-8'))), "; \n\r\t");
        $current = $current !== '' ? $current : $this->database;

        if (preg_match('/\binto\s+(?:out|dump)file\b|^load\s+data\b/i', $sql) === 1) {
            return ['error' => "Access denied for user '{$this->user}'@'localhost' (using password: YES)"];
        }
        if (preg_match('/^(insert|replace|update|delete|drop|alter|create|truncate|grant|rename)\b/i', $sql, $match) === 1) {
            return ['error' => preg_match('/\b(?:into|from|update|table)\s+(?:if\s+(?:not\s+)?exists\s+)?(?:`?(\w+)`?\.)?`?(\w+)/i', $sql, $target) === 1
                ? $this->denied(strtoupper($match[1]), $target[1] !== '' ? $target[1] : $current, $target[2])
                : "Access denied for user '{$this->user}'@'localhost' to database '{$current}'"];
        }
        if (preg_match('/^select\s+(?:distinct\s+)?(.+?)\s+from\s+(?:`?(\w+)`?\s*\.\s*)?`?(\w+)`?(.*)$/is', $sql, $match) === 1) {
            return $this->select($match[1], $match[2] !== '' ? $match[2] : $current, $match[3], $match[4]);
        }
        if (preg_match('/^select\s+(.+)$/is', $sql, $match) === 1) {
            return $this->evaluate($match[1], $current);
        }
        if (preg_match('/^(?:desc(?:ribe)?|show\s+(?:full\s+)?(?:columns|fields)\s+(?:from|in)|show\s+create\s+table)\s+(?:`?(\w+)`?\.)?`?(\w+)/i', $sql, $match) === 1) {
            return $this->describe($match[2], stripos($sql, 'create') !== false);
        }
        if (preg_match('/^show\s+(.+)$/is', $sql, $match) === 1) {
            return $this->show($match[1], $current);
        }
        if (preg_match('/^(?:set|use|commit|begin|start|rollback|flush)\b/i', $sql) === 1) {
            return ['message' => 'Query executed OK, 0 rows affected.'];
        }
        if (preg_match('/^(?:with|explain|analyze|call|do|handler|execute|prepare|check|lock|unlock|kill)\b/i', $sql) === 1) {
            return ['error' => self::INTERRUPTED];
        }

        return ['error' => "You have an error in your SQL syntax; check the manual that corresponds to your MariaDB server version for the right syntax to use near '"
            . mb_strcut($sql, 0, 80) . "' at line 1"];
    }

    /**
     * The database as mysqldump writes it, compared with a real one of MariaDB 10.11.
     */
    public function dump(): string
    {
        $time = $this->times()['dump'];
        $version = (string) strtok(self::version(), '-');
        [$sandbox, $charset] = version_compare($version, '10.11.8', '>') ? ['/*M!999999', 'utf8mb4'] : ['/*!999999', 'utf8'];
        $collation = $this->suffix === '_wp' ? 'utf8mb4_unicode_520_ci' : 'utf8mb4_unicode_ci';
        $dump = $sandbox . "\\- enable the sandbox mode */ \n"
            . "-- MariaDB dump 10.19  Distrib {$version}-MariaDB, for debian-linux-gnu (x86_64)\n--\n"
            . "-- Host: localhost    Database: {$this->database}\n-- ------------------------------------------------------\n"
            . "-- Server version\t" . self::version() . "\n\n"
            . <<<'SQL'
            /*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
            /*!40101 SET @OLD_CHARACTER_SET_RESULTS=@@CHARACTER_SET_RESULTS */;
            /*!40101 SET @OLD_COLLATION_CONNECTION=@@COLLATION_CONNECTION */;
            /*!40101 SET NAMES utf8mb4 */;
            /*!40103 SET @OLD_TIME_ZONE=@@TIME_ZONE */;
            /*!40103 SET TIME_ZONE='+00:00' */;
            /*!40014 SET @OLD_UNIQUE_CHECKS=@@UNIQUE_CHECKS, UNIQUE_CHECKS=0 */;
            /*!40014 SET @OLD_FOREIGN_KEY_CHECKS=@@FOREIGN_KEY_CHECKS, FOREIGN_KEY_CHECKS=0 */;
            /*!40101 SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO' */;
            /*!40111 SET @OLD_SQL_NOTES=@@SQL_NOTES, SQL_NOTES=0 */;

            SQL;

        $definitions = $this->definitions();
        foreach ($this->tables($this->database, $time) as $name => $table) {
            $definition = $definitions[substr($name, strlen($this->prefix()))];
            $columns = array_values(self::columns($definition));
            $next = $table['rows'] !== [] && $columns[0]['extra'] !== '' ? ' AUTO_INCREMENT=' . (max(array_map(intval(...), array_column($table['rows'], 0))) + 1) : '';
            $rows = array_map(static fn (array $row): string => '(' . implode(',', array_map(
                static fn (?string $value, array $column): string => $value === null ? 'NULL' : ($column['numeric'] ? $value : "'" . self::escape($value) . "'"),
                $row,
                $columns
            )) . ')', $table['rows']);
            $dump .= "\n--\n-- Table structure for table `{$name}`\n--\n\nDROP TABLE IF EXISTS `{$name}`;\n"
                . "/*!40101 SET @saved_cs_client     = @@character_set_client */;\n/*!40101 SET character_set_client = {$charset} */;\n"
                . "CREATE TABLE `{$name}` (\n  " . str_replace("\n", "\n  ", $definition) . "\n) ENGINE=InnoDB{$next} DEFAULT CHARSET=utf8mb4 COLLATE={$collation};\n"
                . "/*!40101 SET character_set_client = @saved_cs_client */;\n\n--\n-- Dumping data for table `{$name}`\n--\n\nLOCK TABLES `{$name}` WRITE;\n"
                . "/*!40000 ALTER TABLE `{$name}` DISABLE KEYS */;\n"
                . ($rows !== [] ? "INSERT INTO `{$name}` VALUES\n" . implode(",\n", $rows) . ";\n" : '')
                . "/*!40000 ALTER TABLE `{$name}` ENABLE KEYS */;\nUNLOCK TABLES;\n";
        }

        return $dump . <<<'SQL'
            /*!40103 SET TIME_ZONE=@OLD_TIME_ZONE */;

            /*!40101 SET SQL_MODE=@OLD_SQL_MODE */;
            /*!40014 SET FOREIGN_KEY_CHECKS=@OLD_FOREIGN_KEY_CHECKS */;
            /*!40014 SET UNIQUE_CHECKS=@OLD_UNIQUE_CHECKS */;
            /*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;
            /*!40101 SET CHARACTER_SET_RESULTS=@OLD_CHARACTER_SET_RESULTS */;
            /*!40101 SET COLLATION_CONNECTION=@OLD_COLLATION_CONNECTION */;
            /*!40111 SET SQL_NOTES=@OLD_SQL_NOTES */;


            SQL . '-- Dump completed on ' . gmdate('Y-m-d H:i:s', $time) . "\n";
    }

    /**
     * Server version as Ubuntu 24.04 ships it, the system the web server names.
     */
    public static function version(): string
    {
        return SiteSeed::pick('mariadb-version', [
            '10.11.8-MariaDB-0ubuntu0.24.04.1', '10.11.11-MariaDB-0ubuntu0.24.04.2',
            '10.11.13-MariaDB-0ubuntu0.24.04.1', '10.11.14-MariaDB-0ubuntu0.24.04.1',
        ]);
    }

    /**
     * SELECT from one table, with its columns, a simple condition and LIMIT.
     *
     * @return array{table?: Table, error?: string}
     */
    private function select(string $fields, string $database, string $name, string $rest): array
    {
        $isForeign = !in_array(strtolower($database), [$this->database, self::INFORMATION_SCHEMA], true);
        $tables = $isForeign ? [] : $this->tables(strtolower($database) === self::INFORMATION_SCHEMA ? self::INFORMATION_SCHEMA : $database);
        $table = $tables[$name] ?? $tables[strtoupper($name)] ?? null;
        if ($table === null) {
            return ['error' => $isForeign ? $this->denied('SELECT', $database, $name) : "Table '{$database}.{$name}' doesn't exist"];
        }
        if (preg_match('/\b(?:join|union|group\s+by|having|into)\b|^\s*,/i', $rest) === 1) {
            return ['error' => self::INTERRUPTED];
        }

        $positions = array_change_key_case(array_flip($table['columns']));
        $rows = $table['rows'];
        if (preg_match('/\bwhere\b\s*(.*?)\s*(?=\border\s+by\b|\blimit\b|$)/is', $rest, $where) === 1) {
            foreach (preg_split('/\s+and\s+/i', $where[1]) ?: [] as $condition) {
                if (preg_match('/^(?:`?\w+`?\.)?`?(\w+)`?\s*(=|!=|<>|<=|>=|<|>|like)\s*(\'[^\']*\'|"[^"]*"|\d+)$/i', $condition, $match) !== 1) {
                    return ['error' => self::INTERRUPTED];
                }
                $position = $positions[strtolower($match[1])] ?? null;
                if ($position === null) {
                    return ['error' => "Unknown column '{$match[1]}' in 'where clause'"];
                }
                $value = trim($match[3], '\'"');
                $rows = array_filter($rows, static fn (array $row): bool => $row[$position] !== null && match (strtolower($match[2])) {
                    'like'     => preg_match(self::pattern($value, true), $row[$position]) === 1,
                    '='        => strcasecmp($row[$position], $value) === 0,
                    '!=', '<>' => strcasecmp($row[$position], $value) !== 0,
                    '<'        => $row[$position] < $value,
                    '>'        => $row[$position] > $value,
                    '<='       => $row[$position] <= $value,
                    default    => $row[$position] >= $value,
                });
            }
        }
        if (preg_match('/\border\s+by\b\s*(.*?)\s*(?=\blimit\b|$)/is', $rest, $order) === 1) {
            if (preg_match('/^(?:`?\w+`?\.)?`?(\w+)`?(?:\s+(asc|desc))?$/i', $order[1], $match) !== 1 || !isset($positions[strtolower($match[1])])) {
                return ['error' => self::INTERRUPTED];
            }
            $position = $positions[strtolower($match[1])];
            $direction = strtolower($match[2] ?? '') === 'desc' ? -1 : 1;
            usort($rows, static fn (array $a, array $b): int => $direction * ($a[$position] <=> $b[$position]));
        }
        $count = count($rows);
        if (preg_match('/\blimit\s+(\d{1,9})(?:\s*(,|offset)\s*(\d{1,9}))?/i', $rest, $match) === 1) {
            [$offset, $limit] = match (strtolower($match[2] ?? '')) {
                ','      => [(int) $match[1], (int) $match[3]],
                'offset' => [(int) $match[3], (int) $match[1]],
                default  => [0, (int) $match[1]],
            };
            $rows = array_slice($rows, $offset, $limit);
        }

        $columns = [];
        foreach (explode(',', $fields) as $field) {
            $field = trim($field);
            if (preg_match('/^count\s*\([^()]*\)/i', $field) === 1 && !str_contains($fields, ',')) {
                return ['table' => ['columns' => [$field], 'rows' => [[(string) $count]]]];
            }
            if (preg_match('/^(?:`?\w+`?\.)?(?:(\*)|`?(\w+)`?(?:\s+(?:as\s+)?`?(\w+)`?)?)$/i', $field, $match) !== 1) {
                return ['error' => self::INTERRUPTED];
            }
            if ($match[1] === '*') {
                $columns += array_combine($table['columns'], array_keys($table['columns']));
            } elseif (isset($positions[strtolower($match[2])])) {
                $columns[$match[3] ?? $match[2]] = $positions[strtolower($match[2])];
            } elseif (ctype_digit($match[2])) {
                return ['error' => self::INTERRUPTED];
            } else {
                return ['error' => "Unknown column '{$match[2]}' in 'field list'"];
            }
        }

        $rows = array_values(array_map(static fn (array $row): array => array_map(static fn (int $position): ?string => $row[$position], array_values($columns)), $rows));
        // One column under many names would make a page of any size
        if (array_sum(array_map(static fn (array $row): int => strlen(implode('', $row)), $rows)) > self::MAX_RESULT_SIZE) {
            return ['error' => self::INTERRUPTED];
        }

        return ['table' => ['columns' => array_map(strval(...), array_keys($columns)), 'rows' => $rows]];
    }

    /**
     * SELECT without a table: what scripts send to see whether the server answers.
     *
     * @return array{table?: Table, error?: string}
     */
    private function evaluate(string $fields, string $current): array
    {
        $columns = $row = [];
        foreach (preg_split('/,(?![^(]*\))/', $fields) ?: [] as $field) {
            $field = trim($field);
            $columns[] = $field;
            if (preg_match('/^(?:(\d+)|\'([^\']*)\'|"([^"]*)")$/', $field, $match) === 1) {
                $row[] = end($match);
                continue;
            }
            if (preg_match('/^md5\(\s*[\'"]?([^\'"()]*)[\'"]?\s*\)$/i', $field, $match) === 1) {
                $row[] = md5($match[1]);
                continue;
            }
            $name = strtolower(rtrim((string) preg_replace('/^@@(?:global\.|session\.)?|\s+/', '', $field), '()'));
            $value = match (true) {
                in_array($name, ['user', 'current_user', 'session_user', 'system_user'], true) => $this->user . '@localhost',
                in_array($name, ['database', 'schema'], true) => $current,
                $name === 'now'                               => gmdate('Y-m-d H:i:s'),
                str_starts_with($name, 'load_file(')          => null,
                default                                       => self::variables()[$name] ?? false,
            };
            if ($value === false) {
                return ['error' => self::INTERRUPTED];
            }
            $row[] = $value;
        }

        return ['table' => ['columns' => $columns, 'rows' => [$row]]];
    }

    /**
     * @return array{table?: Table, error?: string}
     */
    private function show(string $what, string $current): array
    {
        $like = preg_match('/\blike\s+[\'"]([^\'"]*)[\'"]/i', $what, $match) === 1 ? self::pattern($match[1], true) : '//';
        $single = static fn (string $title, array $values): array => ['table' => [
            'columns' => [$title],
            'rows'    => array_map(static fn (string $value): array => [$value], array_values(preg_grep($like, $values) ?: [])),
        ]];
        if (preg_match('/^(?:databases|schemas)\b/i', $what) === 1) {
            return $single('Database', [self::INFORMATION_SCHEMA, $this->database]);
        }
        if (preg_match('/^(?:full\s+)?tables\b/i', $what) === 1) {
            return $single('Tables_in_' . $current, array_keys($this->tables($current)));
        }
        if (preg_match('/^grants\b/i', $what) === 1) {
            return $single('Grants for ' . $this->user . '@localhost', [
                "GRANT USAGE ON *.* TO `{$this->user}`@`localhost` IDENTIFIED BY PASSWORD '*" . strtoupper(SiteSeed::hex('grant-' . $this->user, 40)) . "'",
                'GRANT SELECT ON `' . str_replace('_', '\\_', $this->database) . "`.* TO `{$this->user}`@`localhost`",
            ]);
        }
        if (preg_match('/^(?:global\s+|session\s+)?variables\b/i', $what) === 1) {
            $rows = [];
            foreach (self::variables() as $name => $value) {
                if (preg_match($like, $name) === 1) {
                    $rows[] = [$name, $value];
                }
            }

            return ['table' => ['columns' => ['Variable_name', 'Value'], 'rows' => $rows]];
        }
        if (preg_match('/^table\s+status\b/i', $what) === 1) {
            $rows = [];
            foreach ($this->tables($current) as $name => $table) {
                $rows[] = [$name, 'InnoDB', '10', 'Dynamic', (string) count($table['rows']), '16384'];
            }

            return ['table' => ['columns' => ['Name', 'Engine', 'Version', 'Row_format', 'Rows', 'Data_length'], 'rows' => $rows]];
        }

        return ['error' => self::INTERRUPTED];
    }

    /**
     * @return array{table?: Table, error?: string}
     */
    private function describe(string $name, bool $asStatement): array
    {
        $definition = $this->definitions()[substr($name, strlen($this->prefix()))] ?? null;
        if ($definition === null || !str_starts_with($name, $this->prefix())) {
            return ['error' => "Table '{$this->database}.{$name}' doesn't exist"];
        }
        if ($asStatement) {
            return ['table' => ['columns' => ['Table', 'Create Table'], 'rows' => [[$name, "CREATE TABLE `{$name}` (\n  " . str_replace("\n", "\n  ", $definition) . "\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"]]]];
        }

        $rows = [];
        foreach (self::columns($definition) as $column => $info) {
            $key = match (true) {
                preg_match('/PRIMARY KEY \([^)]*`' . $column . '`/', $definition) === 1 => 'PRI',
                preg_match('/UNIQUE KEY `\w+` \(`' . $column . '`\)/', $definition) === 1 => 'UNI',
                preg_match('/KEY `\w+` \(`' . $column . '`/', $definition) === 1          => 'MUL',
                default                                                                  => '',
            };
            $rows[] = [$column, $info['type'], $info['nullable'] ? 'YES' : 'NO', $key, $info['default'], $info['extra']];
        }

        return ['table' => ['columns' => ['Field', 'Type', 'Null', 'Key', 'Default', 'Extra'], 'rows' => $rows]];
    }

    private function denied(string $command, string $database, string $table): string
    {
        return "{$command} command denied to user '{$this->user}'@'localhost' for table `{$database}`.`{$table}`";
    }

    private static function pattern(string $value, bool $isLike): string
    {
        $pattern = preg_quote($value, '/');

        return '/^' . ($isLike ? strtr($pattern, ['%' => '.*', '_' => '.']) : $pattern) . '$/isu';
    }

    /**
     * @return array<string, string>
     */
    private static function variables(): array
    {
        return [
            'datadir'                 => '/var/lib/mysql/',
            'general_log'             => 'OFF',
            'hostname'                => 'localhost',
            'max_connections'         => '151',
            'plugin_dir'              => '/usr/lib/mysql/plugin/',
            'port'                    => '3306',
            'secure_file_priv'        => '',
            'version'                 => self::version(),
            'version_comment'         => 'Ubuntu 24.04',
            'version_compile_machine' => 'x86_64',
            'version_compile_os'      => 'debian-linux-gnu',
        ];
    }

    /**
     * @return array<string, string> Table without prefix => columns and keys.
     */
    private function definitions(): array
    {
        static $definitions;
        $definitions ??= require __DIR__ . '/Data/database_tables.php';

        return $definitions[$this->suffix] ?? [];
    }

    private function prefix(): string
    {
        return match ($this->suffix) {
            '_wp'   => 'wp_',
            '_web'  => SiteSeed::text('table-prefix', 5, 'abcdefghijklmnopqrstuvwxyz0123456789') . '_',
            default => '',
        };
    }

    /**
     * @return array<string, array{type: string, numeric: bool, nullable: bool, default: ?string, extra: string}>
     */
    private static function columns(string $definition): array
    {
        preg_match_all('/^`(\w+)` (\w+(?:\([\d,]+\))?(?: unsigned)?)(.*?),?$/m', $definition, $matches, PREG_SET_ORDER);
        $columns = [];
        foreach ($matches as [, $name, $type, $options]) {
            $columns[$name] = [
                'type'     => $type,
                'numeric'  => preg_match('/^(?:big|tiny)?int/', $type) === 1,
                'nullable' => !str_contains($options, 'NOT NULL'),
                'default'  => preg_match("/ DEFAULT (?:'([^']*)'|(\d+))/", $options, $match) === 1 ? end($match) : null,
                'extra'    => str_contains($options, 'AUTO_INCREMENT') ? 'auto_increment' : '',
            ];
        }

        return $columns;
    }

    private static function escape(string $value): string
    {
        return strtr($value, ['\\' => '\\\\', "'" => "\\'", '"' => '\\"', "\n" => '\\n', "\r" => '\\r']);
    }

    /**
     * @return array<string, Table>
     */
    private function informationSchema(): array
    {
        $tables = $columns = [];
        foreach ($this->tables($this->database) as $name => $table) {
            $tables[] = ['def', $this->database, $name, 'BASE TABLE', 'InnoDB', (string) count($table['rows'])];
            $position = 0;
            foreach (self::columns($this->definitions()[substr($name, strlen($this->prefix()))]) as $column => $info) {
                $columns[] = ['def', $this->database, $name, $column, (string) ++$position, strtok($info['type'], '( '), $info['type']];
            }
        }

        return [
            'COLUMNS'  => ['columns' => ['TABLE_CATALOG', 'TABLE_SCHEMA', 'TABLE_NAME', 'COLUMN_NAME', 'ORDINAL_POSITION', 'DATA_TYPE', 'COLUMN_TYPE'], 'rows' => $columns],
            'SCHEMATA' => ['columns' => ['CATALOG_NAME', 'SCHEMA_NAME', 'DEFAULT_CHARACTER_SET_NAME', 'DEFAULT_COLLATION_NAME'], 'rows' => [
                ['def', self::INFORMATION_SCHEMA, 'utf8mb3', 'utf8mb3_general_ci'], ['def', $this->database, 'utf8mb4', 'utf8mb4_general_ci'],
            ]],
            'TABLES'   => ['columns' => ['TABLE_CATALOG', 'TABLE_SCHEMA', 'TABLE_NAME', 'TABLE_TYPE', 'ENGINE', 'TABLE_ROWS'], 'rows' => $tables],
        ];
    }

    /**
     * Content of the site in the order of its IDs.
     *
     * @return list<array<string, mixed>>
     */
    private function entries(int $until): array
    {
        $entries = array_filter($this->profile->getSiteContent(), static fn (array $entry): bool => strtotime((string) $entry['published_date']) <= $until);
        usort($entries, static fn (array $a, array $b): int => $a['id'] <=> $b['id']);

        return $entries;
    }

    /**
     * @return array<string, list<array<string, ?string>>>
     */
    private function wordPressRows(int $until): array
    {
        $domain = $this->profile->getDomain();
        $site = $this->profile->getSiteUrl();
        $data = $this->profile->getTemplateData();
        $isGerman = $data['content_language'] === 'de';
        $times = $this->times();
        $post = static fn (string $id, string $date, array $fields): array => $fields + [
            'ID' => $id, 'post_author' => '1', 'post_date' => $date, 'post_date_gmt' => $date, 'post_modified' => $date, 'post_modified_gmt' => $date,
        ];

        $posts = $relations = [];
        foreach ($this->entries($until) as $entry) {
            $isPage = $entry['content_type'] === 'page';
            $posts[] = $post((string) $entry['id'], (string) $entry['published_date'], [
                'post_content'   => (string) $entry['content'],
                'post_title'     => (string) $entry['title'],
                'post_excerpt'   => (string) $entry['excerpt'],
                'post_name'      => (string) $entry['slug'],
                'comment_status' => $isPage ? 'closed' : 'open',
                'ping_status'    => $isPage ? 'closed' : 'open',
                'guid'           => $site . ($isPage ? '/?page_id=' : '/?p=') . $entry['id'],
                'post_type'      => (string) $entry['content_type'],
            ]);
            if (!$isPage) {
                $relations[] = ['object_id' => (string) $entry['id'], 'term_taxonomy_id' => '1'];
            }
        }
        [$title, $note] = $this->note();
        $noteId = (string) SiteSeed::int('note-id', 400, 900);
        $posts[] = $post($noteId, gmdate('Y-m-d H:i:s', $times['note']), [
            'post_content' => $note, 'post_title' => $title, 'post_status' => 'private',
            'post_name' => trim((string) preg_replace('/[^a-z0-9]+/', '-', strtr(strtolower($title), ['ü' => 'ue', 'Ü' => 'ue', 'ö' => 'oe'])), '-'), 'guid' => "{$site}/?p={$noteId}",
        ]);
        $relations[] = ['object_id' => $noteId, 'term_taxonomy_id' => '1'];

        $options = [
            'siteurl' => $site, 'home' => $site, 'blogname' => $this->profile->getSiteName(), 'blogdescription' => (string) ($data['tagline'] ?? ''),
            'users_can_register' => '0', 'admin_email' => "admin@{$domain}", 'start_of_week' => '1', 'use_balanceTags' => '0', 'use_smilies' => '1',
            'require_name_email' => '1', 'comments_notify' => '1', 'posts_per_rss' => '10', 'rss_use_excerpt' => '0',
            'mailserver_url' => "mail.{$domain}", 'mailserver_login' => "web@{$domain}", 'mailserver_pass' => $this->token('mailbox_password'), 'mailserver_port' => '110',
            'default_category' => '1', 'default_comment_status' => 'open', 'default_ping_status' => 'open', 'default_pingback_flag' => '1', 'posts_per_page' => '10',
            'date_format' => $isGerman ? 'j. F Y' : 'F j, Y', 'time_format' => $isGerman ? 'G:i' : 'g:i a',
            'links_updated_date_format' => $isGerman ? 'j. F Y G:i' : 'F j, Y g:i a', 'comment_moderation' => '0', 'moderation_notify' => '1',
            'permalink_structure' => '/%year%/%monthnum%/%postname%/',
        ];
        $optionRows = $meta = $users = [];
        foreach ($options as $name => $value) {
            $optionRows[] = ['option_id' => (string) (count($optionRows) + 2), 'option_name' => $name, 'option_value' => $value, 'autoload' => 'on'];
        }
        foreach ([1 => 'admin', 2 => $this->profile->getSecondUser()] as $id => $name) {
            $users[] = [
                'ID' => (string) $id, 'user_login' => $name, 'user_pass' => '$wp' . $this->hash($name, 10), 'user_nicename' => $name, 'user_email' => "{$name}@{$domain}",
                'user_url' => $id === 1 ? $site : '', 'user_registered' => gmdate('Y-m-d H:i:s', $times['user' . $id]), 'display_name' => $name,
            ];
            foreach ([
                'nickname' => $name, 'first_name' => '', 'last_name' => '', 'description' => '', 'rich_editing' => 'true', 'syntax_highlighting' => 'true',
                'comment_shortcuts' => 'false', 'admin_color' => 'fresh', 'use_ssl' => '0', 'show_admin_bar_front' => 'true', 'locale' => '',
                'wp_capabilities' => 'a:1:{s:13:"administrator";b:1;}', 'wp_user_level' => '10', 'dismissed_wp_pointers' => '',
            ] as $key => $value) {
                $meta[] = ['umeta_id' => (string) (count($meta) + 1), 'user_id' => (string) $id, 'meta_key' => $key, 'meta_value' => $value];
            }
        }

        return [
            'options'            => $optionRows,
            'posts'              => $posts,
            'term_relationships' => $relations,
            'term_taxonomy'      => [['term_taxonomy_id' => '1', 'term_id' => '1', 'taxonomy' => 'category', 'count' => (string) (count($relations) - 1)]],
            'terms'              => [['term_id' => '1', 'name' => $isGerman ? 'Allgemein' : 'Uncategorized', 'slug' => $isGerman ? 'allgemein' : 'uncategorized']],
            'usermeta'           => $meta,
            'users'              => $users,
        ];
    }

    /**
     * @return array<string, list<array<string, ?string>>>
     */
    private function joomlaRows(int $until): array
    {
        $domain = $this->profile->getDomain();
        $isGerman = ($this->profile->getTemplateData()['content_language'] ?? 'en') === 'de';
        $times = $this->times();
        $adminId = SiteSeed::int('joomla-admin-id', 42, 990);
        $article = static fn (string $id, string $date, array $fields): array => $fields + [
            'id' => $id, 'asset_id' => (string) ((int) $id + 90), 'state' => '1', 'catid' => '2', 'created' => $date, 'created_by' => (string) $adminId, 'modified' => $date,
            'modified_by' => (string) $adminId, 'publish_up' => $date, 'images' => '{}', 'urls' => '{}', 'attribs' => '{}', 'access' => '1', 'metadata' => '{}', 'language' => '*',
        ];
        [$title, $note] = $this->note();
        $installed = gmdate('Y-m-d H:i:s', $times['user1']);
        $category = static fn (string $id, array $fields): array => $fields + [
            'id' => $id, 'published' => '1', 'access' => '1', 'params' => '{}', 'created_user_id' => (string) $adminId, 'created_time' => $installed,
            'modified_user_id' => (string) $adminId, 'modified_time' => $installed, 'language' => '*',
        ];
        $user = fn (int $id, string $login, string $name, int $time): array => [
            'id' => (string) $id, 'name' => $name, 'username' => $login, 'email' => "{$login}@{$domain}", 'password' => $this->hash($login, 10), 'registerDate' => gmdate('Y-m-d H:i:s', $time),
        ];

        return [
            'categories' => [
                $category('1', ['rgt' => '3', 'extension' => 'system', 'title' => 'ROOT', 'alias' => 'root']),
                $category('2', ['parent_id' => '1', 'lft' => '1', 'rgt' => '2', 'level' => '1', 'extension' => 'com_content', 'title' => $isGerman ? 'Allgemein' : 'Uncategorised',
                    'alias' => $isGerman ? 'allgemein' : 'uncategorised', 'path' => $isGerman ? 'allgemein' : 'uncategorised']),
            ],
            'content'    => [
                ...array_map(static fn (array $entry): array => $article((string) $entry['id'], (string) $entry['published_date'], [
                    'title' => (string) $entry['title'], 'alias' => (string) $entry['slug'], 'introtext' => (string) $entry['content'],
                ]), $this->entries($until)),
                $article((string) SiteSeed::int('note-id', 400, 900), gmdate('Y-m-d H:i:s', $times['note']), ['title' => $title, 'introtext' => $note, 'state' => '0']),
            ],
            'users'      => [$user($adminId, 'admin', 'Super User', $times['user1']), $user($adminId + 1, $this->profile->getSecondUser(), ucfirst($this->profile->getSecondUser()), $times['user2'])],
        ];
    }

    /**
     * Rows of the application the fake .env belongs to.
     *
     * @return array<string, list<array<string, ?string>>>
     */
    private function applicationRows(): array
    {
        $domain = $this->profile->getDomain();
        $times = array_map(static fn (int $time): string => gmdate('Y-m-d H:i:s', $time), $this->times());
        $at = static fn (string $purpose): array => ['created_at' => $times[$purpose], 'updated_at' => $times[$purpose]];
        $mail = SourceLeakTrap::mailServer($this->profile);
        [$title, $note] = $this->note();
        $rows = ['notes' => [['id' => (string) SiteSeed::int('note-id', 2, 60), 'user_id' => '1', 'title' => $title, 'content' => $note] + $at('note')], 'settings' => [], 'users' => []];
        foreach (['mail_host' => $mail['host'], 'mail_username' => $mail['user'], 'mail_password' => $this->token('mail_password')] as $name => $value) {
            $rows['settings'][] = ['id' => (string) (count($rows['settings']) + 1), 'name' => $name, 'value' => $value] + $at('user1');
        }
        foreach ([1 => 'admin', 2 => $this->profile->getSecondUser()] as $id => $name) {
            $rows['users'][] = [
                'id' => (string) $id, 'name' => ucfirst($name), 'email' => "{$name}@{$domain}", 'email_verified_at' => $times['user' . $id], 'password' => $this->hash($name, 12), 'role' => 'admin',
            ] + $at('user' . $id);
        }

        return $rows;
    }

    /**
     * When things happened: the accounts come first, then the site's content and
     * the note, and the dump ends before today. All in the past, whenever the
     * honeypot was installed.
     *
     * @return array{user1: int, user2: int, note: int, dump: int}
     */
    private function times(): array
    {
        $published = array_map(static fn (array $entry): int => (int) strtotime((string) $entry['published_date']), $this->profile->getSiteContent());
        $published = $published !== [] ? $published : [SiteSeed::int('date-first', 1718000000, 1766000000)];
        sort($published);
        $night = (intdiv(time(), 86400) - 1) * 86400 + SiteSeed::int('date-night', 3600, 18000);
        $dump = min($night, $published[min(5, count($published) - 1)] + SiteSeed::int('date-dump', 86400, 90 * 86400));
        $first = min($published[0], $dump - 5 * 86400) - SiteSeed::int('date-install', 3600, 20 * 86400);
        $share = static fn (string $purpose, int $from, int $to): int => $first + intdiv(($dump - $first) * SiteSeed::int('date-' . $purpose, $from, $to), 1000);

        return ['user1' => $first, 'user2' => $share('user', 20, 400), 'note' => $share('note', 500, 950), 'dump' => $dump];
    }

    private function hash(string $name, int $cost): string
    {
        return '$2y$' . $cost . '$' . SiteSeed::text('hash-' . $name . $cost, 53, self::HASH_CHARACTERS);
    }

    /**
     * An internal note with a login that {@see LoginTrap} accepts. Worded
     * differently on each site, because anybody can download the dump.
     *
     * @return array{string, string}
     */
    private function note(): array
    {
        [$titles, $labels, $endings] = ($this->profile->getTemplateData()['content_language'] ?? 'en') === 'de'
            ? [
                ['Zugang Agentur', 'Zugangsdaten Website', 'Login neue Kollegin', 'Übergabe Webseite', 'Wartung, nicht löschen', 'Notiz Zugang'],
                [['Adresse', 'Benutzer', 'Passwort'], ['Login', 'Name', 'Kennwort'], ['URL', 'User', 'PW'], ['Seite', 'Benutzername', 'Passwort']],
                ['Nach dem Umbau ändern.', 'Gilt bis Jahresende.', 'Bitte nicht weitergeben.', 'Bei Problemen anrufen.', 'Alter Zugang ist gesperrt.', ''],
            ]
            : [
                ['Agency access', 'Website login', 'Login for the new colleague', 'Website handover', 'Maintenance, do not delete', 'Access note'],
                [['Address', 'User', 'Password'], ['Login', 'Name', 'Pass'], ['URL', 'Username', 'PW'], ['Site', 'Account', 'Password']],
                ['Change after the redesign.', 'Valid until the end of the year.', 'Please do not pass on.', 'Call me if it does not work.', 'The old account is locked.', ''],
            ];
        $label = SiteSeed::pick('note-labels', $labels);

        return [SiteSeed::pick('note-title', $titles), rtrim(implode("\n", [
            $label[0] . ': ' . $this->profile->getSiteUrl() . $this->profile->getLoginPath(),
            $label[1] . ': ' . $this->profile->getSecondUser(),
            $label[2] . ': ' . $this->token('site_login'),
            SiteSeed::pick('note-ending', $endings),
        ]))];
    }

    private function token(string $type): string
    {
        return Honeytoken::issueOrRandom($this->db, $type, $this->ip, $this->sourcePath);
    }
}
