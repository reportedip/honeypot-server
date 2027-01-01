<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Admin;

use ReportedIp\Honeypot\Persistence\Database;

/**
 * Log viewer for the admin panel: filtered, paginated access to the log.
 */
final class LogViewer
{
    private const PER_PAGE = 50;

    /** SQL for the requested path without the query string. */
    public const PATH = "CASE WHEN instr(request_uri, '?') > 0
        THEN substr(request_uri, 1, instr(request_uri, '?') - 1) ELSE request_uri END";

    public function __construct(private readonly Database $db) {}

    /**
     * Get paginated log entries with optional filters.
     *
     * @param array<string, string> $filters Supported keys: period, severity, category, cve, sent, method, ip, path, search
     * @return array{logs: array<int, array<string, mixed>>, total: int, page: int, pages: int, per_page: int}
     */
    public function getPage(int $page = 1, array $filters = []): array
    {
        [$where, $params] = $this->buildWhere(array_filter($filters, static fn (string $value): bool => $value !== ''));

        $total = (int) $this->db->query('SELECT COUNT(*) FROM honeypot_logs' . $where, $params)->fetchColumn();
        $pages = max(1, (int) ceil($total / self::PER_PAGE));
        $page = max(1, min($page, $pages));

        $logs = $this->db->query(
            'SELECT * FROM honeypot_logs' . $where . ' ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?',
            [...$params, self::PER_PAGE, ($page - 1) * self::PER_PAGE]
        )->fetchAll();

        return [
            'logs'     => $logs,
            'total'    => $total,
            'page'     => $page,
            'pages'    => $pages,
            'per_page' => self::PER_PAGE,
        ];
    }

    /**
     * @param array<string, string> $filters Non-empty filters only.
     * @return array{string, list<int|string>}
     */
    private function buildWhere(array $filters): array
    {
        $where = [];
        $params = [];

        if (isset(Dashboard::RANGES[$filters['period'] ?? ''])) {
            $where[] = 'timestamp >= ?';
            $params[] = gmdate('Y-m-d H:i:s', Dashboard::startOf($filters['period']));
        }
        if (isset($filters['ip'])) {
            $where[] = 'ip = ?';
            $params[] = $filters['ip'];
        }
        if (isset($filters['path'])) {
            $where[] = self::PATH . ' = ?';
            $params[] = $filters['path'];
        }
        if (isset($filters['category'])) {
            $where[] = "(',' || categories || ',') LIKE ?";
            $params[] = '%,' . (int) $filters['category'] . ',%';
        }
        if (isset($filters['cve'])) {
            // The first condition lets SQLite use the partial index on cve.
            $where[] = "cve <> '' AND (',' || cve || ',') LIKE ? ESCAPE '\\'";
            $params[] = '%,' . addcslashes($filters['cve'], '%_\\') . ',%';
        }
        if (isset($filters['severity'])) {
            [$condition, $values] = Severity::condition($this->db, $filters['severity']);
            $where[] = $condition;
            array_push($params, ...$values);
        }
        if (isset($filters['method'])) {
            $where[] = 'request_method = ?';
            $params[] = strtoupper($filters['method']);
        }
        if (isset($filters['sent'])) {
            $where[] = 'sent = ?';
            $params[] = (int) $filters['sent'];
        }
        if (isset($filters['search'])) {
            $columns = ['ip', 'request_uri', 'comment', 'user_agent'];
            $where[] = '(' . implode(' OR ', array_map(static fn (string $c): string => $c . " LIKE ? ESCAPE '\\'", $columns)) . ')';
            array_push($params, ...array_fill(0, count($columns), '%' . addcslashes($filters['search'], '%_\\') . '%'));
        }

        return [$where === [] ? '' : ' WHERE ' . implode(' AND ', $where), $params];
    }

    /**
     * Get a single log entry by ID.
     *
     * @return array<string, mixed>|null
     */
    public function getEntry(int $id): ?array
    {
        $result = $this->db->query('SELECT * FROM honeypot_logs WHERE id = ?', [$id])->fetch();

        return $result !== false ? $result : null;
    }

    /**
     * Number of log entries per CVE since a UTC time, most frequent first.
     *
     * @return array<string, int>
     */
    public function countByCve(string $since): array
    {
        // The unary plus makes SQLite read the time range, not all rows with a CVE.
        $rows = $this->db->query(
            "SELECT cve, COUNT(*) AS cnt FROM honeypot_logs
              WHERE cve <> '' AND timestamp >= ? GROUP BY +cve",
            [$since]
        );

        $hits = [];
        foreach ($rows->fetchAll() as $row) {
            foreach (explode(',', $row['cve']) as $cve) {
                $hits[$cve] = ($hits[$cve] ?? 0) + (int) $row['cnt'];
            }
        }
        arsort($hits);

        return $hits;
    }
}
