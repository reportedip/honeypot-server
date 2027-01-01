<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Admin;

use ReportedIp\Honeypot\Persistence\Database;
use ReportedIp\Honeypot\Persistence\Whitelist;

/**
 * Read model for the admin threat-intel page.
 *
 * Provides paginated access to issued honeytokens (canary credentials) and
 * captured payloads (fake-admin uploads, webshell POSTs, DB-admin logins).
 */
final class ThreatIntel
{
    private const PER_PAGE = 50;

    public function __construct(private readonly Database $db) {}

    /**
     * Summary counters for the page header.
     *
     * @return array{tokens_issued: int, tokens_triggered: int, captures: int, capture_bytes: int}
     */
    public function getSummary(): array
    {
        return [
            'tokens_issued'    => $this->count('SELECT COUNT(*) FROM honeypot_honeytokens'),
            'tokens_triggered' => $this->count('SELECT COUNT(*) FROM honeypot_honeytokens WHERE triggered = 1'),
            'captures'         => $this->count('SELECT COUNT(*) FROM honeypot_captures'),
            'capture_bytes'    => $this->count('SELECT COALESCE(SUM(size), 0) FROM honeypot_captures'),
        ];
    }

    /**
     * Get paginated honeytokens, triggered ones first.
     *
     * @return array{rows: array<int, array<string, mixed>>, total: int, page: int, pages: int}
     */
    public function getHoneytokens(int $page = 1): array
    {
        $total = $this->count('SELECT COUNT(*) FROM honeypot_honeytokens');
        $pages = max(1, (int) ceil($total / self::PER_PAGE));
        $page = max(1, min($page, $pages));
        $rows = $this->db->query(
            'SELECT * FROM honeypot_honeytokens ORDER BY triggered DESC, COALESCE(triggered_at, issued_at) DESC LIMIT ? OFFSET ?',
            [self::PER_PAGE, ($page - 1) * self::PER_PAGE]
        )->fetchAll();

        return [
            'rows'  => $rows,
            'total' => $total,
            'page'  => $page,
            'pages' => $pages,
        ];
    }

    /**
     * Addresses that belong together: one got a honeytoken, another one used it.
     *
     * Only the first one can know the value, unless it is a crawler that publishes
     * what it finds. Addresses on the whitelist link nobody. Groups that share an
     * address are merged. Newest first.
     *
     * @return array{rows: list<array{readers: list<string>, users: list<string>, tokens: int, uses: int, first: string, last: string}>, total: int, page: int, pages: int}
     */
    public function getGroups(int $page = 1): array
    {
        // Honeytokens used before version 1.4.6 only name their last user
        $uses = $this->db->query(
            'SELECT t.id, t.issued_to_ip, t.issued_at, COALESCE(u.ip, t.triggered_by_ip) AS ip,
                    COALESCE(u.uses, t.trigger_count) AS uses, COALESCE(u.last_at, t.triggered_at) AS last_at
               FROM honeypot_honeytokens t LEFT JOIN honeypot_honeytoken_uses u ON u.token_id = t.id
              WHERE t.triggered = 1 AND COALESCE(u.ip, t.triggered_by_ip) IS NOT NULL
              ORDER BY last_at DESC LIMIT 2000'
        )->fetchAll();

        $whitelist = new Whitelist($this->db);
        $groups = [];
        foreach ($uses as $use) {
            $reader = (string) $use['issued_to_ip'];
            $user = (string) $use['ip'];
            if ($whitelist->isWhitelisted($reader) || $whitelist->isWhitelisted($user)) {
                continue;
            }
            $group = [
                'readers' => [$reader => true],
                'users'   => [$user => true],
                'tokens'  => [(int) $use['id'] => true],
                'uses'    => (int) $use['uses'],
                'first'   => (string) $use['issued_at'],
                'last'    => (string) $use['last_at'],
            ];
            foreach ($groups as $key => $other) {
                if (array_intersect_key($group['readers'] + $group['users'], $other['readers'] + $other['users']) === []) {
                    continue;
                }
                foreach (['readers', 'users', 'tokens'] as $set) {
                    $group[$set] += $other[$set];
                }
                $group['uses'] += $other['uses'];
                $group['first'] = min($group['first'], $other['first']);
                $group['last'] = max($group['last'], $other['last']);
                unset($groups[$key]);
            }
            $groups[] = $group;
        }

        $groups = array_values(array_filter($groups, static fn (array $group): bool => count($group['readers'] + $group['users']) > 1));
        usort($groups, static fn (array $a, array $b): int => $b['last'] <=> $a['last']);
        $pages = max(1, (int) ceil(count($groups) / self::PER_PAGE));
        $page = max(1, min($page, $pages));

        return [
            'rows'  => array_map(
                static fn (array $group): array => [
                    'readers' => array_map(strval(...), array_keys($group['readers'])),
                    'users'   => array_map(strval(...), array_keys($group['users'])),
                    'tokens'  => count($group['tokens']),
                ] + $group,
                array_slice($groups, ($page - 1) * self::PER_PAGE, self::PER_PAGE)
            ),
            'total' => count($groups),
            'page'  => $page,
            'pages' => $pages,
        ];
    }

    /**
     * Get paginated captured payloads (newest first).
     *
     * @return array{rows: array<int, array<string, mixed>>, total: int, page: int, pages: int}
     */
    public function getCaptures(int $page = 1): array
    {
        $total = $this->count('SELECT COUNT(*) FROM honeypot_captures');
        $pages = max(1, (int) ceil($total / self::PER_PAGE));
        $page = max(1, min($page, $pages));
        // Omit the (potentially large) content blob from the list query.
        $rows = $this->db->query(
            'SELECT id, ip, capture_type, filename, content_type, size, request_uri, user_agent, timestamp
             FROM honeypot_captures ORDER BY timestamp DESC LIMIT ? OFFSET ?',
            [self::PER_PAGE, ($page - 1) * self::PER_PAGE]
        )->fetchAll();

        return [
            'rows'  => $rows,
            'total' => $total,
            'page'  => $page,
            'pages' => $pages,
        ];
    }

    /**
     * Get a single capture row including its decoded payload.
     *
     * @return array<string, mixed>|null
     */
    public function getCapture(int $id): ?array
    {
        $row = $this->db->query('SELECT * FROM honeypot_captures WHERE id = ?', [$id])->fetch();
        if ($row === false || $row === null) {
            return null;
        }
        $row['content'] = base64_decode((string) ($row['content_b64'] ?? ''), true) ?: '';
        return $row;
    }

    private function count(string $sql): int
    {
        try {
            return (int) $this->db->getConnection()->query($sql)->fetchColumn();
        } catch (\Throwable $e) {
            return 0;
        }
    }
}
