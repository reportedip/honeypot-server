<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Persistence;

use ReportedIp\Honeypot\Network\CidrMatcher;
use ReportedIp\Honeypot\Network\IpResolver;

/**
 * IP whitelist manager.
 *
 * Manages a list of IPs that should not be reported to the API.
 * Supports both exact IP addresses and CIDR ranges.
 */
final class Whitelist
{
    public function __construct(private readonly Database $db) {}

    /**
     * Whether the value is a single address or a range such as 192.0.2.0/24.
     */
    public static function isIpOrRange(string $value): bool
    {
        [$ip, $bits] = explode('/', $value, 2) + [1 => null];
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return false;
        }

        return $bits === null || (ctype_digit($bits) && (int) $bits <= (str_contains($ip, ':') ? 128 : 32));
    }

    /**
     * Check if an IP is whitelisted (exact match or CIDR membership).
     */
    public function isWhitelisted(string $ip): bool
    {
        $ip = self::canonical($ip);

        foreach ($this->getActive() as $entry) {
            $addr = $entry['ip_address'];
            if (str_contains($addr, '/') ? CidrMatcher::matches($ip, $addr) : self::canonical($addr) === $ip) {
                return true;
            }
        }

        return false;
    }

    /**
     * Add an IP or CIDR range to the whitelist.
     *
     * @param int|null $ttlDays Days until the entry expires, or null for a
     *                          permanent entry. A permanent entry is never
     *                          downgraded to a temporary one, so mirroring the
     *                          API's whitelist cannot put an expiry on an IP the
     *                          operator whitelisted by hand.
     */
    public function add(string $ip, string $description = '', ?int $ttlDays = null): void
    {
        $expiresAt = $ttlDays !== null
            ? date('Y-m-d H:i:s', time() + ($ttlDays * 86400))
            : null;

        // Reactivate what is already stored; a permanent entry keeps no expiry.
        $existing = $this->find($ip);
        foreach ($existing as $entry) {
            $this->db->query(
                'UPDATE honeypot_whitelist SET is_active = 1, description = ?, expires_at = ? WHERE id = ?',
                [$description, $entry['expires_at'] === null ? null : $expiresAt, $entry['id']]
            );
        }
        if ($existing !== []) {
            return;
        }

        $this->db->insert('honeypot_whitelist', [
            'ip_address'  => self::canonical($ip),
            'description' => $description,
            'expires_at'  => $expiresAt,
        ]);
    }

    /**
     * Remove an IP from the whitelist (deactivates it).
     *
     * @return bool Whether it was on the whitelist.
     */
    public function remove(string $ip): bool
    {
        $removed = false;
        foreach ($this->find($ip) as $entry) {
            $this->db->query('UPDATE honeypot_whitelist SET is_active = 0 WHERE id = ?', [$entry['id']]);
            $removed = $removed || (int) $entry['is_active'] === 1;
        }

        return $removed;
    }

    /**
     * Get all whitelist entries (active and inactive).
     *
     * @return array<int, array<string, mixed>>
     */
    public function getAll(): array
    {
        $stmt = $this->db->query(
            'SELECT * FROM honeypot_whitelist ORDER BY added_date DESC'
        );
        return $stmt->fetchAll();
    }

    /**
     * Check if a specific IP entry is active.
     */
    public function isActive(string $ip): bool
    {
        $ip = self::canonical($ip);
        foreach ($this->getActive() as $entry) {
            if (self::canonical($entry['ip_address']) === $ip) {
                return true;
            }
        }

        return false;
    }

    /**
     * Stored entries of one address or range, in whatever spelling older
     * versions saved it.
     *
     * @return array<int, array<string, mixed>>
     */
    private function find(string $ip): array
    {
        $ip = self::canonical($ip);

        return array_filter($this->getAll(), static fn (array $entry): bool => self::canonical($entry['ip_address']) === $ip);
    }

    /**
     * One spelling per address: 2A01:4F8:0:1::0042 becomes 2a01:4f8:0:1::42.
     */
    private static function canonical(string $value): string
    {
        [$ip, $bits] = explode('/', $value, 2) + [1 => null];
        $packed = @inet_pton($ip);
        if ($packed === false) {
            return $value;
        }
        $ip = (string) inet_ntop($packed);

        return $bits === null ? IpResolver::normalize($ip) : $ip . '/' . $bits;
    }

    /**
     * Get all active, unexpired whitelist entries.
     *
     * @return array<int, array<string, mixed>>
     */
    private function getActive(): array
    {
        $stmt = $this->db->query(
            "SELECT ip_address FROM honeypot_whitelist
              WHERE is_active = 1
                AND (expires_at IS NULL OR expires_at > datetime('now'))"
        );
        return $stmt->fetchAll();
    }

    /**
     * Delete whitelist entries whose expiry has passed.
     *
     * Expired entries are already ignored by isWhitelisted(); this keeps the
     * admin list from filling up with stale upstream mirrors.
     *
     * @return int Number of entries removed.
     */
    public function purgeExpired(): int
    {
        $stmt = $this->db->query(
            "DELETE FROM honeypot_whitelist
              WHERE expires_at IS NOT NULL
                AND expires_at <= datetime('now')"
        );

        return $stmt->rowCount();
    }
}
