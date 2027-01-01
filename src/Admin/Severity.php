<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Admin;

use ReportedIp\Honeypot\Detection\CategoryRegistry;
use ReportedIp\Honeypot\Persistence\Database;

/**
 * Severity classes of log entries, on the 1-100 scale of the detections.
 *
 * Rows written before the severity column existed carry 0. They are rated by
 * their most severe category (1-10 in the registry, times ten).
 */
final class Severity
{
    /** Lower bound of each class, most severe first. */
    public const CLASSES = ['critical' => 80, 'high' => 50, 'medium' => 30, 'low' => 1];

    public static function score(int $severity, string $categories): int
    {
        if ($severity > 0) {
            return $severity;
        }

        $max = 0;
        foreach (array_filter(explode(',', $categories), 'is_numeric') as $id) {
            $max = max($max, CategoryRegistry::getSeverity((int) $id) * 10);
        }

        return $max;
    }

    public static function classOf(int $score): string
    {
        foreach (self::CLASSES as $class => $min) {
            if ($score >= $min) {
                return $class;
            }
        }

        return 'low';
    }

    /**
     * SQL condition that selects the rows of one class.
     *
     * @return array{string, list<int|string>} Condition and its parameters.
     */
    public static function condition(Database $db, string $class): array
    {
        if (!isset(self::CLASSES[$class])) {
            return ['1 = 0', []];
        }

        $min = self::CLASSES[$class];
        $higher = array_filter(self::CLASSES, static fn (int $bound): bool => $bound > $min);
        $sql = 'severity BETWEEN ? AND ?';
        $params = [$min, $higher === [] ? 100 : min($higher) - 1];

        $legacy = [];
        $rows = $db->query('SELECT DISTINCT categories FROM honeypot_logs WHERE COALESCE(severity, 0) = 0');
        foreach ($rows->fetchAll(\PDO::FETCH_COLUMN) as $categories) {
            if (self::classOf(self::score(0, (string) $categories)) === $class) {
                $legacy[] = (string) $categories;
            }
        }
        if ($legacy !== []) {
            $sql .= ' OR (COALESCE(severity, 0) = 0 AND categories IN ('
                . implode(',', array_fill(0, count($legacy), '?')) . '))';
            array_push($params, ...$legacy);
        }

        return ['(' . $sql . ')', $params];
    }
}
