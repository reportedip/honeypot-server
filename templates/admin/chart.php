<?php
/**
 * Detections over time as an inline SVG. Horizontal positions are percentages
 * and vertical ones pixels, so labels keep their size at every width.
 *
 * Variables: $chart (list of start, count), $step, $range_label
 */

use ReportedIp\Honeypot\Admin\Html;

$peak = max(1, ...array_column($chart, 'count'));
// Axis ends on 1, 2 or 5 times a power of ten, in four steps.
$tick = 1;
for ($power = 1; $tick * 4 < $peak; $power *= 10) {
    foreach ([1, 2, 5, 10] as $factor) {
        $tick = $factor * $power;
        if ($tick * 4 >= $peak) {
            break;
        }
    }
}
$top = 12;
$height = 180;
$y = static fn (float $value): float => round($top + $height - $value / ($tick * 4) * $height, 1);

$left = 5.5;
$slot = (100 - $left) / count($chart);
$total = array_sum(array_column($chart, 'count'));
$busiest = $chart[array_search(max(array_column($chart, 'count')), array_column($chart, 'count'), true)];
$format = $step < 86400 ? 'D j M, H:i' : 'D j M';
?>
<div class="rip-chart">
    <svg role="img" aria-labelledby="chart-title">
        <title id="chart-title"><?= Html::e(sprintf(
            '%s: %s detections, most of them (%s) from %s UTC.',
            $range_label,
            number_format($total),
            number_format($busiest['count']),
            gmdate($format, $busiest['start'])
        )) ?></title>
        <?php for ($i = 1; $i <= 4; $i++): ?>
            <line class="rip-chart__grid" x1="<?= $left ?>%" x2="100%" y1="<?= $y($i * $tick) ?>" y2="<?= $y($i * $tick) ?>"/>
            <text x="<?= $left - 1 ?>%" y="<?= $y($i * $tick) + 4 ?>" text-anchor="end"><?= $i * $tick >= 10000 ? $i * $tick / 1000 . 'K' : number_format($i * $tick) ?></text>
        <?php endfor; ?>
        <?php foreach ($chart as $i => $bar): ?>
            <rect class="rip-chart__bar" x="<?= round($left + $slot * ($i + .15), 3) ?>%" width="<?= round($slot * .7, 3) ?>%" y="<?= $y($bar['count']) ?>" height="<?= round($top + $height - $y($bar['count']), 1) ?>"/>
        <?php endforeach; ?>
        <?php for ($line = $top + $height - 22.5; $line > $top; $line -= 22.5): ?>
            <line class="rip-chart__cut" x1="<?= $left ?>%" x2="100%" y1="<?= $line ?>" y2="<?= $line ?>"/>
        <?php endfor; ?>
        <line class="rip-chart__base" x1="<?= $left ?>%" x2="100%" y1="<?= $top + $height ?>" y2="<?= $top + $height ?>"/>
        <?php foreach ($chart as $i => $bar): ?>
            <?php
            // Hours: every fourth, quarter days: midnight, days: every fifth.
            $label = match (true) {
                $step === 3600 => $i % 4 === 0 ? gmdate('H:i', $bar['start']) : '',
                $step === 21600 => $bar['start'] % 86400 === 0 ? gmdate('D j', $bar['start']) : '',
                default => $i % 5 === 0 ? gmdate('j M', $bar['start']) : '',
            };
            ?>
            <?php if ($label !== ''): ?>
                <text class="<?= ($labels = ($labels ?? 0) + 1) % 2 === 0 ? 'rip-chart__tick--minor' : 'rip-chart__tick' ?>" x="<?= round($left + $slot * ($i + .5), 3) ?>%" y="<?= $top + $height + 20 ?>" text-anchor="middle"><?= $label ?></text>
            <?php endif; ?>
            <rect class="rip-chart__hit" x="<?= round($left + $slot * $i, 3) ?>%" width="<?= round($slot, 3) ?>%" y="<?= $top ?>" height="<?= $height ?>" data-value="<?= Html::e(gmdate($format, $bar['start']) . ' UTC: ' . number_format($bar['count']) . ' detections') ?>"/>
        <?php endforeach; ?>
    </svg>
    <p class="rip-chart__readout">Busiest: <?= gmdate($format, $busiest['start']) ?> UTC with <?= number_format($busiest['count']) ?> detections</p>
</div>
