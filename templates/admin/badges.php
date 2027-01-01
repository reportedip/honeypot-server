<?php
/**
 * Trust badges: only statements this software guarantees by itself.
 *
 * Variables: $retention_days
 */

use ReportedIp\Honeypot\Admin\Html;

?>
<ul class="rip-badges" aria-label="About this software">
    <li><?= Html::icon('clock') ?>Attack and visitor logs are deleted after <?= (int) $retention_days ?> days</li>
    <li><?= Html::icon('lock') ?>These pages load nothing from other servers</li>
    <li><?= Html::icon('flag') ?>Made in Germany</li>
</ul>
