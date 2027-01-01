<?php
/**
 * Variables: $what, $back_path, $back_label
 */

use ReportedIp\Honeypot\Admin\Html;

$page_title = 'Not found';
$active_tab = '';
ob_start();
?>
<div class="rip-box">
    <div class="rip-empty">
        <?= Html::e($what) ?><br>
        <a class="rip-btn" href="<?= Html::e($admin_path . $back_path) ?>">Back to <?= Html::e($back_label) ?></a>
    </div>
</div>
<?php
$content = ob_get_clean();
require __DIR__ . '/layout.php';
