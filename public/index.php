<?php

declare(strict_types=1);

/**
 * reportedip-honeypot-server - Entry Point
 *
 * All requests are routed through this single file.
 */

// Warnings and deprecations go to the log only. They are not turned into
// exceptions: a notice from a newer PHP version must not break a page, and
// nothing PHP says may reach the visitor.
ini_set('display_errors', '0');
ini_set('log_errors', '1');

// Autoloader
$autoloader = __DIR__ . '/../vendor/autoload.php';
if (file_exists($autoloader)) {
    require $autoloader;
}

// PSR-4 fallback — always registered, even alongside Composer.
// A stale Composer classmap (vendor/ is protected during self-updates)
// would otherwise miss classes added in newer releases.
spl_autoload_register(static function (string $class): void {
    $prefix = 'ReportedIp\\Honeypot\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }

    $file = __DIR__ . '/../src/' . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
    if (file_exists($file)) {
        require $file;
    }
});

use ReportedIp\Honeypot\Core\{App, Config, ErrorPage};

$cmsProfile = 'wordpress';

// Out of memory and incompatible declarations never reach the catch below.
register_shutdown_function(static function () use (&$cmsProfile): void {
    $error = error_get_last();
    if ($error !== null && ($error['type'] & (E_ERROR | E_PARSE | E_CORE_ERROR | E_COMPILE_ERROR)) !== 0) {
        ErrorPage::send($cmsProfile);
    }
});

try {
    $configPath = __DIR__ . '/../config/config.php';
    if (!file_exists($configPath)) {
        // Launch Web Installer
        (new \ReportedIp\Honeypot\Installer\WebInstaller(__DIR__ . '/..'))->run();
        exit;
    }

    $config = Config::fromFile($configPath);
    $cmsProfile = (string) $config->get('cms_profile', 'wordpress');

    (new App($config))->handle();
} catch (\Throwable $e) {
    ErrorPage::handle($e, $cmsProfile);
}
