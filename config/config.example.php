<?php

declare(strict_types=1);

/**
 * reportedip-honeypot-server Configuration
 *
 * The web installer writes config.php: open the website in your browser.
 * If you copy this file to config.php by hand instead, the installer is off.
 * Then set admin_password_hash yourself, without it nobody can log in:
 * php -r "echo password_hash('your password', PASSWORD_BCRYPT);"
 */

return [
    // Community Access Key for reportedIP (64 characters)
    'api_key' => '',

    // reportedip.com API endpoint
    'api_url' => 'https://reportedip.com/wp-json/reportedip/v2/report',

    // CMS profile to emulate: 'wordpress', 'drupal', or 'joomla'
    'cms_profile' => 'wordpress',

    // Admin panel path (for honeypot management)
    'admin_path' => '/_hp_admin',

    // Bcrypt hash of the admin password (set by web installer)
    'admin_password_hash' => '',

    // SQLite database path
    'db_path' => __DIR__ . '/../data/honeypot.sqlite',

    // Max log entries per IP per minute (prevents log flooding)
    'rate_limit_per_ip' => 10,

    // Cooldown in minutes per IP+category combination (prevents duplicate reports)
    'category_cooldown_minutes' => 15,

    // Max API reports per minute
    'report_rate_limit' => 60,

    // Number of reports to send per batch
    'report_batch_size' => 10,

    // Queue processing mode: 'web' (automatic, no cron needed) or 'cron' (manual via cli.php)
    'queue_mode' => 'web',

    // Addresses or networks of your own reverse proxies, e.g. ['10.0.0.2'].
    // Cloudflare is always recognised and needs no entry. The proxy must set
    // both headers itself, or attackers can avoid being reported. nginx:
    // proxy_set_header X-Real-IP $remote_addr;
    // proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    'trusted_proxies' => [],

    // Number of days to keep log entries
    'log_retention_days' => 90,

    // Tarpit: delay the response on time-based blind SQL injection payloads
    // (SLEEP, pg_sleep, BENCHMARK, WAITFOR DELAY) so the attacker's tool
    // "confirms" the injection and wastes its own time.
    'tarpit_enabled' => true,

    // Maximum tarpit delay in seconds (clamped to 2-15)
    'tarpit_max_seconds' => 6,

    // Custom CA bundle path for cURL (leave empty for system default)
    'ca_bundle' => '',

    // ---------------------------------------------------------
    // AI Content Generation (optional, requires OpenAI API key)
    // ---------------------------------------------------------

    // OpenAI API key for AI content generation
    'openai_api_key' => '',

    // OpenAI API base URL (change for compatible providers)
    'openai_base_url' => 'https://api.openai.com/v1',

    // OpenAI model to use
    'openai_model' => 'gpt-4o-mini',

    // Default language for generated content ('en' or 'de')
    'content_language' => 'en',

    // Site identity (used in templates, feed, REST API)
    // Leave empty to use CMS-specific defaults. Only WordPress shows the tagline.
    'site_name' => '',
    'site_tagline' => '',

    // Default topic niche for content generation
    'content_niche' => '',

    // ---------------------------------------------------------
    // Self-Update System
    // ---------------------------------------------------------

    // Enable automatic updates (true = auto-apply, false = notify only)
    'auto_update' => true,

    // How often to check for updates in seconds (default: 3 hours)
    'update_check_interval' => 10800,
];
