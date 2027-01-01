<?php

declare(strict_types=1);

/**
 * Catalogue of the vulnerabilities this honeypot advertises and recognises.
 *
 * Read through ReportedIp\Honeypot\Detection\VulnerabilityCatalog, which also
 * documents the entry format. Facts only (identifiers, versions, request
 * indicators from public advisories), never exploit payloads.
 *
 * The start of a field is written (?<![^&]), not (?:^|&): with the JIT of PCRE
 * 10.46 (Ubuntu 26.04) the latter only finds the first field of a body.
 */

return [
    // WordPress core
    [
        'cve' => 'CVE-2026-63030', 'type' => 'wp-core', 'product' => 'WordPress Core',
        'slug' => '', 'author' => 'WordPress',
        'version' => '7.0.1', 'fixed' => '7.0.2',
        'title' => 'REST batch route confusion leading to unauthenticated RCE', 'impact' => 'rce', 'score' => 95, 'exploited' => true,
        'signals' => [
            ['uri' => '(?:/wp-json/{1,3}|[?&]rest_route=/{1,3})batch/v1(?:[/?&#]|$)', 'method' => 'POST'],
            ['uri' => '^/(?:index\\.php)?(?:\\?|$)', 'body' => '(?<![^&])rest_route=/{1,3}batch/v1(?:[/&]|$)', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2026-87902', 'type' => 'wp-core', 'product' => 'WordPress Core',
        'slug' => '', 'author' => 'WordPress',
        'version' => '7.1.1', 'fixed' => '7.1.2',
        'title' => 'unauthenticated page template local file inclusion', 'impact' => 'file-read', 'score' => 80, 'exploited' => true,
        'signals' => [
            ['uri' => '[?&]pagename=[^&#]{0,200}?(?:\\.|%(?:25)?2e){2}(?:[/\\\\]|%(?:25)?(?:2f|5c))'],
            ['uri' => '^/', 'body' => '(?<![^&])pagename=[^&#]{0,200}?(?:\\.|%(?:25)?2e){2}(?:[/\\\\]|%(?:25)?(?:2f|5c))', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2026-119977', 'type' => 'wp-core', 'product' => 'WordPress Core',
        'slug' => '', 'author' => 'WordPress',
        'version' => '7.1.3', 'fixed' => '7.1.4',
        'title' => 'upgrade-window staged installer code execution', 'impact' => 'rce', 'score' => 95, 'exploited' => true,
        'signals' => [
            ['uri' => '/wp-content/upgrade/[^/?#]{1,100}/(?:wordpress/)?(?:wp-admin/)?setup-config\\.php(?:[?/#]|$)'],
            ['uri' => '/wp-content/upgrade/(?!index\\.php(?:[?/#]|$))[^?#]{1,300}\\.php(?:[?/#]|$)'],
        ],
    ],
    [
        'cve' => 'CVE-2026-64638', 'type' => 'wp-core', 'product' => 'WordPress Core',
        'slug' => '', 'author' => 'WordPress',
        'version' => '7.0.2', 'fixed' => '7.0.3',
        'title' => 'pre-auth reflected XSS on the login screen', 'impact' => 'xss', 'score' => 65, 'exploited' => false,
        'signals' => [
            ['uri' => '/wp-login\\.php(?:\\?|$)', 'body' => '(?<![^&])log=[^&]{0,300}?<\\s{0,5}[a-z!/]', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2026-65640', 'type' => 'wp-core', 'product' => 'WordPress Core',
        'slug' => '', 'author' => 'WordPress',
        'version' => '7.0.3', 'fixed' => '7.0.4',
        'title' => 'author-level RCE via PostScript upload', 'impact' => 'rce', 'score' => 75, 'exploited' => false,
        'signals' => [],
    ],

    // WordPress plugins
    [
        'cve' => 'CVE-2025-4380', 'type' => 'wp-plugin', 'product' => 'Ads Pro',
        'slug' => 'ap-plugin-scripteo', 'author' => 'Scripteo',
        'version' => '4.89', 'fixed' => '',
        'title' => 'unauthenticated local file inclusion in ad preview', 'impact' => 'file-read', 'score' => 80, 'exploited' => false,
        'signals' => [
            ['uri' => '/wp-admin/admin-ajax\\.php(?:\\?|$)', 'body' => '(?:(?<![^&])action=|name="action"\\s{1,8})bsa_preview_callback(?![\\w-])', 'method' => 'POST'],
            ['uri' => '^[^?]*/wp-admin/admin-ajax\\.php\\?(?:[^#]{0,500}&)?action=bsa_preview_callback(?![\\w-])'],
        ],
    ],
    [
        'cve' => 'CVE-2026-94267', 'type' => 'wp-plugin', 'product' => 'Advanced Custom Fields: Extended',
        'slug' => 'acf-extended', 'author' => 'Konrad Chmielewski',
        'version' => '0.9.2.7', 'fixed' => '0.9.2.8',
        'title' => 'unauthenticated post overwrite via front-end form', 'impact' => 'rce', 'score' => 95, 'exploited' => false,
        'signals' => [
            ['uri' => '/wp-admin/admin-ajax\\.php', 'body' => '(?:(?<![^&])|name=")action(?:=|"\\s+)acf(?:/|%2F)validate_save_post\\b', 'method' => 'POST'],
            ['uri' => '^/', 'body' => '(?s)^(?=.*(?<![^&])_acf_form=)(?=.*(?<![^&])acf(?:\\[|%5B))', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2026-103698', 'type' => 'wp-plugin', 'product' => 'Anti-Malware Security and Brute-Force Firewall',
        'slug' => 'gotmls', 'author' => 'Eli',
        'version' => '4.23.90', 'fixed' => '4.23.91',
        'title' => 'unauthenticated RCE via quarantine restore', 'impact' => 'rce', 'score' => 95, 'exploited' => false,
        'signals' => [],
    ],
    [
        'cve' => 'CVE-2024-27956', 'type' => 'wp-plugin', 'product' => 'WordPress Automatic Plugin',
        'slug' => 'wp-automatic', 'author' => 'ValvePress',
        'version' => '3.92.0', 'fixed' => '3.92.1',
        'title' => 'unauthenticated SQL execution via csv.php', 'impact' => 'sqli', 'score' => 85, 'exploited' => false,
        'signals' => [
            ['uri' => '/wp-content/plugins/wp-automatic/inc/csv\\.php(?:[/?]|$)'],
        ],
    ],
    [
        'cve' => 'CVE-2026-89324', 'type' => 'wp-plugin', 'product' => 'Basel Post Types',
        'slug' => 'basel-post-types', 'author' => 'XTemos',
        'version' => '1.18', 'fixed' => '1.19',
        'title' => 'auth bypass via forged Opauth callback', 'impact' => 'auth-bypass', 'score' => 90, 'exploited' => false,
        'signals' => [
            ['uri' => '[?&]opauth(?:=|&|$)'],
        ],
    ],
    [
        'cve' => 'CVE-2026-3844', 'type' => 'wp-plugin', 'product' => 'Breeze Cache',
        'slug' => 'breeze', 'author' => 'Cloudways',
        'version' => '2.4.4', 'fixed' => '2.4.5',
        'title' => 'unauthenticated file upload via Gravatar cache', 'impact' => 'upload', 'score' => 95, 'exploited' => false,
        'signals' => [
            ['uri' => '/wp-content/cache/breeze-extra/gravatars/(?:\\d+/)?[^/?]+\\.ph(?:p\\d?|tml|ar)(?:[/?]|$)'],
            ['uri' => '/wp-comments-post\\.php(?:\\?|$)', 'body' => '(?:(?<![^&])|name=")author(?:=|"\\s)[^&]{0,500}\\bsrc(?:set)?\\s*=', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2026-85097', 'type' => 'wp-plugin', 'product' => 'Bricksforge',
        'slug' => 'bricksforge', 'author' => 'Bricksforge',
        'version' => '3.1.8.9', 'fixed' => '3.1.8.10',
        'title' => 'unauthenticated file upload via temporaryFileUploads', 'impact' => 'upload', 'score' => 95, 'exploited' => false,
        'signals' => [
            ['uri' => '(?:/wp-json/|[?&]rest_route=/)bricksforge/v1/form_submit(?:[/?&]|$)', 'body' => 'temporaryFileUploads', 'method' => 'POST'],
            ['uri' => '/wp-admin/admin-ajax\\.php', 'body' => '\\bbricksforge_(?:form_submit|regenerate_nonce)\\b', 'method' => 'POST'],
            ['uri' => '^[^?]*/wp-admin/admin-ajax\\.php\\?(?:[^#]*&)?action=bricksforge_(?:form_submit|regenerate_nonce)(?:&|$)'],
        ],
    ],
    [
        'cve' => 'CVE-2026-18937', 'type' => 'wp-plugin', 'product' => 'Broken Link Checker',
        'slug' => 'broken-link-checker', 'author' => 'WPMU DEV',
        'version' => '2.4.11', 'fixed' => '2.4.12',
        'title' => 'unauthenticated RCE via query variable injection', 'impact' => 'rce', 'score' => 95, 'exploited' => false,
        'signals' => [
            ['uri' => '[?&](?:_wp_sidebars_widgets|wp_registered_(?:widgets|sidebars)|_wp_current_template_content|_wp_theme_features|wp_(?:template|stylesheet)_path)(?:\\[|=)'],
            ['uri' => '^/', 'body' => '(?<![^&])(?:_wp_sidebars_widgets|wp_registered_(?:widgets|sidebars)|_wp_current_template_content|_wp_theme_features|wp_(?:template|stylesheet)_path)(?:\\[|=)', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2026-8181', 'type' => 'wp-plugin', 'product' => 'Burst Statistics',
        'slug' => 'burst-statistics', 'author' => 'Burst Statistics',
        'version' => '3.4.1.1', 'fixed' => '3.4.2',
        'title' => 'REST authentication bypass to admin', 'impact' => 'auth-bypass', 'score' => 90, 'exploited' => false,
        'signals' => [
            ['uri' => '^/', 'header' => ['X-BurstMainWP', '^\\s*1\\s*$']],
        ],
    ],
    [
        'cve' => 'CVE-2026-81648', 'type' => 'wp-plugin', 'product' => 'CryptoPayment Gateway',
        'slug' => 'cryptopayment-gateway', 'author' => '',
        'version' => '1.2.2', 'fixed' => '',
        'title' => 'unauthenticated file deletion and settings change', 'impact' => 'file-delete', 'score' => 85, 'exploited' => false,
        'signals' => [
            ['uri' => '/wp-content/plugins/cryptopayment-gateway/vendor/cryptd/(?:ajax1?|upload)\\.php(?:[/?]|$)'],
        ],
    ],
    [
        'cve' => 'CVE-2025-4094', 'type' => 'wp-plugin', 'product' => 'Digits',
        'slug' => 'digits', 'author' => 'UnitedOver',
        'version' => '8.4.6', 'fixed' => '8.4.6.1',
        'title' => 'login bypass through OTP brute force', 'impact' => 'auth-bypass', 'score' => 90, 'exploited' => false,
        'signals' => [
            ['uri' => '/wp-admin/admin-ajax\\.php', 'body' => '\\baction(?:=|"\\s{1,8})digits_forms_ajax\\b', 'method' => 'POST'],
            ['uri' => '^[^?]*/wp-admin/admin-ajax\\.php\\?(?:[^#]*&)?action=digits_forms_ajax(?:&|$)'],
        ],
    ],
    [
        'cve' => 'CVE-2025-8085', 'type' => 'wp-plugin', 'product' => 'Ditty',
        'slug' => 'ditty-news-ticker', 'author' => 'Metaphor Creations',
        'version' => '3.1.57', 'fixed' => '3.1.58',
        'title' => 'unauthenticated SSRF via displayItems REST route', 'impact' => 'ssrf', 'score' => 70, 'exploited' => false,
        'signals' => [
            ['uri' => '(?:/wp-json/|[?&]rest_route=/?)dittyeditor/v1/displayItems(?:[/?&#]|$)', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2026-5524', 'type' => 'wp-plugin', 'product' => 'Divi Form Builder',
        'slug' => 'divi-form-builder', 'author' => 'Divi Engine',
        'version' => '5.1.8', 'fixed' => '5.1.9',
        'title' => 'unauthenticated file upload via acceptFileTypes', 'impact' => 'upload', 'score' => 95, 'exploited' => false,
        'signals' => [
            ['uri' => '/wp-admin/admin-ajax\\.php', 'body' => '\\bacceptFileTypes\\b', 'method' => 'POST'],
            ['uri' => '/wp-admin/admin-ajax\\.php', 'body' => '\\bde_fb_image_upload\\b', 'method' => 'POST'],
            ['uri' => '^[^?]*/wp-admin/admin-ajax\\.php\\?(?:[^#]*&)?action=de_fb_image_upload(?:&|$)'],
            ['uri' => '/wp-content/uploads/de_fb_uploads/[^?]*\\.(?:php\\d?|phtml|phar)(?:[/?]|$)'],
        ],
    ],
    [
        'cve' => 'CVE-2024-3922', 'type' => 'wp-plugin', 'product' => 'Dokan Pro',
        'slug' => 'dokan-pro', 'author' => 'weDevs',
        'version' => '3.10.3', 'fixed' => '3.11.0',
        'title' => 'unauthenticated SQL injection via code parameter', 'impact' => 'sqli', 'score' => 85, 'exploited' => false,
        'signals' => [
            ['uri' => '[?&]webhook=dokan-moip(?![\\w-])', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2020-11738', 'type' => 'wp-plugin', 'product' => 'Duplicator',
        'slug' => 'duplicator', 'author' => 'Snap Creek',
        'version' => '1.3.26', 'fixed' => '1.3.28',
        'title' => 'unauthenticated arbitrary file download', 'impact' => 'file-read', 'score' => 80, 'exploited' => true,
        'signals' => [
            ['uri' => '[?&]action=duplicator_(?:download|init)(?:&|$)', 'method' => 'GET'],
        ],
    ],
    [
        'cve' => 'CVE-2023-32243', 'type' => 'wp-plugin', 'product' => 'Essential Addons for Elementor',
        'slug' => 'essential-addons-for-elementor-lite', 'author' => 'WPDeveloper',
        'version' => '5.7.1', 'fixed' => '5.7.2',
        'title' => 'unauthenticated password reset of any user', 'impact' => 'privilege-escalation', 'score' => 90, 'exploited' => false,
        'signals' => [
            ['uri' => '^/', 'body' => '\\beael-resetpassword-submit\\b', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2026-3300', 'type' => 'wp-plugin', 'product' => 'Everest Forms Pro',
        'slug' => 'everest-forms-pro', 'author' => 'WPEverest',
        'version' => '1.9.12', 'fixed' => '1.9.13',
        'title' => 'unauthenticated RCE via calculation field', 'impact' => 'rce', 'score' => 95, 'exploited' => false,
        'signals' => [
            ['uri' => '/wp-admin/admin-ajax\\.php(?:\\?|$)', 'body' => '(?:(?<![^&])action=|name="action"\\s{1,8})everest_forms_ajax_form_submission(?![\\w-])', 'method' => 'POST'],
            ['uri' => '^[^?]*/wp-admin/admin-ajax\\.php\\?(?:[^#]{0,500}&)?action=everest_forms_ajax_form_submission(?![\\w-])'],
            ['uri' => '^/', 'body' => '(?:(?<![^&])|name=")everest_forms\\[', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2020-25213', 'type' => 'wp-plugin', 'product' => 'File Manager',
        'slug' => 'wp-file-manager', 'author' => 'mndpsingh287',
        'version' => '6.8', 'fixed' => '6.9',
        'title' => 'unauthenticated file upload via elFinder connector', 'impact' => 'upload', 'score' => 95, 'exploited' => true,
        'signals' => [
            ['uri' => '/wp-content/plugins/wp-file-manager/lib/php/connector\\.minimal\\.php(?:[/?]|$)'],
        ],
    ],
    [
        'cve' => 'CVE-2026-82222', 'type' => 'wp-plugin', 'product' => 'GiveWP',
        'slug' => 'give', 'author' => 'GiveWP',
        'version' => '4.16.7.1', 'fixed' => '4.16.7.2',
        'title' => 'unauthenticated PHP object injection', 'impact' => 'object-injection', 'score' => 90, 'exploited' => false,
        'signals' => [
            ['uri' => '^/', 'body' => 'give_action"?[=\\s]+user_register(?![\\w-])', 'method' => 'POST'],
            ['uri' => '/wp-admin/admin-ajax\\.php(?:\\?|$)', 'body' => 'action"?[=\\s]+give_process_donation(?![\\w-])', 'method' => 'POST'],
            ['uri' => '^[^?]*/wp-admin/admin-ajax\\.php\\?(?:[^#]*&)?action=give_process_donation(?:&|$)'],
            ['uri' => '/wp-admin/admin-ajax\\.php(?:\\?|$)', 'body' => 'action"?[=\\s]+give_donation_form_nonce(?![\\w-])', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2026-84434', 'type' => 'wp-plugin', 'product' => 'Gravity Forms',
        'slug' => 'gravityforms', 'author' => 'Gravity Forms',
        'version' => '3.1.0.4', 'fixed' => '3.1.1',
        'title' => 'unauthenticated upload via hidden file field', 'impact' => 'upload', 'score' => 95, 'exploited' => false,
        'signals' => [],
    ],
    [
        'cve' => 'CVE-2026-121566', 'type' => 'wp-plugin', 'product' => 'Gravity Forms',
        'slug' => 'gravityforms', 'author' => 'Gravity Forms',
        'version' => '3.2.2', 'fixed' => '3.2.3',
        'title' => 'unauthenticated code execution via legacy REST API v1', 'impact' => 'rce', 'score' => 95, 'exploited' => false,
        'signals' => [
            ['uri' => '^[^?]*/gravityformsapi/[^?#]*\\?(?:[^#]*&)?api_key='],
        ],
    ],
    [
        'cve' => 'CVE-2026-4020', 'type' => 'wp-plugin', 'product' => 'Gravity SMTP',
        'slug' => 'gravitysmtp', 'author' => 'RocketGenius',
        'version' => '2.1.4', 'fixed' => '2.1.5',
        'title' => 'unauthenticated credential disclosure', 'impact' => 'info-leak', 'score' => 70, 'exploited' => false,
        'signals' => [
            ['uri' => '(?:/wp-json|[?&]rest_route=)/gravitysmtp/v1/tests/mock-data(?:[/?&]|$)', 'method' => 'GET'],
        ],
    ],
    [
        'cve' => 'CVE-2024-5084', 'type' => 'wp-plugin', 'product' => 'Hash Form',
        'slug' => 'hash-form', 'author' => 'HashThemes',
        'version' => '1.1.0', 'fixed' => '1.1.1',
        'title' => 'unauthenticated arbitrary file upload', 'impact' => 'upload', 'score' => 95, 'exploited' => false,
        'signals' => [
            ['uri' => '^[^?]*/wp-admin/admin-ajax\\.php\\?(?:[^#]*&)?action=hashform_file_upload_action(?:&|$)'],
            ['uri' => '/wp-admin/admin-ajax\\.php', 'body' => '\\baction(?:=|"\\s{1,8})hashform_file_upload_action\\b', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2026-126674', 'type' => 'wp-plugin', 'product' => 'HelpGent',
        'slug' => 'helpgent', 'author' => 'wpWax',
        'version' => '3.1.5', 'fixed' => '3.1.6',
        'title' => 'unauthenticated file upload via attachment route', 'impact' => 'upload', 'score' => 95, 'exploited' => false,
        'signals' => [
            ['uri' => '(?:/wp-json/|[?&]rest_route=/)helpgent/attachment/upload-chunk(?:[/?&]|$)', 'method' => 'POST'],
            ['uri' => '(?:/wp-json/|[?&]rest_route=/)helpgent/response/answer/attachment/create-upload-id(?:[/?&]|$)', 'method' => 'POST'],
            ['uri' => '/wp-content/uploads/helpgent/[^?]*\\.(?:php\\d?|phtml|phar)(?:[/?]|$)'],
        ],
    ],
    [
        'cve' => 'CVE-2024-11972', 'type' => 'wp-plugin', 'product' => 'Hunk Companion',
        'slug' => 'hunk-companion', 'author' => 'ThemeHunk',
        'version' => '1.8.8', 'fixed' => '1.9.0',
        'title' => 'unauthenticated plugin installation via REST', 'impact' => 'rce', 'score' => 95, 'exploited' => false,
        'signals' => [
            ['uri' => '(?:/wp-json/{1,3}|[?&]rest_route=/{1,3})hc/v1/themehunk-import(?:[/?&#]|$)', 'method' => 'POST'],
            ['uri' => '(?:/wp-json/{1,3}|[?&]rest_route=/{1,3})ai/v1/ai-site-import(?:[/?&#]|$)', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2024-9707', 'type' => 'wp-plugin', 'product' => 'Hunk Companion',
        'slug' => 'hunk-companion', 'author' => 'ThemeHunk',
        'version' => '1.8.4', 'fixed' => '1.8.5',
        'title' => 'unauthenticated plugin installation', 'impact' => 'settings-change', 'score' => 80, 'exploited' => false,
        'signals' => [
            ['uri' => '(?:/wp-json|[?&]rest_route=)/hc/v1/themehunk-import(?:[/?&]|$)', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2025-1661', 'type' => 'wp-plugin', 'product' => 'HUSKY Products Filter',
        'slug' => 'woocommerce-products-filter', 'author' => 'realmag777',
        'version' => '1.3.6.5', 'fixed' => '1.3.6.6',
        'title' => 'unauthenticated local file inclusion', 'impact' => 'file-read', 'score' => 80, 'exploited' => false,
        'signals' => [
            ['uri' => '/wp-admin/admin-ajax\\.php(?:\\?|$)', 'body' => 'action"?[=\\s]+woof_text_search(?![\\w-])', 'method' => 'POST'],
            ['uri' => '^[^?]*/wp-admin/admin-ajax\\.php\\?(?:[^#]*&)?action=woof_text_search(?:&|$)'],
        ],
    ],
    [
        'cve' => 'CVE-2026-144346', 'type' => 'wp-plugin', 'product' => 'JetAppointment',
        'slug' => 'jet-appointments-booking', 'author' => 'Crocoblock',
        'version' => '2.5.3', 'fixed' => '2.5.4',
        'title' => 'unauthenticated PHP object injection in booking form', 'impact' => 'object-injection', 'score' => 90, 'exploited' => false,
        'signals' => [],
    ],
    [
        'cve' => 'CVE-2026-16747', 'type' => 'wp-plugin', 'product' => 'Kirki',
        'slug' => 'kirki', 'author' => 'Themeum',
        'version' => '6.2.0', 'fixed' => '6.2.1',
        'title' => 'unauthenticated shortcode execution via form routes', 'impact' => 'info-leak', 'score' => 70, 'exploited' => false,
        'signals' => [
            ['uri' => '(?:/wp-json/|[?&]rest_route=/)kirki/v1/frontend/(?:collection|form)(?:[/?&]|$)', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2026-8206', 'type' => 'wp-plugin', 'product' => 'Kirki',
        'slug' => 'kirki', 'author' => 'Themeum',
        'version' => '6.0.6', 'fixed' => '6.0.7',
        'title' => 'unauthenticated account takeover via password reset', 'impact' => 'privilege-escalation', 'score' => 90, 'exploited' => false,
        'signals' => [
            ['uri' => '(?:/wp-json|[?&]rest_route=)/KirkiComponentLibrary/v1/kirki-forgot-password(?:[/?&]|$)', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2024-8943', 'type' => 'wp-plugin', 'product' => 'LatePoint',
        'slug' => 'latepoint', 'author' => 'LatePoint',
        'version' => '5.0.12', 'fixed' => '5.0.13',
        'title' => 'auth bypass in booking customer step', 'impact' => 'auth-bypass', 'score' => 90, 'exploited' => false,
        'signals' => [
            ['uri' => '/wp-admin/admin-ajax\\.php', 'body' => '(?s)^(?=.*\\blatepoint_route_call\\b)(?=.*\\bsteps__load_step\\b)(?=.*customer(?:\\[|%5B)id(?:\\]|%5D))', 'method' => 'POST'],
            ['uri' => '^[^?]*/wp-admin/admin-ajax\\.php\\?(?=[^#]*action=latepoint_route_call(?:&|$))(?=[^#]*route_name=steps__load_step(?:&|$))', 'body' => 'customer(?:\\[|%5B)id(?:\\]|%5D)'],
        ],
    ],
    [
        'cve' => 'CVE-2024-2879', 'type' => 'wp-plugin', 'product' => 'LayerSlider',
        'slug' => 'LayerSlider', 'author' => 'Kreatura',
        'version' => '7.10.0', 'fixed' => '7.10.1',
        'title' => 'unauthenticated SQL injection in popup markup action', 'impact' => 'sqli', 'score' => 85, 'exploited' => false,
        'signals' => [
            ['uri' => '^[^?]*/wp-admin/admin-ajax\\.php(?=\\?[^#]*\\baction=ls_get_popup_markup\\b)[^#]*[?&]id\\['],
        ],
    ],
    [
        'cve' => 'CVE-2024-8529', 'type' => 'wp-plugin', 'product' => 'LearnPress',
        'slug' => 'learnpress', 'author' => 'ThimPress',
        'version' => '4.2.7', 'fixed' => '4.2.7.1',
        'title' => 'unauthenticated SQL injection via c_fields', 'impact' => 'sqli', 'score' => 85, 'exploited' => false,
        'signals' => [
            ['uri' => '(?:/wp-json/|[?&]rest_route=/?)lp/v1/courses/archive-course/?[?&](?:[^#]*&)?c_fields='],
            ['uri' => '(?:/wp-json/|[?&]rest_route=/?)lp/v1/courses/archive-course(?:[/?&#]|$)', 'body' => '\\bc_fields(?:=|"[\\s:])', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2026-8383', 'type' => 'wp-plugin', 'product' => 'LearnPress',
        'slug' => 'learnpress', 'author' => 'ThimPress',
        'version' => '4.3.6', 'fixed' => '4.3.7',
        'title' => 'unauthenticated user data disclosure via REST API', 'impact' => 'info-leak', 'score' => 70, 'exploited' => false,
        'signals' => [
            ['uri' => '(?:/wp-json/|[?&]rest_route=/?)learnpress/v1/users(?:/\\d+)?/?[?&](?:[^#]*&)?context=edit(?:&|$)', 'method' => 'GET'],
        ],
    ],
    [
        'cve' => 'CVE-2024-28000', 'type' => 'wp-plugin', 'product' => 'LiteSpeed Cache',
        'slug' => 'litespeed-cache', 'author' => 'LiteSpeed Technologies',
        'version' => '6.3.0.1', 'fixed' => '6.4',
        'title' => 'unauthenticated admin takeover via crawler role hash', 'impact' => 'privilege-escalation', 'score' => 90, 'exploited' => false,
        'signals' => [
            ['uri' => '^/', 'header' => ['Cookie', '\\blitespeed_hash=']],
            ['uri' => '^[^?]*/wp-admin/admin-ajax\\.php\\?(?=(?:[^#]*&)?action=async_litespeed&)(?=(?:[^#]*&)?litespeed_type=crawler(?:&|$))'],
        ],
    ],
    [
        'cve' => 'CVE-2026-23550', 'type' => 'wp-plugin', 'product' => 'Modular DS',
        'slug' => 'modular-connector', 'author' => 'Modular DS',
        'version' => '2.5.1', 'fixed' => '2.5.2',
        'title' => 'unauthenticated admin access via connector route', 'impact' => 'privilege-escalation', 'score' => 90, 'exploited' => false,
        'signals' => [
            ['uri' => '^[^?]*/api/modular-connector/(?=[^#]*[?&]origin=mo(?:&|$))(?=[^#]*[?&]type=)'],
        ],
    ],
    [
        'cve' => 'CVE-2026-0740', 'type' => 'wp-plugin', 'product' => 'Ninja Forms File Uploads',
        'slug' => 'ninja-forms-uploads', 'author' => 'Saturday Drive',
        'version' => '3.3.26', 'fixed' => '3.3.27',
        'title' => 'unauthenticated file upload in Ninja Forms add-on', 'impact' => 'upload', 'score' => 95, 'exploited' => false,
        'signals' => [
            ['uri' => '^[^?]*/wp-admin/admin-ajax\\.php\\?(?:[^#]{0,500}&)?action=nf_fu_upload(?![\\w-])', 'method' => 'POST'],
            ['uri' => '/wp-admin/admin-ajax\\.php(?:\\?|$)', 'body' => '(?:(?<![^&])action=|name="action"\\s{1,8})nf_fu_upload(?![\\w-])', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2026-126537', 'type' => 'wp-plugin', 'product' => 'Ninja Forms File Uploads',
        'slug' => 'ninja-forms-uploads', 'author' => 'Saturday Drive',
        'version' => '3.3.36', 'fixed' => '3.3.37',
        'title' => 'unauthenticated file deletion via saved progress', 'impact' => 'file-delete', 'score' => 85, 'exploited' => false,
        'signals' => [
            ['uri' => '/wp-admin/admin-ajax\\.php(?:\\?|$)', 'body' => '^(?=[\\s\\S]*?\\bnf_ajax_submit\\b)(?=[\\s\\S]*?\\bsaveProgress\\b)[\\s\\S]*?\\bfile_path\\b', 'method' => 'POST'],
            ['uri' => '^[^?]*/wp-admin/admin-ajax\\.php\\?(?:[^#]{0,500}&)?action=nf_ajax_submit(?![\\w-])', 'body' => '^(?=[\\s\\S]*?\\bsaveProgress\\b)[\\s\\S]*?\\bfile_path\\b', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2025-3102', 'type' => 'wp-plugin', 'product' => 'OttoKit (SureTriggers)',
        'slug' => 'suretriggers', 'author' => 'Brainstorm Force',
        'version' => '1.0.78', 'fixed' => '1.0.79',
        'title' => 'unauthenticated admin creation via empty auth header', 'impact' => 'auth-bypass', 'score' => 90, 'exploited' => false,
        'signals' => [
            ['uri' => '(?:/wp-json/|[?&]rest_route=/?)sure-triggers/v1/automation/action(?:[/?&#]|$)', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2025-27007', 'type' => 'wp-plugin', 'product' => 'OttoKit (SureTriggers)',
        'slug' => 'suretriggers', 'author' => 'Brainstorm Force',
        'version' => '1.0.82', 'fixed' => '1.0.83',
        'title' => 'unauthenticated connection takeover and escalation', 'impact' => 'privilege-escalation', 'score' => 90, 'exploited' => false,
        'signals' => [
            ['uri' => '(?:/wp-json/|[?&]rest_route=/?)sure-triggers/v1/connection/create-wp-connection(?:[/?&#]|$)', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2025-34077', 'type' => 'wp-plugin', 'product' => 'Pie Register',
        'slug' => 'pie-register', 'author' => 'Genetech Solutions',
        'version' => '3.7.1.4', 'fixed' => '3.7.1.5',
        'title' => 'unauthenticated login as any user via social login', 'impact' => 'auth-bypass', 'score' => 90, 'exploited' => false,
        'signals' => [
            ['uri' => '^/', 'body' => '\\buser_id_social_site(?:=|"\\s)', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2026-4883', 'type' => 'wp-plugin', 'product' => 'Piotnet Forms',
        'slug' => 'piotnetforms-pro', 'author' => 'Piotnet',
        'version' => '2.1.40', 'fixed' => '',
        'title' => 'unauthenticated file upload via form builder AJAX', 'impact' => 'upload', 'score' => 95, 'exploited' => false,
        'signals' => [
            ['uri' => '/wp-admin/admin-ajax\\.php', 'body' => '(?:(?<![^&])|name="|\\b)action(?:=|"\\s+)piotnetforms_ajax_form_builder\\b', 'method' => 'POST'],
            ['uri' => '^[^?]*/wp-admin/admin-ajax\\.php\\?(?:[^#]*&)?action=piotnetforms_ajax_form_builder(?:&|$)'],
        ],
    ],
    [
        'cve' => 'CVE-2026-19598', 'type' => 'wp-plugin', 'product' => 'Pods',
        'slug' => 'pods', 'author' => 'Pods Framework Team',
        'version' => '3.3.9', 'fixed' => '3.3.9.1',
        'title' => 'unauthenticated privilege escalation via AJAX router', 'impact' => 'privilege-escalation', 'score' => 90, 'exploited' => false,
        'signals' => [
            ['uri' => '/wp-admin/admin-ajax\\.php(?:\\?|$)', 'body' => 'action"?[=\\s]+pods_admin(?![\\w-])', 'method' => 'POST'],
            ['uri' => '^[^?]*/wp-admin/admin-ajax\\.php\\?(?:[^#]*&)?action=pods_admin(?:&|$)'],
            ['uri' => '^[^?]*/wp-admin/admin-ajax\\.php\\?(?:[^#]*&)?meta-box-loader=', 'body' => 'action"?[=\\s]+pods_admin(?![\\w-])', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2025-11833', 'type' => 'wp-plugin', 'product' => 'Post SMTP',
        'slug' => 'post-smtp', 'author' => 'Saad Iqbal',
        'version' => '3.6.0', 'fixed' => '3.6.1',
        'title' => 'unauthenticated email log disclosure', 'impact' => 'info-leak', 'score' => 70, 'exploited' => false,
        'signals' => [
            ['uri' => '^(?=[^#]*[?&]page=postman_email_log(?:&|$))(?=[^#]*[?&]view=log(?:&|$))(?=[^#]*[?&]log_id=)'],
        ],
    ],
    [
        'cve' => 'CVE-2025-24000', 'type' => 'wp-plugin', 'product' => 'Post SMTP',
        'slug' => 'post-smtp', 'author' => 'Post SMTP',
        'version' => '3.2.0', 'fixed' => '3.3.0',
        'title' => 'email log access for low-privilege users', 'impact' => 'privilege-escalation', 'score' => 70, 'exploited' => false,
        'signals' => [
            ['uri' => '(?:/wp-json|[?&]rest_route=)/psd/v1/(?:get-logs|get-details|resend-email)(?:[/?&]|$)'],
            ['uri' => '(?:/wp-json|[?&]rest_route=)/post-smtp/v1/get-details(?:[/?&]|$)'],
        ],
    ],
    [
        'cve' => 'CVE-2026-19089', 'type' => 'wp-plugin', 'product' => 'Product Input Fields for WooCommerce',
        'slug' => 'product-input-fields-for-woocommerce', 'author' => 'Tyche Softwares',
        'version' => '2.0.1', 'fixed' => '2.0.2',
        'title' => 'unauthenticated file upload via product field', 'impact' => 'upload', 'score' => 95, 'exploited' => false,
        'signals' => [
            ['uri' => '^/', 'body' => 'name="alg_wc_pif_global_\\d+"[^\\r\\n]{0,300}filename=', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2024-10924', 'type' => 'wp-plugin', 'product' => 'Really Simple Security',
        'slug' => 'really-simple-ssl', 'author' => 'Really Simple Plugins',
        'version' => '9.1.1.1', 'fixed' => '9.1.2',
        'title' => 'two-factor REST authentication bypass', 'impact' => 'auth-bypass', 'score' => 90, 'exploited' => false,
        'signals' => [
            ['uri' => '(?:/wp-json/{1,3}|[?&]rest_route=/{1,3})reallysimplessl/v1/two_fa/skip_onboarding(?:[/?&#]|$)', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2026-18143', 'type' => 'wp-plugin', 'product' => 'Request a Quote for WooCommerce',
        'slug' => 'woocommerce-request-a-quote', 'author' => 'Addify',
        'version' => '2.9.2', 'fixed' => '2.9.3',
        'title' => 'unauthenticated file upload via quote popup', 'impact' => 'upload', 'score' => 95, 'exploited' => false,
        'signals' => [
            ['uri' => '/wp-admin/admin-ajax\\.php', 'body' => '\\bafrfq_submit_quote_via_popup\\b', 'method' => 'POST'],
            ['uri' => '^[^?]*/wp-admin/admin-ajax\\.php\\?(?:[^#]*&)?action=afrfq_submit_quote_via_popup(?:&|$)'],
        ],
    ],
    [
        'cve' => 'CVE-2023-5360', 'type' => 'wp-plugin', 'product' => 'Royal Elementor Addons and Templates',
        'slug' => 'royal-elementor-addons', 'author' => 'WP Royal',
        'version' => '1.3.78', 'fixed' => '1.3.79',
        'title' => 'unauthenticated arbitrary file upload', 'impact' => 'upload', 'score' => 95, 'exploited' => false,
        'signals' => [
            ['uri' => '/wp-admin/admin-ajax\\.php(?:\\?|$)', 'body' => 'action"?[=\\s]+wpr_addons_upload_file(?![\\w-])', 'method' => 'POST'],
            ['uri' => '^[^?]*/wp-admin/admin-ajax\\.php\\?(?:[^#]*&)?action=wpr_addons_upload_file(?:&|$)'],
            ['uri' => '/wp-content/uploads/wpr-addons/forms/[^/?]+\\.ph(?:p\\d?|tml|ar)(?:[/?]|$)'],
        ],
    ],
    [
        'cve' => 'CVE-2025-5947', 'type' => 'wp-plugin', 'product' => 'Service Finder Bookings',
        'slug' => 'sf-booking', 'author' => 'aonetheme',
        'version' => '6.0', 'fixed' => '6.1',
        'title' => 'unauthenticated login as any user via switch cookie', 'impact' => 'auth-bypass', 'score' => 90, 'exploited' => false,
        'signals' => [
            ['uri' => '[?&]switch_back=1(?:&|$)', 'header' => ['Cookie', '\\boriginal_user_id=\\d']],
        ],
    ],
    [
        'cve' => 'CVE-2025-2011', 'type' => 'wp-plugin', 'product' => 'Depicter',
        'slug' => 'depicter', 'author' => 'Averta',
        'version' => '3.6.1', 'fixed' => '3.6.2',
        'title' => 'unauthenticated SQL injection in lead list', 'impact' => 'sqli', 'score' => 85, 'exploited' => false,
        'signals' => [
            ['uri' => '^[^?]*/wp-admin/admin-ajax\\.php\\?(?:[^#]*&)?action=depicter-lead-(?:index|list)(?:&|$)'],
            ['uri' => '/wp-admin/admin-ajax\\.php(?:\\?|$)', 'body' => 'action"?[=\\s]+depicter-lead-(?:index|list)(?![\\w-])', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2014-9734', 'type' => 'wp-plugin', 'product' => 'Slider Revolution',
        'slug' => 'revslider', 'author' => 'ThemePunch',
        'version' => '4.1.4', 'fixed' => '4.2',
        'title' => 'unauthenticated arbitrary file download', 'impact' => 'file-read', 'score' => 80, 'exploited' => false,
        'signals' => [
            ['uri' => '^[^?]*/wp-admin/admin-ajax\\.php\\?(?:[^#]*&)?action=revslider_show_image(?:&|$)', 'method' => 'GET'],
            ['uri' => '/wp-admin/admin-ajax\\.php(?:\\?|$)', 'body' => 'action"?[=\\s]+revslider_show_image(?![\\w-])', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2025-6389', 'type' => 'wp-plugin', 'product' => 'Sneeit Framework',
        'slug' => 'sneeit-framework', 'author' => 'Sneeit',
        'version' => '8.3', 'fixed' => '8.4',
        'title' => 'unauthenticated RCE via articles pagination', 'impact' => 'rce', 'score' => 95, 'exploited' => false,
        'signals' => [
            ['uri' => '/wp-admin/admin-ajax\\.php(?:\\?|$)', 'body' => '(?:(?<![^&])action=|name="action"\\s{1,8})sneeit_articles_pagination(?![\\w-])', 'method' => 'POST'],
            ['uri' => '^[^?]*/wp-admin/admin-ajax\\.php\\?(?:[^#]{0,500}&)?action=sneeit_articles_pagination(?![\\w-])'],
        ],
    ],
    [
        'cve' => 'CVE-2026-106125', 'type' => 'wp-plugin', 'product' => 'Sneeit Framework',
        'slug' => 'sneeit-framework', 'author' => 'Sneeit',
        'version' => '8.7', 'fixed' => '8.8',
        'title' => 'unauthenticated RCE via compact menu callback', 'impact' => 'rce', 'score' => 95, 'exploited' => false,
        'signals' => [
            ['uri' => '/wp-admin/admin-ajax\\.php(?:\\?|$)', 'body' => '(?:(?<![^&])action=|name="action"\\s{1,8})sneeit_compact_menu_mega_content(?![\\w-])', 'method' => 'POST'],
            ['uri' => '^[^?]*/wp-admin/admin-ajax\\.php\\?(?:[^#]{0,500}&)?action=sneeit_compact_menu_mega_content(?![\\w-])'],
        ],
    ],
    [
        'cve' => 'CVE-2026-145179', 'type' => 'wp-plugin', 'product' => 'StoreEngine',
        'slug' => 'storeengine', 'author' => 'Kodezen LLC',
        'version' => '2.7.0', 'fixed' => '2.7.1',
        'title' => 'unauthenticated webhook secret disclosure via REST', 'impact' => 'info-leak', 'score' => 70, 'exploited' => false,
        'signals' => [
            ['uri' => '(?:/wp-json/|[?&]rest_route=/)storeengine/v1/(?:incoming-)?webhook(?:/\\d+)?(?:[/?&]|$)', 'method' => 'GET'],
            ['uri' => '(?:/wp-json/|[?&]rest_route=/)storeengine/v1/incoming/[a-z0-9]+(?:[/?&]|$)', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2026-14894', 'type' => 'wp-plugin', 'product' => 'Super Forms',
        'slug' => 'super-forms', 'author' => 'WebRehab',
        'version' => '6.3.313', 'fixed' => '6.3.314',
        'title' => 'unauthenticated file upload via form submission', 'impact' => 'upload', 'score' => 95, 'exploited' => false,
        'signals' => [
            ['uri' => '/wp-admin/admin-ajax\\.php', 'body' => '\\baction(?:=|"\\s{1,8})super_submit_form\\b', 'method' => 'POST'],
            ['uri' => '/wp-admin/admin-ajax\\.php', 'body' => '\\baction(?:=|"\\s{1,8})super_create_nonce\\b', 'method' => 'POST'],
            ['uri' => '^[^?]*/wp-admin/admin-ajax\\.php\\?(?:[^#]*&)?action=super_(?:submit_form|create_nonce)(?:&|$)'],
        ],
    ],
    [
        'cve' => 'CVE-2026-19632', 'type' => 'wp-plugin', 'product' => 'TranslatePress',
        'slug' => 'translatepress-multilingual', 'author' => 'Cozmoslabs',
        'version' => '3.3.1', 'fixed' => '3.3.2',
        'title' => 'password reset link disclosure', 'impact' => 'privilege-escalation', 'score' => 90, 'exploited' => false,
        'signals' => [
            ['uri' => '/wp-admin/admin-ajax\\.php(?:\\?|$)', 'body' => 'action"?[=\\s]+trp_get_translations_regular(?![\\w-])', 'method' => 'POST'],
            ['uri' => '^[^?]*/wp-admin/admin-ajax\\.php\\?(?:[^#]*&)?action=trp_get_translations_regular(?:&|$)'],
            ['uri' => '/wp-content/plugins/translatepress-multilingual/includes/trp-ajax\\.php(?:[/?]|$)', 'body' => 'action"?[=\\s]+trp_get_translations_regular(?![\\w-])', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2026-19092', 'type' => 'wp-plugin', 'product' => 'Tutor LMS',
        'slug' => 'tutor', 'author' => 'Themeum',
        'version' => '4.0.5', 'fixed' => '4.0.6',
        'title' => 'unauthenticated PHP function call via template variables', 'impact' => 'rce', 'score' => 95, 'exploited' => false,
        'signals' => [
            ['uri' => '^(?=[^#]*[?&]course_filter=)(?=[^#]*[?&](?:template=|data\\[))'],
            ['uri' => '/wp-admin/admin-ajax\\.php', 'body' => '(?s)^(?=.*\\btutor_course_filter_ajax\\b)(?=.*(?:\\btemplate=|\\bdata(?:\\[|%5B)|name="(?:template"|data\\[)))', 'method' => 'POST'],
            ['uri' => '^[^?]*/wp-admin/admin-ajax\\.php(?=\\?[^#]*action=tutor_course_filter_ajax(?:&|$))(?=\\?(?:[^#]*&)?(?:template=|data\\[))'],
        ],
    ],
    [
        'cve' => 'CVE-2023-3460', 'type' => 'wp-plugin', 'product' => 'Ultimate Member',
        'slug' => 'ultimate-member', 'author' => 'Ultimate Member',
        'version' => '2.6.6', 'fixed' => '2.6.7',
        'title' => 'unauthenticated admin registration', 'impact' => 'privilege-escalation', 'score' => 90, 'exploited' => false,
        'signals' => [
            ['uri' => '^/', 'body' => '\\bwp_c[^=&\\[\\s]{5,20}lities\\s*\\[', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2025-2563', 'type' => 'wp-plugin', 'product' => 'User Registration & Membership',
        'slug' => 'user-registration', 'author' => 'WPEverest',
        'version' => '4.1.1', 'fixed' => '4.1.2',
        'title' => 'unauthenticated admin registration via membership', 'impact' => 'privilege-escalation', 'score' => 90, 'exploited' => false,
        'signals' => [
            ['uri' => '/wp-admin/admin-ajax\\.php(?:\\?|$)', 'body' => '^(?=[\\s\\S]*?\\buser_registration_membership_register_member\\b)(?=[\\s\\S]*?\\bmembers_data\\b)[\\s\\S]*?\\brole\\\\?"\\s{0,5}:', 'method' => 'POST'],
            ['uri' => '^[^?]*/wp-admin/admin-ajax\\.php\\?(?:[^#]{0,500}&)?action=user_registration_membership_register_member(?![\\w-])', 'body' => '^(?=[\\s\\S]*?\\bmembers_data\\b)[\\s\\S]*?\\brole\\\\?"\\s{0,5}:', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2026-12227', 'type' => 'wp-plugin', 'product' => 'Visual Composer Website Builder',
        'slug' => 'visualcomposer', 'author' => 'Visual Composer',
        'version' => '45.16.0', 'fixed' => '45.16.1',
        'title' => 'unauthenticated local file inclusion via vcv-template', 'impact' => 'rce', 'score' => 95, 'exploited' => false,
        'signals' => [
            ['uri' => '[?&]vcv-template='],
            ['uri' => '^/', 'body' => '(?:(?<![^&])|name=")vcv-template(?:=|")', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2025-9501', 'type' => 'wp-plugin', 'product' => 'W3 Total Cache',
        'slug' => 'w3-total-cache', 'author' => 'BoldGrid',
        'version' => '2.8.12', 'fixed' => '2.8.13',
        'title' => 'command injection via dynamic tag in comment', 'impact' => 'rce', 'score' => 95, 'exploited' => false,
        'signals' => [
            ['uri' => '/wp-comments-post\\.php(?:\\?|$)', 'body' => '<!--\\s{0,20}m(?:func|clude)\\b', 'method' => 'POST'],
            ['uri' => '(?:/wp-json/{1,3}|[?&]rest_route=/{1,3})wp/v2/comments(?:[/?&#]|$)', 'body' => '<!--\\s{0,20}m(?:func|clude)\\b', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2024-3552', 'type' => 'wp-plugin', 'product' => 'Web Directory Free',
        'slug' => 'web-directory-free', 'author' => 'Shamalli',
        'version' => '1.6.9', 'fixed' => '1.7.0',
        'title' => 'unauthenticated SQL injection in map marker lookup', 'impact' => 'sqli', 'score' => 85, 'exploited' => false,
        'signals' => [
            ['uri' => '/wp-admin/admin-ajax\\.php(?:\\?|$)', 'body' => '^(?=[\\s\\S]*?\\bw2dc_get_map_marker_info\\b)[\\s\\S]*?locations_ids\\[[^\\]]{0,20}\\]=\\d{0,12}[^\\d&\\r\\n]', 'method' => 'POST'],
            ['uri' => '^[^?]*/wp-admin/admin-ajax\\.php\\?(?:[^#]{0,500}&)?action=w2dc_get_map_marker_info(?![\\w-])', 'body' => 'locations_ids\\[[^\\]]{0,20}\\]=\\d{0,12}[^\\d&\\r\\n]', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2025-6440', 'type' => 'wp-plugin', 'product' => 'WooCommerce Designer Pro',
        'slug' => 'wc-designer-pro', 'author' => 'JMA Plugins',
        'version' => '1.9.26', 'fixed' => '',
        'title' => 'unauthenticated file upload via canvas save', 'impact' => 'upload', 'score' => 95, 'exploited' => false,
        'signals' => [
            ['uri' => '/wp-admin/admin-ajax\\.php(?:\\?|$)', 'body' => '(?:(?<![^&])action=|name="action"\\s{1,8})wcdp_save_canvas_design_ajax(?![\\w-])', 'method' => 'POST'],
            ['uri' => '^[^?]*/wp-admin/admin-ajax\\.php\\?(?:[^#]{0,500}&)?action=wcdp_save_canvas_design_ajax(?![\\w-])', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2023-28121', 'type' => 'wp-plugin', 'product' => 'WooPayments',
        'slug' => 'woocommerce-payments', 'author' => 'Automattic',
        'version' => '5.6.1', 'fixed' => '5.6.2',
        'title' => 'authentication bypass via request header', 'impact' => 'auth-bypass', 'score' => 90, 'exploited' => false,
        'signals' => [
            ['uri' => '^/', 'header' => ['X-WCPAY-PLATFORM-CHECKOUT-USER', '^\\s*\\d+\\s*$']],
        ],
    ],
    [
        'cve' => 'CVE-2026-123751', 'type' => 'wp-plugin', 'product' => 'WP Duplicate (Local Sync)',
        'slug' => 'local-sync', 'author' => '',
        'version' => '1.1.11', 'fixed' => '',
        'title' => 'unauthenticated file upload via auth bypass', 'impact' => 'upload', 'score' => 95, 'exploited' => false,
        'signals' => [
            ['uri' => '^/', 'body' => '(?:\\bprod_key_random_id\\b|cHJvZF9rZXlfcmFuZG9tX2lk|Byb2Rfa2V5X3JhbmRvbV9pZ|wcm9kX2tleV9yYW5kb21faW)', 'method' => 'POST'],
            ['uri' => '/wp-content/uploads/local_sync/backups/[^?]*\\.(?:php\\d?|phtml|phar)(?:[/?]|$)'],
        ],
    ],
    [
        'cve' => 'CVE-2023-6063', 'type' => 'wp-plugin', 'product' => 'WP Fastest Cache',
        'slug' => 'wp-fastest-cache', 'author' => 'Emre Vona',
        'version' => '1.2.1', 'fixed' => '1.2.2',
        'title' => 'unauthenticated SQL injection via cookie', 'impact' => 'sqli', 'score' => 85, 'exploited' => false,
        'signals' => [
            ['uri' => '^/', 'header' => ['Cookie', 'wordpress_logged_in[^=;]*=[^;|]*(?:["\'()]|%2[2789])']],
        ],
    ],
    [
        'cve' => 'CVE-2026-118423', 'type' => 'wp-plugin', 'product' => 'WP Libre Form',
        'slug' => 'wp-libre-form', 'author' => 'Viljami Kuosmanen',
        'version' => '1.5.0.1', 'fixed' => '',
        'title' => 'unauthenticated file upload via form submission', 'impact' => 'upload', 'score' => 95, 'exploited' => false,
        'signals' => [
            ['uri' => '/wp-admin/admin-ajax\\.php', 'body' => '\\baction(?:=|"\\s{1,8})wplf_submit\\b', 'method' => 'POST'],
            ['uri' => '^[^?]*/wp-admin/admin-ajax\\.php\\?(?:[^#]*&)?action=wplf_submit(?:&|$)'],
            ['uri' => '(?:/wp-json/|[?&]rest_route=/?)wplf/v1/submit(?:[/?&#]|$)', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2026-8732', 'type' => 'wp-plugin', 'product' => 'WP Maps Pro',
        'slug' => 'wp-google-map-gold', 'author' => 'flippercode',
        'version' => '6.1.0', 'fixed' => '6.1.1',
        'title' => 'unauthenticated administrator account creation', 'impact' => 'privilege-escalation', 'score' => 90, 'exploited' => false,
        'signals' => [
            ['uri' => '/wp-admin/admin-ajax\\.php', 'body' => '\\baction(?:=|"\\s{1,8})wpgmp_temp_access_ajax\\b', 'method' => 'POST'],
            ['uri' => '^[^?]*/wp-admin/admin-ajax\\.php\\?(?:[^#]*&)?action=wpgmp_temp_access_ajax(?:&|$)'],
        ],
    ],
    [
        'cve' => 'CVE-2024-50498', 'type' => 'wp-plugin', 'product' => 'WP Query Console',
        'slug' => 'wp-query-console', 'author' => 'LUBUS',
        'version' => '1.0', 'fixed' => '',
        'title' => 'unauthenticated code execution via query REST route', 'impact' => 'rce', 'score' => 95, 'exploited' => false,
        'signals' => [
            ['uri' => '(?:/wp-json/|[?&]rest_route=/?)wqc/v1/query(?:[/?&#]|$)'],
        ],
    ],
    [
        'cve' => 'CVE-2026-1357', 'type' => 'wp-plugin', 'product' => 'WPvivid Backup',
        'slug' => 'wpvivid-backuprestore', 'author' => 'WPvivid Team',
        'version' => '0.9.123', 'fixed' => '0.9.124',
        'title' => 'unauthenticated arbitrary file upload', 'impact' => 'upload', 'score' => 95, 'exploited' => false,
        'signals' => [
            ['uri' => '^/', 'body' => 'wpvivid_action"?[=\\s]+send_to_site(?:_connect|_finish|_file_status)?(?![\\w-])', 'method' => 'POST'],
            ['uri' => '[?&]wpvivid_action=send_to_site'],
        ],
    ],

    // WordPress themes
    [
        'cve' => 'CVE-2025-5394', 'type' => 'wp-theme', 'product' => 'Alone',
        'slug' => 'alone', 'author' => 'Bearsthemes',
        'version' => '7.8.3', 'fixed' => '7.8.5',
        'title' => 'unauthenticated remote plugin installation', 'impact' => 'upload', 'score' => 95, 'exploited' => false,
        'signals' => [
            ['uri' => '^[^?]*/wp-admin/admin-ajax\\.php\\?(?:[^#]{0,500}&)?action=(?:alone|beplus)_import_pack_install_plugin(?![\\w-])'],
            ['uri' => '/wp-admin/admin-ajax\\.php(?:\\?|$)', 'body' => '(?:(?<![^&])action=|name="action"\\s{1,8})(?:alone|beplus)_import_pack_install_plugin(?![\\w-])', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2024-25600', 'type' => 'wp-theme', 'product' => 'Bricks Builder',
        'slug' => 'bricks', 'author' => 'Bricks',
        'version' => '1.9.6', 'fixed' => '1.9.6.1',
        'title' => 'unauthenticated code execution via render_element', 'impact' => 'rce', 'score' => 95, 'exploited' => false,
        'signals' => [
            ['uri' => '(?:/wp-json/|[?&]rest_route=/?)bricks/v1/render_element(?:[/?&#]|$)', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2025-4322', 'type' => 'wp-theme', 'product' => 'Motors',
        'slug' => 'motors', 'author' => 'StylemixThemes',
        'version' => '5.6.67', 'fixed' => '5.6.68',
        'title' => 'unauthenticated password change for any user', 'impact' => 'privilege-escalation', 'score' => 90, 'exploited' => false,
        'signals' => [
            ['uri' => '^(?=[^#]*[?&]user_id=\\d)[^#]*[?&]hash_check='],
            ['uri' => '[?&]hash_check=', 'body' => '\\bstm_new_password(?:=|"\\s)', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2024-10470', 'type' => 'wp-theme', 'product' => 'WPLMS',
        'slug' => 'wplms', 'author' => 'VibeThemes',
        'version' => '4.962', 'fixed' => '4.963',
        'title' => 'unauthenticated file read and deletion in setup export', 'impact' => 'file-delete', 'score' => 85, 'exploited' => false,
        'signals' => [
            ['uri' => '/wp-content/themes/wplms/setup/installer/envato-setup-export\\.php(?:[?/#]|$)'],
            ['uri' => '/wp-content/themes/[^/?#]{1,80}/setup/installer/envato-setup-export\\.php(?:[?/#]|$)', 'body' => '(?:(?<![^&])|name=")(?:download_export_zip|zip_file)(?:=|")', 'method' => 'POST'],
        ],
    ],

    // Drupal
    [
        'cve' => 'CVE-2026-132165', 'type' => 'drupal', 'product' => 'Drupal core',
        'slug' => '', 'author' => 'Drupal',
        'version' => '11.4.12', 'fixed' => '11.4.13',
        'title' => 'unauthenticated reinstall through the web installer', 'impact' => 'rce', 'score' => 95, 'exploited' => true,
        'signals' => [
            ['uri' => '^(?!/wp-admin/)(?:/[^/?]+)?/core/install\\.php(?:[/?]|$)'],
            ['uri' => '(?<![^/])(?:core/)?install\\.php(?:/[^?]*)?\\?(?:[^#]*&)?(?:langcode|profile)='],
        ],
    ],
    [
        'cve' => 'CVE-2018-7600', 'type' => 'drupal', 'product' => 'Drupal core',
        'slug' => '', 'author' => 'Drupal',
        'version' => '8.5.0', 'fixed' => '8.5.1',
        'title' => 'Drupalgeddon2 Form API render array injection', 'impact' => 'rce', 'score' => 95, 'exploited' => true,
        'signals' => [
            ['uri' => '[?&]element_parents=[^&]{0,500}(?:#|%23)'],
            ['uri' => '[?&](?:name|mail|q)\\[[^\\]]*#(?:post_render|lazy_builder|pre_render|access_callback|markup|type)\\]'],
            ['uri' => '(?:/user/(?:register|password)|[?&]q=/?user/(?:register|password))', 'body' => '(?<![^&])(?:name|mail|timezone)(?:\\[[^=&#]*)?\\[#', 'method' => 'POST'],
        ],
    ],

    // Joomla
    [
        'cve' => 'CVE-2026-56291', 'type' => 'joomla', 'product' => 'Balbooa Forms',
        'slug' => '', 'author' => 'Balbooa',
        'version' => '2.4.0', 'fixed' => '2.4.1',
        'title' => 'unauthenticated file upload', 'impact' => 'upload', 'score' => 95, 'exploited' => true,
        'signals' => [
            ['uri' => '[?&]option=com_baforms(?:&[^#]*)?&task=form\\.uploadAttachmentFile(?:&|$)|[?&]task=form\\.uploadAttachmentFile(?:&[^#]*)?&option=com_baforms(?:&|$)'],
            ['uri' => '(?:^/(?:index\\.php)?(?:\\?|$)|/index\\.php(?:\\?|$)|option=com_baforms)', 'body' => '(?<![^&\\s"])task(?:=|"\\s+)form\\.uploadAttachmentFile', 'method' => 'POST'],
            ['uri' => '/images/baforms/uploads/[^?]*\\.ph(?:p[0-9]?|tml|ar)(?:[/?]|$)'],
        ],
    ],
    [
        'cve' => 'CVE-2023-23752', 'type' => 'joomla', 'product' => 'Joomla! core',
        'slug' => '', 'author' => 'Joomla! Project',
        'version' => '4.2.7', 'fixed' => '4.2.8',
        'title' => 'unauthenticated web service configuration disclosure', 'impact' => 'info-leak', 'score' => 70, 'exploited' => true,
        'signals' => [
            ['uri' => '^[^?]*/api/(?:index\\.php/)?v1/(?:config/application|users)(?:/\\d+)?/?\\?(?:[^#]*&)?public='],
            ['uri' => '/api/index\\.php/v1/config/application(?:[/?]|$)'],
        ],
    ],

    // Other web applications and appliances
    [
        'cve' => 'CVE-2024-34102', 'type' => 'app', 'product' => 'Magento',
        'slug' => '', 'author' => 'Adobe',
        'version' => '2.4.7', 'fixed' => '2.4.7-p1',
        'title' => 'CosmicSting unauthenticated XML external entity', 'impact' => 'file-read', 'score' => 80, 'exploited' => true,
        'signals' => [
            ['uri' => '/rest/(?:[a-z0-9_]+/)?V1/guest-carts/[^/?]+/estimate-shipping-methods(?:[/?]|$)', 'body' => '"sourceData"\\s*:', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2025-54236', 'type' => 'app', 'product' => 'Magento',
        'slug' => '', 'author' => 'Adobe',
        'version' => '2.4.8-p2', 'fixed' => '2.4.8-p3',
        'title' => 'SessionReaper nested deserialization', 'impact' => 'rce', 'score' => 95, 'exploited' => true,
        'signals' => [
            ['uri' => '/customer/address_file/upload/?(?:\\?|$)', 'method' => 'POST'],
            ['uri' => '/rest/(?:[a-z0-9_]+/)?V1/guest-carts/[^/?]+/order(?:[/?]|$)', 'body' => '"(?:sessionConfig|savePath)"\\s*:'],
        ],
    ],
    [
        'cve' => 'CVE-2026-75650', 'type' => 'app', 'product' => 'Magento',
        'slug' => '', 'author' => 'Adobe',
        'version' => '2.4.9', 'fixed' => 'hotfix VULN-39341 (APSB26-146)',
        'title' => 'StyleSmuggler template injection', 'impact' => 'rce', 'score' => 95, 'exploited' => true,
        'signals' => [
            ['uri' => '^[^?]*/graphql/?\\?(?:(?:[^#]*&)?(?:styles\\[|kwc=)|[^#]*template_styles)'],
            ['uri' => '/graphql/?(?:\\?|$)', 'body' => '^(?=[\\s\\S]*?(?<![^&"])styles(?:\\[|"\\s*:))[\\s\\S]*?(?:generatorClass|with_resolved)|template_styles', 'method' => 'POST'],
            ['uri' => '^[^?]*/paypal/transparent/response/?\\?(?:[^#]*<\\?|(?:[^#]*&)?kwc=)', 'method' => 'POST'],
            ['uri' => '/graphql/?(?:\\?|$)', 'method' => 'POST', 'header' => ['Store', '<\\?']],
        ],
    ],
    [
        'cve' => 'CVE-2024-45195', 'type' => 'app', 'product' => 'Apache OFBiz',
        'slug' => '', 'author' => 'Apache Software Foundation',
        'version' => '18.12.15', 'fixed' => '18.12.16',
        'title' => 'forced browsing to protected views, RCE', 'impact' => 'rce', 'score' => 95, 'exploited' => true,
        'signals' => [
            ['uri' => '/webtools/control/forgotPassword/(?:viewdatafile|xmldsdump)'],
        ],
    ],
    [
        'cve' => 'CVE-2025-24813', 'type' => 'app', 'product' => 'Apache Tomcat',
        'slug' => '', 'author' => 'Apache Software Foundation',
        'version' => '11.0.2', 'fixed' => '11.0.3',
        'title' => 'partial PUT session file deserialization', 'impact' => 'rce', 'score' => 95, 'exploited' => true,
        'signals' => [
            ['uri' => '^[^?]*\\.session(?:\\?|$)', 'method' => 'PUT'],
            ['uri' => '^/[^/?]+/session(?:\\?|$)', 'method' => 'PUT', 'header' => ['Content-Range', '^\\s*bytes\\s']],
            ['uri' => '^/', 'method' => 'GET', 'header' => ['Cookie', '(?:^|;\\s*)JSESSIONID=\\.']],
        ],
    ],
    [
        'cve' => 'CVE-2025-5777', 'type' => 'app', 'product' => 'Citrix NetScaler ADC and Gateway',
        'slug' => '', 'author' => 'Citrix / Cloud Software Group',
        'version' => '14.1-43.50', 'fixed' => '14.1-43.56',
        'title' => 'CitrixBleed 2 memory overread in login handling', 'impact' => 'info-leak', 'score' => 70, 'exploited' => true,
        'signals' => [
            ['uri' => '/p/u/doAuthentication\\.do', 'body' => '(?<![^&])login\\s*(?:&|$)', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2024-1709', 'type' => 'app', 'product' => 'ConnectWise ScreenConnect',
        'slug' => '', 'author' => 'ConnectWise',
        'version' => '23.9.7', 'fixed' => '23.9.8',
        'title' => 'setup wizard authentication bypass', 'impact' => 'auth-bypass', 'score' => 90, 'exploited' => true,
        'signals' => [
            ['uri' => '/SetupWizard\\.aspx/'],
        ],
    ],
    [
        'cve' => 'CVE-2025-48703', 'type' => 'app', 'product' => 'Control Web Panel (CWP)',
        'slug' => '', 'author' => 'CWP',
        'version' => '0.9.8.1204', 'fixed' => '0.9.8.1205',
        'title' => 'file manager command injection', 'impact' => 'rce', 'score' => 95, 'exploited' => true,
        'signals' => [
            ['uri' => '^[^?]*/index\\.php\\?(?=(?:[^#]*&)?module=filemanager(?:&|$))(?=(?:[^#]*&)?acc=changePerm(?:&|$))'],
        ],
    ],
    [
        'cve' => 'CVE-2026-41940', 'type' => 'app', 'product' => 'cPanel & WHM',
        'slug' => '', 'author' => 'WebPros',
        'version' => '11.136.0.4', 'fixed' => '11.136.0.5',
        'title' => 'login flow authentication bypass', 'impact' => 'auth-bypass', 'score' => 90, 'exploited' => true,
        'signals' => [
            ['uri' => '^/(?:login/?)?(?:\\?|$)', 'header' => ['Cookie', '(?:^|;\\s*)whostmgrsession=(?![^;]*(?:,|%2C)[0-9a-f]{8,})[^;]+']],
            ['uri' => '^/cpsess\\d{10}/(?:scripts2|json-api|execute|acctxfer[a-z_]*)/'],
        ],
    ],
    [
        'cve' => 'CVE-2025-32432', 'type' => 'app', 'product' => 'Craft CMS',
        'slug' => '', 'author' => 'Pixel & Tonic',
        'version' => '5.6.16', 'fixed' => '5.6.17',
        'title' => 'unauthenticated object creation via image transform', 'impact' => 'rce', 'score' => 95, 'exploited' => true,
        'signals' => [
            ['uri' => '(?:/|[?&](?:p|action)=(?:[^&]*/)?)(?:actions/)?assets/generate-transform(?:[/?&]|$)', 'body' => '__class', 'method' => 'POST'],
            ['uri' => '(?:/|[?&](?:p|action)=(?:[^&]*/)?)(?:actions/)?assets/generate-transform(?:[/?&]|$)', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2025-31161', 'type' => 'app', 'product' => 'CrushFTP',
        'slug' => '', 'author' => 'CrushFTP',
        'version' => '11.3.0', 'fixed' => '11.3.1',
        'title' => 'auth bypass via truncated S3 authorization header', 'impact' => 'auth-bypass', 'score' => 90, 'exploited' => true,
        'signals' => [
            ['uri' => '/WebInterface/', 'header' => ['Authorization', '^AWS4-HMAC-SHA256\\s+Credential=[^/,\\s]+/?\\s*(?:,|$)']],
        ],
    ],
    [
        'cve' => 'CVE-2024-55591', 'type' => 'app', 'product' => 'FortiOS and FortiProxy',
        'slug' => '', 'author' => 'Fortinet',
        'version' => '7.0.16', 'fixed' => '7.0.17',
        'title' => 'websocket auth bypass to super-admin', 'impact' => 'auth-bypass', 'score' => 90, 'exploited' => true,
        'signals' => [
            ['uri' => '^[^?]*/ws/(?:cli|events)[^?]*\\?(?:[^#]*&)?local_access_token='],
        ],
    ],
    [
        'cve' => 'CVE-2025-64446', 'type' => 'app', 'product' => 'FortiWeb',
        'slug' => '', 'author' => 'Fortinet',
        'version' => '8.0.1', 'fixed' => '8.0.2',
        'title' => 'path traversal to admin CGI, rogue admin creation', 'impact' => 'auth-bypass', 'score' => 90, 'exploited' => true,
        'signals' => [
            ['uri' => '/api/v2\\.0/[^#]{0,300}\\.\\./cgi-bin/fwbcgi'],
            ['uri' => '/cgi-bin/fwbcgi', 'header' => ['CGIINFO', '\\S']],
        ],
    ],
    [
        'cve' => 'CVE-2025-25257', 'type' => 'app', 'product' => 'FortiWeb',
        'slug' => '', 'author' => 'Fortinet',
        'version' => '7.6.3', 'fixed' => '7.6.4',
        'title' => 'Fabric Connector SQL injection via bearer token', 'impact' => 'sqli', 'score' => 85, 'exploited' => true,
        'signals' => [
            ['uri' => '/api/fabric/device/status', 'header' => ['Authorization', '^Bearer\\s[^\\r\\n]*(?:\'|/\\*)']],
        ],
    ],
    [
        'cve' => 'CVE-2025-57819', 'type' => 'app', 'product' => 'FreePBX Endpoint Manager module',
        'slug' => '', 'author' => 'Sangoma / FreePBX',
        'version' => '17.0.2', 'fixed' => '17.0.3',
        'title' => 'endpoint module auth bypass and SQL injection', 'impact' => 'sqli', 'score' => 85, 'exploited' => true,
        'signals' => [
            ['uri' => '^[^?]*/admin/ajax\\.php\\?[^#]*module=FreePBX\\\\+modules\\\\+endpoint'],
            ['uri' => '/admin/ajax\\.php', 'body' => '(?<![^&])module=FreePBX\\\\+modules\\\\+endpoint', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2024-36401', 'type' => 'app', 'product' => 'GeoServer',
        'slug' => '', 'author' => 'GeoServer / OSGeo',
        'version' => '2.25.1', 'fixed' => '2.25.2',
        'title' => 'unauthenticated RCE via OGC property name evaluation', 'impact' => 'rce', 'score' => 95, 'exploited' => true,
        'signals' => [
            ['uri' => '^[^?]*/(?:ows|wfs|wms|wps)/?\\?[^#]*\\(\\s*java\\.lang\\.'],
            ['uri' => '/(?:ows|wfs|wms|wps)(?:[/?]|$)', 'body' => '(?:valueReference\\s*(?:=\\s*["\']|>)|PropertyName>)[^<>]{0,500}\\(\\s*java\\.lang\\.', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2021-43798', 'type' => 'app', 'product' => 'Grafana',
        'slug' => '', 'author' => 'Grafana Labs',
        'version' => '8.3.0', 'fixed' => '8.3.1',
        'title' => 'directory traversal in plugin asset path', 'impact' => 'file-read', 'score' => 80, 'exploited' => true,
        'signals' => [
            ['uri' => '/public/plugins/[^/?]+/[^?]*\\.\\.[/\\\\]'],
        ],
    ],
    [
        'cve' => 'CVE-2017-7921', 'type' => 'app', 'product' => 'Hikvision IP cameras',
        'slug' => '', 'author' => 'Hikvision',
        'version' => 'V5.4.0 build 160530', 'fixed' => 'V5.4.5 build 170123',
        'title' => 'improper authentication via auth parameter', 'impact' => 'auth-bypass', 'score' => 90, 'exploited' => true,
        'signals' => [
            ['uri' => '^[^?]*/(?:Security/users(?:/[0-9]+)?|onvif-http/snapshot|System/(?:configurationFile|deviceInfo)|Streaming/channels/[0-9]+/picture/?)\\?(?:[^#]*&)?auth=[A-Za-z0-9+/]'],
        ],
    ],
    [
        'cve' => 'CVE-2025-0282', 'type' => 'app', 'product' => 'Ivanti Connect Secure',
        'slug' => '', 'author' => 'Ivanti',
        'version' => '22.7R2.4', 'fixed' => '22.7R2.5',
        'title' => 'unauthenticated stack buffer overflow', 'impact' => 'rce', 'score' => 95, 'exploited' => true,
        'signals' => [
            ['uri' => '/dana-cached/hc/hc_launcher\\.[0-9.]+jar'],
        ],
    ],
    [
        'cve' => 'CVE-2025-4427', 'type' => 'app', 'product' => 'Ivanti Endpoint Manager Mobile (EPMM)',
        'slug' => '', 'author' => 'Ivanti',
        'version' => '12.5.0.0', 'fixed' => '12.5.0.1',
        'title' => 'API auth bypass, chained to code execution', 'impact' => 'auth-bypass', 'score' => 90, 'exploited' => true,
        'signals' => [
            ['uri' => '^[^?]*/mifs/rs/api/v2/featureusage(?:_history)?\\?(?:[^#]*&)?format=(?!(?:csv|json)(?:&|$))[^&]'],
        ],
    ],
    [
        'cve' => 'CVE-2026-1281', 'type' => 'app', 'product' => 'Ivanti Endpoint Manager Mobile (EPMM)',
        'slug' => '', 'author' => 'Ivanti',
        'version' => '12.7.0.0', 'fixed' => '12.8.0.0',
        'title' => 'unauthenticated code injection in app distribution', 'impact' => 'rce', 'score' => 95, 'exploited' => true,
        'signals' => [
            ['uri' => '/mifs/c/appstore/fob/'],
            ['uri' => '/mifs/c/aftstore/fob/'],
        ],
    ],
    [
        'cve' => 'CVE-2024-27199', 'type' => 'app', 'product' => 'JetBrains TeamCity',
        'slug' => '', 'author' => 'JetBrains',
        'version' => '2023.11.3', 'fixed' => '2023.11.4',
        'title' => 'path traversal to limited admin actions', 'impact' => 'auth-bypass', 'score' => 90, 'exploited' => true,
        'signals' => [
            ['uri' => '/(?:res|update|\\.well-known/acme-challenge)/[^?]{0,300}\\.\\./(?:admin/diagnostic\\.jsp|app/(?:https/settings/|availableRunners|pipeline|oauth/space/))'],
        ],
    ],
    [
        'cve' => 'CVE-2025-3248', 'type' => 'app', 'product' => 'Langflow',
        'slug' => '', 'author' => 'Langflow',
        'version' => '1.2.0', 'fixed' => '1.3.0',
        'title' => 'unauthenticated code validation endpoint', 'impact' => 'rce', 'score' => 95, 'exploited' => true,
        'signals' => [
            ['uri' => '/api/v1/validate/code/?(?:\\?|$)', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2026-33017', 'type' => 'app', 'product' => 'Langflow',
        'slug' => '', 'author' => 'Langflow',
        'version' => '1.8.4', 'fixed' => '1.9.0',
        'title' => 'unauthenticated public flow build', 'impact' => 'rce', 'score' => 95, 'exploited' => true,
        'signals' => [
            ['uri' => '/api/v1/build_public_tmp/[^/?]+/flow(?:[/?]|$)', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2021-3129', 'type' => 'app', 'product' => 'Laravel Ignition',
        'slug' => '', 'author' => 'Facade',
        'version' => '2.5.1', 'fixed' => '2.5.2',
        'title' => 'debug page solution endpoint code execution', 'impact' => 'rce', 'score' => 95, 'exploited' => true,
        'signals' => [
            ['uri' => '/_ignition/execute-solution/?(?:\\?|$)'],
        ],
    ],
    [
        'cve' => 'CVE-2025-54068', 'type' => 'app', 'product' => 'Laravel Livewire',
        'slug' => '', 'author' => 'Livewire',
        'version' => '3.6.3', 'fixed' => '3.6.4',
        'title' => 'component property hydration code injection', 'impact' => 'rce', 'score' => 95, 'exploited' => true,
        'signals' => [
            ['uri' => '^(?:/[^?]*)?/livewire/update(?:\\?|$)', 'body' => '^(?=[\\s\\S]*?"snapshot"\\s*:)[\\s\\S]*?"updates"\\s*:', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2026-40217', 'type' => 'app', 'product' => 'LiteLLM',
        'slug' => '', 'author' => 'BerriAI',
        'version' => '1.83.9', 'fixed' => '1.83.10',
        'title' => 'custom code guardrail sandbox escape', 'impact' => 'rce', 'score' => 75, 'exploited' => true,
        'signals' => [
            ['uri' => '/guardrails/test_custom_code/?(?:\\?|$)', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2026-72898', 'type' => 'app', 'product' => 'Metabase',
        'slug' => '', 'author' => 'Metabase',
        'version' => '0.63.3', 'fixed' => '0.63.5',
        'title' => 'unauthenticated SQL injection in password reset', 'impact' => 'sqli', 'score' => 85, 'exploited' => true,
        'signals' => [
            ['uri' => '/api/session/reset_password/?(?:\\?|$)', 'body' => '"user-id"\\s*:', 'method' => 'POST'],
            ['uri' => '/api/session/reset_password/?(?:\\?|$)', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2025-53770', 'type' => 'app', 'product' => 'Microsoft SharePoint Server',
        'slug' => '', 'author' => 'Microsoft',
        'version' => '16.0.10417.20027', 'fixed' => '16.0.10417.20037',
        'title' => 'ToolShell unauthenticated deserialization', 'impact' => 'rce', 'score' => 95, 'exploited' => true,
        'signals' => [
            ['uri' => '^[^?]*/_layouts/(?:1[456]/)?ToolPane\\.aspx(?:/[^?]*)?\\?(?:[^#]*&)?DisplayMode=Edit', 'method' => 'POST', 'header' => ['Referer', '/_layouts/(?:1[456]/)?SignOut\\.aspx']],
            ['uri' => '^[^?]*/_layouts/(?:1[456]/)?ToolPane\\.aspx(?:/[^?]*)?\\?(?:[^#]*&)?DisplayMode=Edit'],
            ['uri' => '/_layouts/(?:1[456]/)?spinstall[0-9]?\\.aspx(?:\\?|$)'],
        ],
    ],
    [
        'cve' => 'CVE-2025-29927', 'type' => 'app', 'product' => 'Next.js',
        'slug' => '', 'author' => 'Vercel',
        'version' => '15.2.2', 'fixed' => '15.2.3',
        'title' => 'middleware authorization bypass by internal header', 'impact' => 'auth-bypass', 'score' => 90, 'exploited' => true,
        'signals' => [
            ['uri' => '^/', 'header' => ['x-middleware-subrequest', '(?<![^:])(?:src/|pages/)?_?middleware(?::|$)|^pages/[a-z0-9_/\\[\\]-]*_middleware$']],
        ],
    ],
    [
        'cve' => 'CVE-2025-61882', 'type' => 'app', 'product' => 'Oracle E-Business Suite',
        'slug' => '', 'author' => 'Oracle',
        'version' => '12.2.14', 'fixed' => 'Oracle Security Alert patch, October 2025',
        'title' => 'unauthenticated RCE in Concurrent Processing', 'impact' => 'rce', 'score' => 95, 'exploited' => true,
        'signals' => [
            ['uri' => '/OA_HTML/SyncServlet', 'method' => 'POST'],
            ['uri' => '^[^?]*/OA_HTML/OA\\.jsp\\?[^#]*TemplatePreviewPG[^#]*TemplateCode=(?:TMP|DEF)[0-9a-f]{16}'],
            ['uri' => '/OA_HTML/configurator/UiServlet'],
        ],
    ],
    [
        'cve' => 'CVE-2024-3400', 'type' => 'app', 'product' => 'PAN-OS GlobalProtect',
        'slug' => '', 'author' => 'Palo Alto Networks',
        'version' => '11.1.2', 'fixed' => '11.1.2-h3',
        'title' => 'GlobalProtect file creation and command injection', 'impact' => 'rce', 'score' => 95, 'exploited' => true,
        'signals' => [
            ['uri' => '^/(?:ssl-vpn|global-protect)/', 'header' => ['Cookie', 'SESSID=[^;]*(?:\\.\\.|%2e%2e|/opt/panlogs/)']],
        ],
    ],
    [
        'cve' => 'CVE-2025-0108', 'type' => 'app', 'product' => 'PAN-OS management interface',
        'slug' => '', 'author' => 'Palo Alto Networks',
        'version' => '11.2.4', 'fixed' => '11.2.4-h4',
        'title' => 'management interface auth bypass via path confusion', 'impact' => 'auth-bypass', 'score' => 90, 'exploited' => true,
        'signals' => [
            ['uri' => '^/unauth/(?:%2e|\\.){2}(?:%2f|/)php/'],
            ['uri' => '/php/[^?]{0,300}\\.php/PAN_help/'],
        ],
    ],
    [
        'cve' => 'CVE-2024-0012', 'type' => 'app', 'product' => 'PAN-OS management interface',
        'slug' => '', 'author' => 'Palo Alto Networks',
        'version' => '11.2.4', 'fixed' => '11.2.4-h1',
        'title' => 'management interface auth bypass via request header', 'impact' => 'auth-bypass', 'score' => 90, 'exploited' => true,
        'signals' => [
            ['uri' => '^/', 'header' => ['X-PAN-AUTHCHECK', '^\\s*off\\s*$']],
            ['uri' => '^/php/[^?]*\\.php/[^?]*\\.js\\.map'],
        ],
    ],
    [
        'cve' => 'CVE-2024-4577', 'type' => 'app', 'product' => 'PHP (CGI mode on Windows)',
        'slug' => '', 'author' => 'PHP Group',
        'version' => '8.3.7', 'fixed' => '8.3.8',
        'title' => 'PHP-CGI argument injection', 'impact' => 'rce', 'score' => 95, 'exploited' => true,
        'signals' => [
            ['uri' => '^[^?]*\\?(?:[^#]*[\\s+&])?(?:\\xAD|\\xC2\\xAD|%AD|-)d[\\s+]+(?:allow_url_include|auto_prepend_file|cgi\\.force_redirect|disable_functions|open_basedir)'],
        ],
    ],
    [
        'cve' => 'CVE-2025-55182', 'type' => 'app', 'product' => 'React Server Components / Next.js',
        'slug' => '', 'author' => 'Meta / Vercel',
        'version' => '16.0.6', 'fixed' => '16.0.7',
        'title' => 'React2Shell server function deserialization', 'impact' => 'rce', 'score' => 95, 'exploited' => true,
        'signals' => [
            ['uri' => '^/', 'body' => '__proto__|"constructor|constructor:constructor|"_response"\\s*:', 'method' => 'POST', 'header' => ['Next-Action', '.']],
            ['uri' => '^/', 'body' => '__proto__|"constructor|constructor:constructor|"_response"\\s*:', 'method' => 'POST', 'header' => ['rsc-action-id', '.']],
        ],
    ],
    [
        'cve' => 'CVE-2025-49113', 'type' => 'app', 'product' => 'Roundcube Webmail',
        'slug' => '', 'author' => 'Roundcube',
        'version' => '1.6.10', 'fixed' => '1.6.11',
        'title' => 'authenticated object deserialization in settings upload', 'impact' => 'object-injection', 'score' => 70, 'exploited' => true,
        'signals' => [
            ['uri' => '^[^?]*\\?(?=[^#]*_task=settings)(?=[^#]*_action=upload(?:&|$))(?=[^#]*_from=[^&]*[^a-z0-9_&.-])', 'method' => 'POST'],
        ],
    ],
    [
        'cve' => 'CVE-2025-31324', 'type' => 'app', 'product' => 'SAP NetWeaver Visual Composer',
        'slug' => '', 'author' => 'SAP',
        'version' => 'VCFRAMEWORK 7.50', 'fixed' => 'SAP Security Note 3594142',
        'title' => 'unauthenticated upload via metadata uploader', 'impact' => 'upload', 'score' => 95, 'exploited' => true,
        'signals' => [
            ['uri' => '/developmentserver/metadatauploader'],
        ],
    ],
    [
        'cve' => 'CVE-2024-4879', 'type' => 'app', 'product' => 'ServiceNow Now Platform',
        'slug' => '', 'author' => 'ServiceNow',
        'version' => 'Washington DC Patch 3', 'fixed' => 'Washington DC Patch 4',
        'title' => 'unauthenticated Jelly template injection', 'impact' => 'rce', 'score' => 95, 'exploited' => true,
        'signals' => [
            ['uri' => '^[^?]*/login\\.do\\?[^#]*jvar_page_title=.*(?:j:jelly|g:evaluate)'],
        ],
    ],
    [
        'cve' => 'CVE-2025-24893', 'type' => 'app', 'product' => 'XWiki Platform',
        'slug' => '', 'author' => 'XWiki',
        'version' => '16.4.0', 'fixed' => '16.4.1',
        'title' => 'guest code execution through SolrSearch', 'impact' => 'rce', 'score' => 95, 'exploited' => true,
        'signals' => [
            ['uri' => '^[^?]*/bin/(?:get|view)/Main/SolrSearch\\?[^#]*text=[^&]*\\{\\{/?(?:async|groovy|velocity|python)'],
            ['uri' => '^[^?]*/bin/(?:get|view)/Main/SolrSearchMacros\\?(?:[^#]*&)?search=\\s*groovy:'],
        ],
    ],
];
