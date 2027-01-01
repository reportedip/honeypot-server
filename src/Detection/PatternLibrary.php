<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Detection;

/**
 * Central repository of regex patterns and string lists used by detection analyzers.
 *
 * All patterns are maintained here to prevent duplication, ensure consistency,
 * and allow easy updates. Patterns use PCRE syntax with the 'i' (case-insensitive)
 * flag applied by consumers where appropriate.
 */
final class PatternLibrary
{
    /**
     * SQL injection patterns covering UNION-based, error-based, blind,
     * time-based, and stacked query injection techniques.
     *
     * They also run over search terms and form messages, so each one needs SQL
     * syntax, not just an SQL word: "O'Connor", "wordpress security" in quotes,
     * "order by 24 December" or a "-- " signature line are ordinary text.
     *
     * @return string[] Array of regex patterns.
     */
    public static function sqlInjectionPatterns(): array
    {
        return [
            // UNION-based injection
            '/union\s+(all\s+)?select/i',
            '/union\s+(all\s+)?select\s+.*from/i',

            // Boolean-based blind injection
            '/\bor\b\s+\d+=\d+/i',
            '/\band\b\s+\d+=\d+/i',
            "/\bor\b\s+'[^']*'\s*=\s*'[^']*'/i",
            "/\band\b\s+'[^']*'\s*=\s*'[^']*'/i",
            '/\bor\b\s+"[^"]*"\s*=\s*"[^"]*"/i',

            // Time-based blind injection
            '/sleep\s*\(\s*\d+/i',
            '/benchmark\s*\(\s*\d+/i',
            '/waitfor\s+delay\s/i',
            '/pg_sleep\s*\(/i',

            // Stacked queries
            '/;\s*(?:(?:drop|alter|create)\s+(?:table|database|schema|user|view|index|procedure|function|trigger)'
                . '|truncate\s+(?:table\s+)?[\w.`]+\s*(?:;|--|#|$)|insert\s+into|delete\s+from|update\s+[\w.`"]+\s+set)\b/i',

            // Comment-based injection
            '#/\*!\d*|/\*\*/(?!\*)|[\w)\'"]/\*[^*]{1,40}\*/[\w(\'"]#',
            '/[\'"][\s);]*--[\s+\-]*$/',
            '/\d\)*(?:--|;--)[\s+\-]*$/',
            '/\b(?:null|select\b[^\r\n]{0,200}?\bfrom)\b[^\r\n]{0,200}--[\s+\-]{0,50}$/i',

            // Error-based injection
            '/\bhaving\b\s+\d+\s*[=<>]/i',
            '/[\d\'")]\s*\b(?:group|order)\s+by\b\s+\d/i',
            '/extractvalue\s*\(/i',
            '/updatexml\s*\(/i',

            // Blind SQLi functions
            '/\bif\s*\(\s*\(/i',
            '/\bcase\s+when\b.{1,200}?\bthen\b.{1,200}?\bend\b/is',
            '/\bsubstring\s*\(/i',
            '/\bascii\s*\(\s*substr/i',
            '/\bchar\s*\(\s*\d+/i',
            '/\bconcat\s*\(/i',
            '/\bconcat_ws\s*\(/i',
            '/\bgroup_concat\s*\(/i',

            // Breaking out of a quoted value (callers also pass the decoded input)
            '/[\'"][\s)]*(?:\b(?:or|and)\b|\|\||&&)[\s(]*[\w\'"@.]{1,64}\s*(?:[\'"]\s*)?(?:=|<|>|\b(?:r?like|between)\s*[\'"\d])/i',
            // A true or false value on its own needs the comment that cuts off the rest of the query
            '/[\'"][\s)]*(?:\b(?:or|and)\b|\|\||&&)[\s(]*(?:not\s+)?(?:true|false|\d{1,9})[\s;)]*(?:--|#|\/\*)/i',
            '/[\d\'")][\s)]{0,20}\s(?:or|and)\s+[\w\'"]{1,64}\s*[=<>]+\s*(?:cast|convert|\()/i',
            '/[=<>,(|+]\s*\(\s*select\b|\b(?:or|and|not|in|exists)\s*\(\s*select\b[^)]*(?:[@(=\d]|\bfrom\b)/i',
            '/\bselect\b.{1,200}?\bfrom\s+`?\w+_\w+/is',

            // Double URL-encoded variants
            '/%2527/i',
            '/%2522/i',
            '/%253b/i',

            // Information schema probing
            '/information_schema\./i',
            '/table_name/i',
            '/column_name/i',

            // Database-specific functions
            '/load_file\s*\(/i',
            '/into\s+(out|dump)file/i',
            '/(?<![^=,(\s+])0x[0-9a-f]{8,}(?![0-9a-f:])/i',
        ];
    }

    /**
     * XSS (Cross-Site Scripting) patterns covering reflected, stored,
     * and DOM-based XSS attack vectors.
     *
     * @return string[] Array of regex patterns.
     */
    public static function xssPatterns(): array
    {
        return [
            // Script tag injection (case variations)
            '/<\s*script[\s>]/i',
            '/<\s*\/\s*script\s*>/i',

            // Event handler injection
            '/\bon\w+\s*=\s*["\']?[^"\']{0,100}(?:alert|confirm|prompt|eval|function|javascript)/i',
            '/\bonerror\s*=/i',
            '/\bonload\s*=/i',
            '/\bonmouseover\s*=/i',
            '/\bonfocus\s*=/i',
            '/\bonclick\s*=/i',
            '/\bonchange\s*=/i',
            '/\bonsubmit\s*=/i',
            '/\bonmouseout\s*=/i',
            '/\bonkeyup\s*=/i',
            '/\bonkeydown\s*=/i',

            // JavaScript protocol
            '/javascript\s*:/i',

            // Data URI with script content
            '/data\s*:\s*text\/html/i',
            '/data\s*:\s*[^;]{0,100};base64/i',

            // SVG-based XSS
            '/<\s*svg[\s\/].{0,300}?on\w{1,30}\s*=/is',
            '/<\s*svg\s/i',

            // IMG-based XSS
            '/<\s*img[^>]{1,300}on\w{1,30}\s*=/i',
            '/<\s*img[^>]{1,300}src\s*=\s*["\']?\s*x/i',

            // Iframe injection
            '/<\s*iframe/i',

            // Expression/eval constructs
            '/:\s*expression\s*\(/i',
            '/\beval\s*\(/i',
            '/\bFunction\s*\(\s*["\'`]/i',
            '#\bsetTimeout\s*\(\s*["\'\/]#i',
            '#\bsetInterval\s*\(\s*["\'\/]#i',

            // Template injection
            '/\{\{.{0,300}?\}\}/s',
            '/\$\{.{0,300}?\}/s',

            // Object/embed/applet tags
            '/<\s*object[\s>]/i',
            '/<\s*embed[\s>]/i',
            '/<\s*applet[\s>]/i',

            // HTML entity-encoded script
            '/&#x0*3[cC];?\s*script/i',
            '/&#0*60;?\s*script/i',

            // URL-encoded XSS
            '/%3[cC]script/i',
            '/%3[cC]svg/i',
            '/%3[cC]img/i',

            // document.cookie / document.domain access
            '/document\s*\.\s*(cookie|domain|location|write)/i',
            '/window\s*\.\s*location/i',

            // Fetch/XMLHttpRequest in injection context
            '/\bnew\s+XMLHttpRequest/i',
            '/\bfetch\s*\(\s*["\']http/i',
        ];
    }

    /**
     * Path traversal patterns detecting attempts to access files
     * outside the web root.
     *
     * @return string[] Array of regex patterns.
     */
    public static function pathTraversalPatterns(): array
    {
        return [
            // Standard directory traversal
            '#\.\./#',

            // Path parameter that Java servers drop after a proxy has checked the path
            '#/\.\.;/#',
            '#\.\.\\\\#',

            // URL-encoded traversal
            '/%2e%2e%2f/i',
            '/%2e%2e\//i',
            '/\.\.%2f/i',
            '/%2e%2e%5c/i',

            // Double URL-encoded traversal
            '/%252e%252e%252f/i',
            '/%252e%252e%255c/i',

            // Null byte injection (for bypassing extension checks)
            '/%00/i',

            // Unix sensitive files
            '/\/etc\/passwd/i',
            '/\/etc\/shadow/i',
            '/\/proc\/self\/environ/i',
            '/\/proc\/self\/fd/i',
            '/\/proc\/self\/cmdline/i',

            // Windows paths
            '/[a-zA-Z]:\\\\/i',
            '/\\\\windows\\\\system32/i',
            '/\\\\winnt\\\\/i',
            '/\\\\boot\.ini/i',

            // PHP stream wrappers for file access
            '/php:\/\/filter/i',
            '/php:\/\/input/i',
            '/expect:\/\//i',
            '/zip:\/\//i',
            '/phar:\/\//i',
            '/compress\.zlib:\/\//i',

            // Data wrapper
            '/data:\/\/text\/plain/i',
        ];
    }

    /**
     * Server-Side Request Forgery (SSRF) patterns detecting attempts
     * to make the server connect to internal resources.
     *
     * @return string[] Array of regex patterns.
     */
    public static function ssrfPatterns(): array
    {
        return [
            // Loopback / localhost
            '/(?<![\d.])127\.0\.0\.\d+/',
            '/localhost/i',
            '/(?<![\d.])0\.0\.0\.0(?![\d.])/',
            '/(?<![0-9a-f:])::1(?![0-9a-f:])/i',

            // Private IP ranges (RFC 1918)
            '/(?<![\d.])10\.\d{1,3}\.\d{1,3}\.\d{1,3}/',
            '/(?<![\d.])192\.168\.\d{1,3}\.\d{1,3}/',
            '/(?<![\d.])172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}/',

            // Link-local
            '/169\.254\.\d{1,3}\.\d{1,3}/',

            // Cloud metadata endpoints
            '/169\.254\.169\.254/',
            '/metadata\.google\.internal/i',
            '/metadata\.aws\.internal/i',
            '/100\.100\.100\.200/',

            // Dangerous protocols
            '/file:\/\//i',
            '/dict:\/\//i',
            '/gopher:\/\//i',
            '/sftp:\/\//i',
            '/ldap:\/\//i',
            '/tftp:\/\//i',

            // URL parameters that commonly carry SSRF payloads
            '/[?&](url|redirect|next|target|dest|return|goto|link|proxy|site|path)\s*=\s*https?:\/\//i',
            '/[?&](url|redirect|next|target|dest|return|goto|link|proxy|site|path)\s*=\s*(file|dict|gopher|ldap):\/\//i',

            // Hex/octal IP encoding tricks; elsewhere such digits are a phone number
            '/https?:\/\/0x[0-9a-f]{8}/i',
            '/https?:\/\/0[0-7]{9,}/i',

            // Shortened localhost variants
            '/http:\/\/0\//i',
            '/http:\/\/0x7f/i',
        ];
    }

    /**
     * User-Agent strings associated with known scanning tools,
     * vulnerability scanners, and exploit frameworks.
     *
     * @return string[] Array of regex patterns.
     */
    public static function suspiciousUserAgents(): array
    {
        return [
            // SQL injection tools
            '/sqlmap/i',
            '/havij/i',

            // Web vulnerability scanners
            '/nikto/i',
            '/nessus/i',
            '/openvas/i',
            '/acunetix/i',
            '/qualys/i',
            '/w3af/i',
            '/skipfish/i',
            '/arachni/i',
            '/vega\//i',
            '/appscan/i',
            '/webscarab/i',
            '/paros/i',
            '/owasp/i',

            // Network scanners
            '/nmap/i',
            '/masscan/i',
            '/zmap/i',
            '/zgrab/i',
            '/censys/i',

            // Directory brute-forcers
            '/dirbuster/i',
            '/gobuster/i',
            '/wfuzz/i',
            '/ffuf/i',
            '/feroxbuster/i',
            '/dirb\b/i',

            // Exploitation frameworks
            '/metasploit/i',
            '/burpsuite/i',
            '/burp\s*suite/i',

            // Nuclei scanner
            '/nuclei/i',

            // Internet-wide leak search and mail relay scanners
            '/l9scan|leakix|^rawgrab/i',
            '/\w{0,40}smtp\w{0,40}scanner|(?<![a-z])(?:research|port|vuln\w*)[_-]?scanner/i',

            // Security testing
            '/commix/i',
            '/hydra/i',
            '/medusa/i',
        ];
    }

    /**
     * Patterns for detecting fake SEO/search engine bots that claim
     * to be legitimate crawlers but are not.
     *
     * @return string[] Array of legitimate bot User-Agent patterns
     *                  (used to check if a claimed bot is genuine).
     */
    public static function fakeSeoBot(): array
    {
        return [
            // Legitimate bot UA patterns paired with expected reverse-DNS domains
            'Googlebot' => 'google.com',
            'Bingbot' => 'search.msn.com',
            'Slurp' => 'crawl.yahoo.net',
            'DuckDuckBot' => 'duckduckgo.com',
            'Baiduspider' => 'baidu.com',
            'YandexBot' => 'yandex.com',
            'facebookexternalhit' => 'facebook.com',
            'Twitterbot' => 'twitter.com',
        ];
    }

    /**
     * Sensitive file paths that should never be publicly accessible.
     *
     * @return string[] Array of regex patterns matching sensitive file paths.
     */
    public static function sensitiveFilePaths(): array
    {
        return [
            // Environment files
            '/\.env(\.|;|$)/i',
            '/\.env\.local/i',
            '/\.env\.production/i',
            '/\.env\.staging/i',
            '/\.env\.development/i',
            '/\.env\.backup/i',

            // Version control
            '#\.git(?:[/.]|$|(?:ignore|modules|config|attributes)$)#i',
            '/\/\.svn(\/|$)/i',
            '/\/\.hg(\/|$)/i',
            '/\/\.bzr(\/|$)/i',

            // Apache/Nginx config
            '/\.htaccess/i',
            '/\.htpasswd/i',

            // Editor/IDE files
            '/\/\.idea(\/|$)/i',
            '/\/\.vscode(\/|$)/i',
            '/\/\.project$/i',
            '/\.swp$/i',
            '/~$/i',

            // Build manifest: lists every source file of a Vite project
            '/\/\.vite(\/|$)/i',

            // OS files
            '/\.DS_Store/i',
            '/Thumbs\.db/i',
            '/desktop\.ini/i',

            // Package management
            '/composer\.json$/i',
            '/composer\.lock$/i',
            '/package\.json$/i',
            '/package-lock\.json$/i',
            '/yarn\.lock$/i',
            '/Gemfile(\.lock)?$/i',
            '/requirements\.txt$/i',
            '/Pipfile(\.lock)?$/i',

            // Log files
            '/\/(?:php[_-]?)?errors?[_-]?logs?(?:\.\w+)*$/i',
            '/\/access[_-]?logs?(?:\.\w+)*$/i',
            '/\/debug[_-]?logs?(?:\.\w+)*$/i',
            '/\.log$/i',

            // Database dumps
            '/\.sql$/i',
            '/\.sqlite$/i',
            '/\.db$/i',
            '/dump\.(sql|gz|zip)/i',

            // PHP info / test files
            '/phpinfo\.php/i',
            '/info\.php$/i',
            '/test\.php$/i',
            '/i\.php$/i',

            // Admin panels
            '/phpmyadmin/i',
            '/adminer\.php/i',
            '/adminer/i',

            // Web config
            '/web\.config/i',
        ];
    }

    /**
     * Configuration file paths commonly targeted by attackers.
     *
     * @return string[] Array of path substrings to match.
     */
    public static function configFilePaths(): array
    {
        return [
            // WordPress
            'wp-config.php',
            'wp-config.bak',
            'wp-config.old',
            'wp-config.save',
            'wp-config.orig',
            'wp-config.txt',
            'wp-config.tmp',
            'wp-config.php~',
            'wp-config.php.bak',
            'wp-config.php.old',
            'wp-config.php.save',
            'wp-config.php.orig',
            'wp-config.php.swp',
            'wp-config.php.txt',

            // Drupal
            'sites/default/settings.php',
            'sites/default/settings.local.php',

            // Joomla
            'configuration.php',
            'configuration.php.bak',

            // Laravel/general
            '.env',
            '.env.local',
            '.env.production',
            '.env.staging',
            '.env.development',
            '.env.backup',
            '.env.old',
            '.env.save',

            // Generic config
            'config.php',
            'config.inc.php',
            'db.php',
            'database.php',
            'database.yml',
            'settings.php',
            'local.php',

            // Magento
            'local.xml',
            'app/etc/local.xml',
            'app/etc/env.php',

            // Symfony
            'parameters.yml',
            'parameters.yaml',
            'app/config/parameters.yml',

            // General
            'config.yml',
            'config.yaml',
            'config.json',
            'secrets.json',
            'credentials.json',
        ];
    }

    /**
     * Configuration and source files of other stacks, which leak credentials
     * when they end up in the web root.
     *
     * @return array<string, string> Regex for the decoded path => description.
     */
    public static function leakedConfigPatterns(): array
    {
        $format = 'json|ya?ml|ini|conf|toml|properties|xml|txt|config';

        return [
            '#^/(?:[\w-]+/)?(?:_|live_|\.)?env\s*$#i' => 'Environment configuration file',
            '#/(?:\.?env|environment|conf|configs?|configuration|settings|local_settings|secrets?|cred(?:ential)?s?'
                . '|keys|api_?keys|aws|smtp|sendgrid|e?mail|sendmail|robomongo|production|service-?account(?:key)?'
                . '|firebase|appsettings|application|bootstrap|auth|openai|litellm|django)(?:[._-][\w-]+)?\.(?:' . $format . ')$#i'
                => 'Configuration file with credentials',
            '#/config/[\w.-]+\.(?:' . $format . ')$#i' => 'Configuration file with credentials',
            '#/(?:settings|local_settings|config|secrets|environment|manage|wsgi|asgi|app)\.py$#i' => 'Python application source',
            '#(?<!ckeditor|mathjax|tinymce)/(?:(?:(?:env|runtime|app|api|next|nuxt|vite|hardhat|stripe|webpack|firebase)[._-])?'
                . '(?:env|environment|config|configuration|secrets?|credentials?)(?:[._-][\w.-]*)?|settings)\.(?:[cm]?js|ts)$#i'
                => 'Script with configuration values',
            '#^/server\.js$|/(?:main|index|app|bundle|vendor|chunk|env|config)[\w.-]*\.js\.map$#i' => 'JavaScript source code',
            '#/config/(?:app|auth|cache|database|filesystems|mail|services)\.php$|/config/master\.key$|/secret_token\.rb$|/settings/production\.py$'
                . '|/config\.backup$|/app\.config$|/\.secrets?$|/env\.(?:php|prod|production|local|dev|development)$|/nginx\.conf$|^/wp-config$|^/\.json$#i'
                => 'Configuration file with credentials',
            '#^/(?:wallets?|(?:wallet-)?keystore|mnemonic|seed(?:-phrase)?|private-?key|deployer|signer|(?:[a-z]+-)?keypair)\.(?:json|txt)$#i' => 'Wallet or private key',
            '#/(?:pnpm-lock\.yaml|bun\.lock|go\.sum|(?:vercel|now)\.json|(?:wrangler|netlify|foundry)\.toml|(?:render|sam-template)\.yaml|\.dockerignore)$'
                . '|^/(?:(?:asset|webpack|mix|build)-|build/)manifest\.json$#i' => 'Build or deployment file',
            '#/(?:php\.ini|artisan)$#i' => 'PHP application file',
            '#/terraform\.tf(?:state(?:\.backup)?|vars)$|/kubeconfig$|/helm/values\.ya?ml$#i' => 'Infrastructure state file',
            '#/(?:cloudbuild|docker-compose[\w.-]*|bitbucket-pipelines|\.gitlab-ci|\.travis)\.ya?ml$'
                . '|/(?:Dockerfile|Jenkinsfile)$|/\.github/workflows(?:/|$)#i' => 'Build pipeline file',
            '#/(?:aws[/_])?\.?credentials$|/\.git-credentials$|/\.(?:npmrc|netrc|pypirc|pgpass|my\.cnf|s3cfg|dev\.vars|(?:aws|kube)/config)$|/\.docker/config\.json$#i' => 'Credentials file',
            '#/\.ssh/|/id_(?:rsa|dsa|ecdsa|ed25519)(?:\.\w+)?$#i' => 'SSH key',
        ];
    }

    /**
     * Known vulnerable plugin/theme paths commonly exploited by attackers.
     *
     * @return string[] Array of regex patterns matching known exploit paths.
     */
    public static function pluginExploitPaths(): array
    {
        return [
            // WordPress - Revolution Slider (CVE-2014-9734)
            '/\/wp-content\/plugins\/revslider/i',

            // WordPress - WP File Manager (CVE-2020-25213)
            '/\/wp-content\/plugins\/wp-file-manager/i',

            // WordPress - Duplicator (CVE-2020-11738)
            '/\/wp-content\/plugins\/duplicator/i',
            '/\/dup-installer/i',

            // WordPress - Easy WP SMTP
            '/\/wp-content\/plugins\/easy-wp-smtp/i',

            // WordPress - Contact Form 7 exploit paths
            '/\/wp-content\/plugins\/contact-form-7\/readme\.txt/i',

            // WordPress - Direct PHP execution in uploads
            '/\/wp-content\/uploads\/.{0,1000}\.php/i',

            // WordPress - Theme shell upload targets
            '/\/wp-content\/themes\/[^\/]+\/404\.php/i',

            // WordPress - TimThumb
            '/\/wp-content\/themes\/.{0,1000}timthumb/i',
            '/\/wp-content\/plugins\/.{0,1000}timthumb/i',

            // WordPress - Gravity Forms
            '/\/wp-content\/plugins\/gravityforms/i',

            // WordPress - WPScan/enumeration paths
            '/\/wp-content\/debug\.log/i',

            // Drupal - Drupalgeddon (CVE-2018-7600)
            '/\/user\/register\?.{0,300}element_parents.{0,300}ajax_form/i',
            '/\/user\/password\?.{0,1000}[\[\]]/i',

            // Drupal - Drupalgeddon 2 (CVE-2019-6340)
            '/\/node\/\d+\?.{0,1000}_format=hal_json/i',
            '/\/_format=hal_json/i',

            // Drupal - Module scanning
            '/\/sites\/all\/modules\//i',
            '/\/sites\/default\/files\//i',

            // Joomla - com_fabrik (RCE)
            '/\/components\/com_fabrik/i',

            // Joomla - com_fields (SQLi CVE-2017-8917)
            '/\/components\/com_fields/i',

            // Joomla - Libraries
            '/\/libraries\/joomla\/.{0,1000}\.php/i',

            // Joomla - com_media
            '/\/components\/com_media\/helpers/i',

            // Generic CMS plugin scanning patterns
            '/\/wp-content\/plugins\/[^\/]+\/readme\.txt/i',
            '/\/wp-content\/plugins\/[^\/]+\/changelog\.txt/i',
        ];
    }

    /**
     * Dangerous XML-RPC methods commonly abused for attacks.
     *
     * @return string[] Array of dangerous method name strings.
     */
    public static function xmlRpcMethods(): array
    {
        return [
            'system.multicall',
            'system.listMethods',
            'system.getCapabilities',
            'pingback.ping',
            'pingback.extensions.getPingbacks',
            'wp.getUsersBlogs',
            'wp.getAuthors',
            'wp.getUsers',
            'wp.getOptions',
            'wp.setOptions',
            'wp.getPageList',
            'wp.editPage',
            'wp.deletePage',
            'wp.newPost',
            'wp.editPost',
            'wp.deletePost',
            'wp.uploadFile',
            'wp.getProfile',
            'metaWeblog.getUsersBlogs',
            'metaWeblog.newPost',
            'metaWeblog.editPost',
            'metaWeblog.getPost',
        ];
    }

    /**
     * Common usernames used in brute force and credential stuffing attacks.
     *
     * @return string[] Array of username strings (lowercase).
     */
    public static function commonUsernames(): array
    {
        return [
            'admin',
            'administrator',
            'root',
            'test',
            'user',
            'guest',
            'info',
            'support',
            'webmaster',
            'postmaster',
            'hostmaster',
            'manager',
            'sales',
            'contact',
            'office',
            'demo',
            'master',
            'backup',
            'operator',
            'superadmin',
            'sysadmin',
            'www',
            'web',
            'ftp',
            'mysql',
            'postgres',
            'oracle',
            'nagios',
            'staff',
            'service',
        ];
    }

    /**
     * Keywords commonly found in spam form submissions.
     *
     * @return string[] Array of regex patterns.
     */
    public static function spamKeywords(): array
    {
        return [
            '/\bviagra\b/i',
            '/\bcialis\b/i',
            '/\bcasino\b/i',
            '/\bpoker\b/i',
            '/\blottery\b/i',
            '/\bjackpot\b/i',
            '/\bcrypto\s*(currency|trading|invest)/i',
            '/\bbitcoin\s*(trading|invest|profit)/i',
            '/\bforex\s*(trading|signal|profit)/i',
            '/\bbinary\s*option/i',
            '/\bpayday\s*loan/i',
            '/\bcheap\s*(meds|medication|pills|drugs)/i',
            '/\bbuy\s*(followers|likes|views)/i',
            '/\bfree\s*(iphone|ipad|gift\s*card|money)/i',
            '/\b(make|earn)\s*\$?\d{1,10}.{0,100}?(day|hour|week|month)/i',
            '/\bwork\s*from\s*home.{0,100}?\$\d/i',
            '/\bweight\s*loss\s*(pill|supplement|miracle)/i',
            '/\bsex(ual)?\s*(enhancement|pill|supplement)/i',
            '/\benlarge(ment)?\s*(pill|supplement)/i',
            '/\bpharmacy\s*online/i',
            '/\bdiet\s*(pill|supplement|miracle)/i',
            '/\bMLM\b/i',
            '/\bpyramid\s*scheme/i',
            '/\bnigerian?\s*prince/i',
            '/\binheritance\s*(fund|claim|million)/i',
            '/\b(click|visit)\s*(here|now|this\s*link)\b/i',
        ];
    }

    /**
     * Patterns matching known CVE exploit paths and payloads.
     *
     * @return string[] Array of regex patterns.
     */
    public static function cvePatterns(): array
    {
        return [
            // Log4Shell (CVE-2021-44228) and variants
            '/\$\{jndi:(ldap|rmi|dns|iiop|corba|nds|http|https):\/\//i',
            '/\$\{jndi:/i',
            '/\$\{\$\{(lower|upper):[jJ]/i',
            '/\$\{(env|sys|java|main):/i',

            // Spring4Shell (CVE-2022-22965)
            '/class\.module\.classLoader/i',
            '/class%2emodule%2eclassLoader/i',

            // ThinkPHP RCE
            '/index\.php\?s=\/Index\/.{0,300}\\\\think/i',
            '/invokefunction/i',

            // PHPUnit RCE (CVE-2017-9841)
            '/vendor\/phpunit\/phpunit\/src\/Util\/PHP\/eval-stdin\.php/i',

            // Apache Struts (CVE-2017-5638)
            '/%\{.{0,300}?\}/i',

            // Shellshock (CVE-2014-6271)
            '/\(\)\s*\{\s*:;\s*\}\s*;/i',

            // WordPress REST API user enumeration
            '/\/wp-json\/wp\/v2\/users/i',

            // vBulletin RCE (CVE-2019-16759)
            '/routestring=ajax/i',

            // Confluence (CVE-2021-26084)
            '/\/pages\/createpage-entervariables\.action/i',

            // Apache Tomcat ghostcat (CVE-2020-1938)
            '/\/WEB-INF\//i',
            '/\/META-INF\//i',

            // F5 BIG-IP (CVE-2020-5902)
            '/\/tmui\/login\.jsp/i',
            '/\/hsqldb/i',

            // Exchange ProxyShell/ProxyLogon
            '/\/autodiscover\/autodiscover\.json/i',
            '/\/mapi\/nspi/i',
            '/\/ecp\/.{0,300}\.js/i',

            // Atlassian Confluence OGNL (CVE-2022-26134)
            '/\$\{.{0,300}?Runtime.{0,300}?exec/i',
        ];
    }

    /**
     * Webshell and remote code execution indicator patterns.
     *
     * @return string[] Array of regex patterns.
     */
    public static function shellPatterns(): array
    {
        return [
            // Direct shell commands in parameters
            '/[?&](cmd|exec|command|execute|run|shell|system|passthru)\s*=/i',

            // PHP code execution functions
            // (an argument is required: "our system (Windows 11)" is ordinary text)
            '/\b(eval|assert|system|exec|shell_exec|passthru|popen|proc_open)\s*\(\s*(?:["\'$\\\\@]|\w+\s*\(|(?:id|whoami|ls|cat|uname|dir|ver|pwd)\b)/i',

            // Backtick execution of a shell command (`code` alone is Markdown)
            '/`\s*(?:id|whoami|uname|hostname|ifconfig|cat\s+\/|ls\s+[\-\/]|(?:wget|curl|nslookup|ping|nc|bash|sh|sleep|echo)\s)[^`]*`/i',

            // Common webshell signatures
            '/c99shell/i',
            '/r57shell/i',
            '/b374k/i',
            '/wso\s*shell/i',
            '/alfa\s*shell/i',
            '/weevely/i',
            '/phpspy/i',
            '/ani-?shell/i',

            // Base64-encoded PHP code
            '/base64_decode\s*\(\s*["\'][A-Za-z0-9+\/=]{20,}/i',

            // PHP code in various parameters
            '/\bphp\s*\/\/.{0,200}?(eval|exec|system|passthru)/i',

            // File write/upload indicators
            '/file_put_contents\s*\(/i',
            '/fwrite\s*\(/i',
            '/move_uploaded_file\s*\(/i',

            // Process execution
            '/proc_open\s*\(/i',
            '/pcntl_exec\s*\(/i',

            // Reverse shell indicators
            '/\/bin\/(bash|sh|zsh|csh|ksh)/i',
            '/\bnc\s+-[elp]/i',

            // Botnet loader: empties a directory or loads from a bare address. A
            // comment about "cd /var/www && chmod" is ordinary text.
            '#\bcd[\s+]+/(?:tmp|var/(?:run|tmp)|dev/shm|root|mnt)\b.{0,160}?(?:\brm[\s+]+-\w+[\s+]+\*'
                . '|\b(?:wget|curl|t?ftp(?:get)?)\b[^;&|]{0,80}?\d+\.\d+\.\d+\.\d+)#is',
            '/\bncat\s/i',
            '/\bpython[\d.]*\s+-c\b.{0,200}?(import|socket|subprocess)/i',
            '/\bperl\s+-\w*e\b.{0,200}?(socket|exec)/i',
            '/\bruby\s+-\w*e\b.{0,200}?(socket|exec)/i',
        ];
    }

    /**
     * Common default passwords used in credential stuffing attacks.
     *
     * @return string[] Array of password strings.
     */
    public static function commonPasswords(): array
    {
        return [
            'admin',
            'password',
            '123456',
            '12345678',
            '123456789',
            '1234567890',
            'password1',
            'qwerty',
            'abc123',
            'letmein',
            'welcome',
            'monkey',
            'dragon',
            'master',
            'login',
            'princess',
            'football',
            'shadow',
            'sunshine',
            'trustno1',
            'iloveyou',
            'batman',
            'access',
            'hello',
            'charlie',
            'donald',
            '!@#$%^&*',
            'passw0rd',
            'P@ssw0rd',
            'P@ssword1',
            'admin123',
            'root',
            'toor',
            'pass',
            'test',
            'guest',
            'changeme',
            'default',
        ];
    }

    /**
     * Known webshell / backdoor filenames.
     *
     * A GET or POST to one of these means the attacker is checking whether an
     * uploaded shell landed, or scanning for a shell someone else dropped —
     * a high-signal, low-noise indicator on a site that has none of these files.
     *
     * @return string[] Lowercase filenames (matched against the request basename).
     */
    public static function webshellFilenames(): array
    {
        return [
            'shell.php', 'c99.php', 'c100.php', 'r57.php', 'wso.php', 'wso2.php',
            'b374k.php', 'alfa.php', 'alfashell.php', 'indoxploit.php', 'marijuana.php',
            'mad.php', 'madspot.php', 'priv8.php', 'priv.php', 'x.php', 'xx.php', '0x.php',
            'up.php', 'upload.php', 'uploader.php', 'gel4y.php', 'gecko.php',
            'weevely.php', 'phpspy.php', 'adminer.php', 'wp-conf.php', 'wp-conflg.php',
            'radio.php', 'roco.php', 'sym.php', 'symlink.php', 'bypass.php',
            'upl.php', 'filefuns.php', 'moddofuns.php', 'cmd.php', 'shell2.php', 'wshell.php', 'lock360.php', 'dropdown.php',
            'wp-file-manager.php', 'wp_filemanager.php', 'moon.php', 'jindx.php', 'hax.php', 'hacker.php',
            '1337.php', 'leaf.php', 'byp.php', 'fox.php', 'reader.php', 'muhtemal.php',
        ];
    }

    /**
     * Files of WordPress, Joomla and Drupal that share their name with a webshell.
     * The first is the media library in the menu of the administration.
     */
    private const CORE_FILES = [
        '/wp-admin/upload.php',
        '/wp-includes/text/diff/engine/shell.php',
        '/administrator/components/com_media/layouts/toolbar/upload.php',
        '/layouts/joomla/toolbar/dropdown.php',
        '/libraries/src/html/helpers/dropdown.php',
        '/libraries/vendor/typo3/phar-stream-wrapper/src/phar/reader.php',
        '/plugins/fields/radio/tmpl/radio.php',
        '/plugins/fields/radio/src/extension/radio.php',
        '/core/lib/drupal/core/render/element/radio.php',
        '/core/modules/file/src/plugin/migrate/source/d6/upload.php',
        '/vendor/doctrine/annotations/lib/doctrine/common/annotations/reader.php',
    ];

    /**
     * Whether a mail client asks for the settings of an address (Autodiscover v2).
     * ProxyShell needs a second path behind the "@", which does not match here.
     */
    public static function isMailClientLookup(string $uri): bool
    {
        return preg_match(
            '#^/autodiscover/autodiscover\.json(?:/v1\.0/(?:[\w.+@-]|%40|%2B)+)?\?(?:(?:Email=(?:[\w.+@-]|%40|%2B)+|Protocol=\w+|RedirectCount=\d+)(?:&|$))+$#Di',
            $uri
        ) === 1;
    }

    /**
     * Whether the path ends in the name of a known webshell.
     */
    public static function isWebshellFile(string $path): bool
    {
        $path = strtolower($path);

        return in_array(basename($path), self::webshellFilenames(), true) && !in_array($path, self::CORE_FILES, true);
    }

    /**
     * Probe paths for non-CMS frameworks and appliances.
     *
     * A honeypot posing as WordPress/Drupal/Joomla has no reason to receive
     * these. A hit confirms an indiscriminate mass scanner throwing every known
     * exploit path at every host regardless of stack.
     *
     * @return array<string, string> Regex for the decoded path => human-readable target name.
     */
    public static function foreignFrameworkPaths(): array
    {
        return [
            // Java application servers and frameworks
            '#/manager/html#i'                         => 'Apache Tomcat Manager',
            '#/host-manager/html#i'                    => 'Apache Tomcat Host Manager',
            '#\.action$#i'                             => 'Apache Struts action',
            '#/struts#i'                               => 'Apache Struts',
            '#/solr(?:/|$)#i'                          => 'Apache Solr',
            '#/jenkins(?:/|$)#i'                       => 'Jenkins CI',
            '#^/script(?:Text)?/?$#i'                  => 'Jenkins script console',
            '#^/console/#i'                            => 'Oracle WebLogic Console',
            '#/wls-wsat/#i'                            => 'Oracle WebLogic WLS-WSAT',
            '#/OA_HTML/#i'                             => 'Oracle E-Business Suite',
            '#/api/jsonws/invoke#i'                    => 'Liferay JSONWS (CVE-2020-7961)',
            '#/actuator/(env|gateway|heapdump|health)|^/heapdump$#i' => 'Spring Boot Actuator',
            '#/druid/index\.html#i'                    => 'Alibaba Druid monitor',
            '#/geoserver(?:/|$)#i'                     => 'GeoServer',
            '#/jasperserver#i'                         => 'JasperReports Server',
            '#/(?:webtools|partymgr|accounting|ecommerce)/control/#i' => 'Apache OFBiz',
            '#/developmentserver/metadatauploader#i'   => 'SAP NetWeaver Visual Composer',
            '#^/rest/(?:applinks|api)/|/rpc/soap-axis/#i' => 'Atlassian Jira or Confluence',
            '#/artifactory/|^/service/rest/v1/#i'      => 'artifact repository',

            // PHP and Python frameworks
            '#/_ignition(?:/|$)#i'                     => 'Laravel Ignition (CVE-2021-3129)',
            '#^/telescope(?:/|$)|/livewire/update$#i'  => 'Laravel application',
            '#/vendor/phpunit/|/phpunit/.*/eval-stdin\.php$#i' => 'PHPUnit eval-stdin (CVE-2017-9841)',
            '#^/vendor/(?:bin/|composer/|autoload\.php$)|^/node_modules(?:/|$)#i' => 'package directory',
            '#^/file-manager/initialize$#i'            => 'Laravel file manager',
            '#^/Public/home/js/check\.js$|^/static/admin/javascript/hetong\.js$#i' => 'ThinkPHP application',
            '#/(?:app_dev|frontend_dev)\.php(?:/|$)|/_profiler(?:/|$)|^/__profiler__$|^/_fragment$#i' => 'Symfony debug mode',
            '#^/(?:debug/)?profiler(?:\.php|/)?$|^/_?debug(?:\.php|/config)?/?$#i' => 'debug console',
            '#/debug/default/(?:view|index)#i'         => 'Yii debug toolbar',
            '#/__debug__/#i'                           => 'Django debug toolbar',
            '#/_info[\w-]*\.php$#i'                    => 'PHP information page',
            '#/@(?:vite|fs|id)/#i'                     => 'Vite development server',

            // API and AI services
            '#^/(?:[\w-]+/)?(?:mcp|sse)/?$#i'          => 'MCP server',
            '#^/(?!(?:tags?|category|author|\d{4})/)(?:[\w.-]+/)?(?:graphql(?:/api)?|gql)/?$|/(?:api|v\d+|index\.php|\d{4}-\d{2})/graphql/?$#i' => 'GraphQL API',
            '#/swagger(?:-ui|-resources)?(?:\.json|\.ya?ml|\.html|/|$)|/(?:v\d/)?api-docs(?:/|$)|/openapi\.(?:json|ya?ml)$#i' => 'API documentation',
            '#^/v1(?:beta)?/models/?$#i'               => 'LLM inference API',
            '#^/json/(?:version|list)/?$#i'            => 'Chrome remote debugging',
            '#^/api/index\.php/v\d+/#i'                => 'Joomla web services API',
            '#/api/session/properties$#i'              => 'Metabase',
            '#^/api/v1/(?:pods|namespaces|nodes)$|^/containers/json$#i' => 'container orchestration API',
            '#^/v2/_catalog$#i'                        => 'container registry',
            '#^/v2/keys(?:/|$)#i'                      => 'etcd key store',
            '#^/api/(?:v\d+/)?(?:config|env|environment|settings|keys|secrets|version)/?$#i' => 'application API',
            '#^/flupl/#i'                              => 'file upload endpoint',
            '#^/info/refs$#i'                          => 'Git server',
            '#^/dns-query$#i'                          => 'DNS over HTTPS resolver',

            // VPN gateways and remote access
            '#/remote/(?:fgt_lang|login|fortisslvpn)#i' => 'Fortinet FortiOS SSL-VPN',
            '#/\+CSCOE\+/#i'                           => 'Cisco ASA WebVPN',
            '#/global-protect/|^/sslmgr$#i'            => 'Palo Alto GlobalProtect',
            '#^/(?:dana-na|dana-cached|mifs|mics)(?:/|$)#i' => 'Ivanti gateway',
            '#^/(?:vpn/(?:index|tmindex)\.html|logon/LogonPoint|epa/)#i' => 'Citrix NetScaler Gateway',
            '#^/(?:mgmt/tm|tmui|vdesk)/|^/my\.policy$#i' => 'F5 BIG-IP',
            '#^/sslvpn(?:_login)?$|^/vpnsvc/#i'        => 'SSL-VPN gateway',
            '#/Bin/ScreenConnect\.|/SetupWizard\.aspx#i' => 'ConnectWise ScreenConnect',
            '#/WebInterface/?$|/WebInterface/function#i' => 'CrushFTP',
            '#^/RDWeb(?:/|$)#i'                        => 'Microsoft RD Web Access',

            // Microsoft servers
            '#/owa(?:/|$)|^/ecp/#i'                    => 'Microsoft Exchange OWA',
            // Outlook asks for autodiscover.xml, and for .json as in isMailClientLookup()
            '#/autodiscover/autodiscover\.json#i' => 'Exchange Autodiscover (ProxyShell)',
            '#/_layouts/(?:1\d/)?\w+\.aspx#i'         => 'Microsoft SharePoint',
            '#^/ReportServer(?:/|$)#i'                 => 'SQL Server Reporting Services',
            '#Telerik\.Web\.UI#i'                      => 'Telerik UI (CVE-2019-18935)',
            '#/sitecore(?:/|$)#i'                      => 'Sitecore',
            '#^/wsman$#i'                              => 'Windows Remote Management',

            // Routers, cameras and other devices
            '#/cgi-bin/luci#i'                         => 'OpenWrt LuCI / router',
            '#/webfig(?:/|$)#i'                        => 'MikroTik RouterOS',
            '#/boaform/#i'                             => 'BOA / IoT router admin',
            '#/GponForm/#i'                            => 'GPON router (CVE-2018-10561)',
            '#/setup\.cgi#i'                           => 'Embedded device setup.cgi',
            '#/HNAP1(?:/|$)#i'                         => 'home router (HNAP)',
            '#/evox/about$#i'                          => 'Hitachi or Evox device',
            '#/onvif/#i'                               => 'ONVIF camera',
            '#^/redfish/|^/xmldata$#i'                 => 'server management controller',
            '#^/(?:goform|goip|routerboard|LAPI|restgui)/#i' => 'router or telephone gateway',
            '#^/webui(?:/|$)#i'                        => 'Cisco IOS XE',
            '#^/sdk$#i'                                => 'VMware vSphere',
            '#^/imc/#i'                                => 'HPE Intelligent Management Center',
            '#^/(?:jmx-console|web-console|invoker)(?:/|$)#i' => 'JBoss',
            '#/stalker_portal/#i'                      => 'Stalker IPTV portal',
            '#/open/visitors/info/#i'                  => 'IoT/appliance visitor API probe',
            '#^/(?:pbxapi|pbxcore|vicidial|recordings)(?:/|$)#i' => 'telephone system',
            '#^/(?:whm|cpanel|___proxy_subdomain_\w+)(?:/|$)#i' => 'cPanel / WHM',
            '#^/zabbix(?:/|$)#i'                       => 'Zabbix',
            '#\.(?:cgi|gch|jspx?|axd|lua|esp|dwr)$#i' => 'non-PHP application',
            // Only the names scanners ask for: old links end in .aspx or .do as well.
            '#^/(?:Auth|human|Wizard|Install/InstallWizard|portal/loginpage|ConfigService/Admin)\.aspx$|^/admin/login\.aspx?$|^/login\.do$#i' => 'ASP.NET or Java login',

            '#/nice ports|^/nmaplowercheck#i'          => 'Nmap service probe',
            '#^/(?:aa[ab]9$|odinhttpcall\d|reconx-|\.leakix)#i' => 'scanner self test',
            '#^(?!/%2ewell-known/).*%(?:[46][1-9a-f]|[57][0-9a]|2e)#i' => 'path with doubly encoded characters',
            '#/\.git/config#i'                         => 'Git config disclosure',
        ];
    }

    /**
     * The same for probes that live in the query string of an ordinary page.
     *
     * @return array<string, string> Regex for the decoded query => human-readable target name.
     */
    public static function foreignFrameworkQueries(): array
    {
        return [
            '#(?<![^&])phpinfo=-?\d*(?:&|$)#i'      => 'PHP information page',
            '#(?<![^&])p=admin/#i'                  => 'Craft CMS control panel',
            '#(?<![^&])username=[^&]*&db=#i'        => 'Adminer database panel',
            '#(?<![^&])ctrl=frontentityselect(?:&|$)#i' => 'AcyMailing for Joomla',
            '#(?<![^&])r=/?getconfig(?:&|$)#i'      => 'configuration export',
            '#(?<![^&])rest_route=/*(?:batch/v1|whm/v\d|wp/v2/(?:settings|plugins|themes|block-renderer))(?:[/&]|$)#i' => 'REST route for administrators',
        ];
    }
}
