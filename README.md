<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.svg">
  <img src="docs/logo.svg" alt="reportedIP Honeypot" width="420">
</picture>

[![Tests](https://github.com/reportedip/honeypot-server/actions/workflows/tests.yml/badge.svg)](https://github.com/reportedip/honeypot-server/actions/workflows/tests.yml)
[![License: BSL 1.1](https://img.shields.io/badge/License-BSL%201.1-blue.svg)](LICENSE)
[![PHP 8.2+](https://img.shields.io/badge/PHP-8.2%2B-777BB4.svg)](https://www.php.net)

A website that only pretends to be WordPress, Drupal or Joomla. Nobody has a reason to visit it, so anyone who attacks it is easy to spot. The honeypot recognises the attack, keeps the evidence and reports the IP address to [reportedIP](https://reportedip.com), where it protects other websites.

Plain PHP with SQLite. No Composer packages, no build step.

> **You need a Community Access Key to report.** It is free: write to [1@reportedip.com](mailto:1@reportedip.com). Every honeypot helps, whether it runs on a small VPS, a shared hosting account or a dedicated server.

**Contents:** [Requirements](#requirements) · [Installation](#installation) · [Configuration](#configuration) · [Sending reports](#sending-reports) · [Updates](#updates) · [What it does](#what-it-does) · [Admin panel](#admin-panel) · [Command line](#command-line) · [Privacy](#privacy) · [Development](#development)

## Requirements

- PHP 8.2 or newer with `pdo_sqlite`, `curl` and `mbstring`, plus `zip` for the self-update
- nginx or Apache, with every request going to `public/index.php`
- A domain or subdomain of its own that hosts nothing else
- `config/` and `data/` writable for the PHP user; for the self-update the whole project folder

Run it separately from anything important. It is built to attract attackers.

## Installation

### Docker

```bash
git clone https://github.com/reportedip/honeypot-server.git
cd honeypot-server
docker compose -f docker/docker-compose.yml up -d --build
```

The website answers on port 8098. Settings and database are in `config/` and `data/` on the host; the container hands both folders to its web user.

If a reverse proxy sits in front of the container, see [Behind a reverse proxy](#behind-a-reverse-proxy).

### nginx

```bash
git clone https://github.com/reportedip/honeypot-server.git /var/www/honeypot-server
chown -R www-data:www-data /var/www/honeypot-server
cp /var/www/honeypot-server/config/nginx.conf.example /etc/nginx/sites-available/honeypot.conf
```

Adjust `server_name`, `root` and the PHP-FPM socket, enable the site and reload nginx.

### Apache

Point the document root to the `public` folder and copy `config/apache.htaccess.example` there as `.htaccess`. On shared hosting where the document root is fixed, put the project into it and the `.htaccess` next to `cli.php`. Both need `mod_rewrite` and `AllowOverride All`.

### Setup in the browser

Open the website. As long as there is no `config/config.php`, the installer answers and asks for the setup token, which only you can read on the server:

```bash
cat data/setup-token.txt
docker compose -f docker/docker-compose.yml exec honeypot cat data/setup-token.txt   # Docker
```

Then enter the access key, choose the CMS, and set address and password of the admin panel. Add your own IP address to the whitelist before you test the site, or you will report yourself.

### Behind a reverse proxy

**Cloudflare** is recognised by itself, nothing has to be set.

**Your own proxy** (nginx, Traefik, a load balancer) must be listed in `trusted_proxies`, otherwise every visitor has the address of the proxy. The installer asks for it. Later you add it in `config/config.php`, for example `'trusted_proxies' => ['10.0.0.2']`.

The proxy must also set both `X-Real-IP` and `X-Forwarded-For` itself. A header it does not set is passed on as the client wrote it. When the two name different clients, the request is logged but not reported, so an attacker could avoid every report. In nginx:

```nginx
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
```

### Check that the traps work

```bash
curl -s https://your-honeypot.example.com/.env
```

This must print a fake configuration with `APP_KEY` and `DB_PASSWORD`. A `403` or `404` means that the web server blocks files starting with a dot, a common default of hosting panels such as ISPConfig or Plesk. The comments in both example files say what to change. If you see PHP source code, your nginx configuration comes from an old copy of the example: take the current one.

## Configuration

The installer writes `config/config.php`. [`config/config.example.php`](config/config.example.php) explains every setting.

| Option | Default | Meaning |
|---|---|---|
| `api_key` | `''` | Community Access Key. Nothing is reported without it |
| `api_url` | reportedIP API v2 | Where reports go |
| `cms_profile` | `'wordpress'` | `wordpress`, `drupal` or `joomla` |
| `admin_path` | `'/_hp_admin'` | Address of the admin panel. Choose one nobody can guess |
| `admin_password_hash` | `''` | bcrypt hash, set by the installer |
| `db_path` | `data/honeypot.sqlite` | SQLite database. Status files, backups and logs go to the same folder |
| `trusted_proxies` | `[]` | Addresses or networks of your own proxies, see [Behind a reverse proxy](#behind-a-reverse-proxy). Cloudflare needs no entry |
| `rate_limit_per_ip` | `10` | Log entries per IP address and minute |
| `category_cooldown_minutes` | `15` | The same IP address is not logged again for the same category within this time, unless it attacks another known vulnerability |
| `report_rate_limit` | `60` | Reports to the API per minute |
| `report_batch_size` | `10` | Addresses read from the queue at a time |
| `queue_mode` | `'web'` | `web` or `cron`, see [Sending reports](#sending-reports) |
| `log_retention_days` | `90` | Older data is deleted |
| `tarpit_enabled` | `true` | Answer time-based SQL injection (`SLEEP`, `BENCHMARK` and so on) with a delay |
| `tarpit_max_seconds` | `6` | Longest delay, 2 to 15 seconds |
| `ca_bundle` | `''` | Path of a CA file for cURL. Empty: the one of the system |
| `site_name`, `site_tagline` | `''` | Name and, for WordPress, tagline of the fake website. Empty: typical for the CMS |
| `content_language` | `'en'` | Language of the fake content, `en` or `de` |
| `openai_api_key` | `''` | Enables generated blog posts |
| `openai_base_url` | `'https://api.openai.com/v1'` | Any compatible service |
| `openai_model` | `'gpt-4o-mini'` | Model |
| `content_niche` | `''` | Topic of the generated posts |
| `auto_update` | `true` | Install new releases automatically. The switch in the admin panel has priority |
| `update_check_interval` | `10800` | Seconds between two update checks |

## Sending reports

**Web mode** (default) needs no setup: after a page has been delivered, the same PHP process sends waiting reports for up to ten seconds. This works on shared hosting.

**Cron mode** suits busy installations. Set `'queue_mode' => 'cron'` and add a cron job for the user PHP runs as:

```bash
*/5 * * * * php /var/www/honeypot-server/cli.php process-queue > /dev/null 2>&1
```

In both modes only one process sends at a time, and all waiting detections of an address become one report. The same run deletes old data, trims the log files and checks for updates.

If the API refuses the access key or cannot be reached, reports stay in the queue and are sent later. The pause between attempts grows to at most one hour. After 48 hours a report expires, because it would no longer describe a current attack. The dashboard shows when something is wrong.

When the API refuses a report because the address belongs to a verified crawler or is exempt for another reason, the honeypot puts it on the local whitelist for 7 days. Entries you add yourself never expire.

## Updates

New releases come from [GitHub](https://github.com/reportedip/honeypot-server/releases), automatically or under **Updates** in the admin panel:

```bash
php cli.php check-update
php cli.php update
php cli.php update --rollback
```

Run these commands as the user PHP runs as. The updater checks the archive (complete, undamaged, the version it claims to be), backs up the current files to `data/backups`, and replaces them. Your `config/config.php`, `data/` and `vendor/` are never touched, and neither is the configuration of your web server. If a file cannot be written, the previous version comes back. A rollback turns automatic updates off, otherwise the release would return with the next check.

In Docker the update lives in the container. After recreating it, build the image again: `git pull`, then `docker compose -f docker/docker-compose.yml up -d --build`.

## What it does

**Looks real.** Front page, posts, login, admin area, REST API, XML-RPC, feeds, sitemaps and the files of well-known plugins and themes answer like the chosen CMS, with its headers and error pages.

**Recognises attacks.** Every request passes a chain of analyzers:

- Injection: SQL, cross-site scripting, code, path traversal, server-side request forgery, encoding tricks
- Logins: brute force, credential stuffing, user enumeration, password reset abuse
- Known vulnerabilities in the CMS, its plugins and themes, and in foreign software such as SharePoint or VPN appliances, reported with their CVE ID. The admin panel lists the whole catalogue
- Uploads of malware and calls of webshells
- Searches for backups, configuration files and version numbers
- Spam in comments, forms, registrations and trackbacks
- Tools and bots by their headers and behaviour

**Leaves ordinary visitors alone.** People, search engines, feed readers, uptime monitors, link previews and WordPress pingbacks are not reported. A test checks this on all three systems.

**Keeps attackers busy.**

- **Honeytokens:** Fake `.env`, `.git/config`, `.git-credentials`, `.aws/credentials`, `.npmrc`, `docker-compose.yml`, copies of `wp-config.php`, other configuration files and SQL dumps contain credentials made for that one visitor. Whoever uses them later, from any address, is an attacker beyond doubt.
- **Invented database:** A leaked database password opens the fake Adminer and phpMyAdmin. The tables hold the next honeytokens, among them a login for the fake admin area.
- **Fake admin area:** Some logins succeed. Uploaded plugins and themes are stored as evidence and never run.
- **Webshell and database logins:** Known webshell names and database tools answer, and record what is entered.
- **Spider trap:** Paths that only appear in `robots.txt`, in the sitemap or in a hidden link. Only a bot that ignores the rules gets there.
- **Tarpit:** Time-based SQL injection gets the delay it hopes for.

Nothing an attacker sends is ever executed.

## Admin panel

The panel is at the address chosen during the installation. It shows attacks, visitors, captured payloads, used honeytokens and the addresses they link, and manages whitelist, fake content, webhooks and updates. It loads nothing from other servers.

After 5 wrong passwords an address is locked out for 15 minutes, and after 100 from all addresses together everybody is, except addresses on the whitelist. If that hits you, delete `data/login_attempts.json` on the server. Sessions are bound to the IP address, and every action is protected against cross-site requests. Captured payloads may be real malware: the panel shows them as text only, and downloads are your own risk.

**Webhooks** forward detections to your own systems, to Slack or Discord, or to AbuseIPDB. Formats, placeholders and signatures: [docs/webhooks.md](docs/webhooks.md).

## Command line

```bash
php cli.php stats                        # Attack statistics
php cli.php process-queue                # Send waiting reports, clean up
php cli.php cleanup --days 30            # Delete entries older than 30 days (default 90)
php cli.php whitelist-add <ip> [desc]    # Whitelist an IP address or network
php cli.php whitelist-remove <ip>
php cli.php whitelist-list
php cli.php test-api                     # Is the API reachable, does it refuse the key?
php cli.php check-update
php cli.php update [--rollback]
```

## Privacy

IP addresses are personal data. You are responsible for what your honeypot records and reports, see [DISCLAIMER.md](DISCLAIMER.md).

**Stored on your server** (SQLite, in `data/`): for attacks the IP address, time, requested address, user agent, form data and the result of the analysis; for other visitors the IP address, time, requested address and user agent; files and credentials submitted to the traps. All of it is deleted after `log_retention_days`.

**Sent to reportedIP**, only for detected attacks: IP address, category numbers and a comment that describes the attack. The request also carries your access key and the version of the honeypot. Whitelisted addresses are not reported.

**Other connections:** `api.github.com` and `codeload.github.com` for updates, the webhooks you create, and the AI service if you enter a key. The pages themselves load nothing from other servers.

## Development

```bash
php tests/run-tests.php                  # Unit tests, --filter Name for a selection
php tests/e2e-smoke.php                  # Starts a web server and requests real pages
tests/e2e-update.sh                      # Rehearses the self-update (needs Docker)
```

| Folder | Content |
|---|---|
| `public/index.php` | The only entry point |
| `src/Core`, `src/Network` | Request cycle, routing, real client address |
| `src/Detection` | Analyzers, honeytokens, vulnerability catalogue |
| `src/Trap`, `src/Profile`, `src/Content` | The fake website |
| `src/Api`, `src/Persistence` | Reports, webhooks, database |
| `src/Admin`, `src/Installer`, `src/Update` | Admin panel, setup, self-update |
| `templates` | HTML of panel and fake websites |

Contributions are welcome, see [CONTRIBUTING.md](CONTRIBUTING.md). Please report security problems as described in [SECURITY.md](SECURITY.md).

## License

[Business Source License 1.1](LICENSE). Production use is permitted, for companies as well. Not permitted are offering the software to third parties as a hosted or managed service and selling it as a commercial product. On 2030-03-01 the license changes to Apache 2.0.

The admin panel contains the font Outfit ([SIL Open Font License 1.1](https://openfontlicense.org)) and icons from Lucide (ISC License).

The software comes without any warranty. By using it you accept the [disclaimer](DISCLAIMER.md) ([deutsche Fassung](DISCLAIMER.md#deutsch)).

Author: Patrick Schlesinger, [reportedip.com](https://reportedip.com), [1@reportedip.com](mailto:1@reportedip.com)
