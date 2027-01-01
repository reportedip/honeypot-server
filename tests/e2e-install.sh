#!/usr/bin/env bash
#
# Installs the honeypot of docker/docker-compose.yml through the web installer
# and checks that it answers. Usage: tests/e2e-install.sh [base url]

set -euo pipefail
export MSYS_NO_PATHCONV=1
BASE=${1:-http://localhost:8098}
COMPOSE="docker compose -f $(dirname "$0")/../docker/docker-compose.yml"

# Nothing may leave the machine: no reports, no update check.
$COMPOSE exec -T honeypot sh -c 'echo "127.0.0.1 reportedip.com api.github.com" >> /etc/hosts'
for _ in $(seq 1 30); do curl -s "$BASE/" >/dev/null && break; sleep 1; done

TOKEN=$($COMPOSE exec -T honeypot sh -c 'cat data/setup-token.txt 2>/dev/null || true')
curl -s "$BASE/" \
    --data-urlencode "setup_token=$TOKEN" \
    --data 'api_key=not-a-real-key&cms_profile=wordpress&content_language=en&openai_model=' \
    --data 'admin_path=/e2e-panel&admin_password=only-for-this-test' >/dev/null

$COMPOSE exec -T honeypot test -f config/config.php
$COMPOSE exec -T honeypot test -f data/honeypot.sqlite
curl -sf "$BASE/" | grep '<html' >/dev/null
curl -sf "$BASE/.env" | grep DB_PASSWORD >/dev/null
curl -sf "$BASE/e2e-panel/login" | grep 'type="password"' >/dev/null
$COMPOSE exec -T -u www-data honeypot php -r '
    require "src/Core/Config.php"; require "src/Update/UpdateChecker.php"; require "src/Update/UpdateManager.php";
    $check = (new ReportedIp\Honeypot\Update\UpdateManager(ReportedIp\Honeypot\Core\Config::fromFile("config/config.php")))->preflightCheck();
    echo implode("\n", $check["errors"]), "\n"; exit($check["ok"] ? 0 : 1);'
echo "Installation works."
