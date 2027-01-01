#!/usr/bin/env bash
#
# Rehearses the self-update: an installation of an older release updates itself
# to the current working tree while visitors keep requesting pages.
#
# The unmodified updater of the old release does the work. It runs behind nginx
# and PHP-FPM with OPcache in a Docker network without internet access, where a
# second container plays api.github.com and the reportedIP API.
#
# Usage:   tests/e2e-update.sh [old tag]          (default: latest tag)
# Options: PHP_VERSION=8.3 tests/e2e-update.sh     (default: 8.4)
#          TRIGGER=cli tests/e2e-update.sh         (default: web, the auto-update)

set -euo pipefail
export MSYS_NO_PATHCONV=1

cd "$(dirname "$0")/.."
OLD=${1:-$(git describe --tags --abbrev=0)}
PHP_VERSION=${PHP_VERSION:-8.4}
TRIGGER=${TRIGGER:-web}
NEW=999.0.0
NAME=hp-update-$$
TMP=$(mktemp -d)
TMP=$(cygpath -m "$TMP" 2>/dev/null || echo "$TMP") # Git Bash on Windows

cleanup() {
    docker rm -f "$NAME-app" "$NAME-fake" >/dev/null 2>&1 || true
    docker network rm "$NAME" >/dev/null 2>&1 || true
    rm -rf "$TMP"
}
trap cleanup EXIT

echo "== $OLD -> working tree as $NEW, PHP $PHP_VERSION, trigger: $TRIGGER"

# --- Release archive, built like the one from GitHub ------------------------
mkdir "$TMP/app" "$TMP/fake" "$TMP/image"
git archive "$OLD" | tar -x -C "$TMP/app"
export GIT_INDEX_FILE="$TMP/index"
git read-tree HEAD
git add -A
git update-index --cacheinfo "100644,$(echo "$NEW" | git hash-object -w --stdin),VERSION"
git archive --format=zip --prefix=repo-abcdef/ -o "$TMP/fake/release.zip" "$(git write-tree)"
unset GIT_INDEX_FILE

# --- Fake api.github.com and reportedIP API ---------------------------------
# As slow as the real one: parallel update checks need the time to get in each
# other's way.
cat > "$TMP/fake/latest.php" <<PHP
<?php
usleep(400000);
header('Content-Type: application/json');
header('ETag: "rehearsal"');
if ((\$_SERVER['HTTP_IF_NONE_MATCH'] ?? '') === '"rehearsal"') { http_response_code(304); exit; }
echo '{"tag_name": "v$NEW", "zipball_url": "https://api.github.com/release.zip", "body": "Rehearsal", "published_at": "2030-01-01T00:00:00Z"}';
PHP
cat > "$TMP/fake/default.conf" <<'NGINX'
server {
    listen 80;
    listen 443 ssl;
    server_name api.github.com;
    ssl_certificate /fake/cert.pem;
    ssl_certificate_key /fake/key.pem;
    root /fake;
    limit_rate 500k;
    location /repos/ { include fastcgi_params; fastcgi_param SCRIPT_FILENAME /fake/latest.php; fastcgi_pass 127.0.0.1:9000; }
    location /report { default_type application/json; return 200 '{"success":true}'; }
}
NGINX
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=api.github.com" \
    -addext "subjectAltName=DNS:api.github.com" \
    -keyout "$TMP/fake/key.pem" -out "$TMP/fake/cert.pem" 2>/dev/null

# --- Old installation --------------------------------------------------------
cat > "$TMP/app/config/config.php" <<'PHP'
<?php
return [
    'api_key' => '0000000000000000000000000000000000000000000000000000000000000000',
    'api_url' => 'http://api.github.com/report',
    'cms_profile' => 'wordpress',
    'admin_path' => '/_hp_admin',
    'db_path' => __DIR__ . '/../data/honeypot.sqlite',
    'queue_mode' => 'web',
    'debug' => true,
    'whitelist_own_ip' => true,
    'trusted_proxies' => ['127.0.0.0/8'],
    'ca_bundle' => '/fake/cert.pem',
    'auto_update' => true,
    'update_check_interval' => 10800,
];
PHP

cat > "$TMP/image/fill.php" <<'PHP'
<?php
// Fill the database of the old release with its own code.
spl_autoload_register(static fn (string $c) => @include '/var/www/honeypot/src/' . strtr(substr($c, 20), '\\', '/') . '.php');
$path = '/var/www/honeypot/data/honeypot.sqlite';
(new ReportedIp\Honeypot\Persistence\Database($path))->initialize();
$pdo = new PDO('sqlite:' . $path);
$pdo->beginTransaction();
$log = $pdo->prepare('INSERT INTO honeypot_logs (ip, categories, comment, user_agent, request_uri, sent) VALUES (?, ?, ?, ?, ?, ?)');
for ($i = 0; $i < 50000; $i++) {
    $log->execute(["198.51.100." . $i % 250, '15,21', '[PathScanning] rehearsal', 'scanner', '/path-' . $i, $i < 49980 ? 1 : 0]);
}
$pdo->commit();
PHP

cat > "$TMP/image/load.sh" <<'SH'
#!/bin/sh
# Requests pages until /tmp/stop exists: "status|what is wrong|path"
n=$1
while [ ! -e /tmp/stop ]; do
    for path in / /wp-login.php /.env "/?s=test" /wp-json/wp/v2/users /nope /xmlrpc.php "/?id=1%20union%20select%201" /_hp_admin/login; do
        code=$(curl -s -m 20 -o /tmp/body-$n -w '%{http_code}' -H "X-Forwarded-For: 203.0.113.$((n * 20 + $(date +%s) % 20))" "http://127.0.0.1$path")
        bad=-
        grep -qE 'Fatal error|ReportedIp\\|Stack trace|<\?php' /tmp/body-$n && bad=leak
        [ -s /tmp/body-$n ] || bad=empty
        echo "$code|$bad|$path" >> /tmp/load-$n.log
    done
done
SH

cat > "$TMP/image/Dockerfile" <<'DOCKER'
ARG PHP_VERSION
FROM php:${PHP_VERSION}-fpm-alpine
RUN apk add --no-cache nginx curl libzip-dev $PHPIZE_DEPS \
    && docker-php-ext-install zip \
    && (php -m | grep -q "Zend OPcache" || docker-php-ext-install opcache) \
    && mv "$PHP_INI_DIR/php.ini-production" "$PHP_INI_DIR/php.ini"
COPY fill.php load.sh /
DOCKER
docker build -q --build-arg PHP_VERSION="$PHP_VERSION" -t "hp-update-test:$PHP_VERSION" "$TMP/image" >/dev/null

docker network create --internal "$NAME" >/dev/null
docker run -d --name "$NAME-fake" --network "$NAME" --network-alias api.github.com \
    -v "$TMP/fake:/fake:ro" -v "$TMP/fake/default.conf:/etc/nginx/http.d/default.conf:ro" \
    "hp-update-test:$PHP_VERSION" sh -c "php-fpm -D && exec nginx -g 'daemon off;'" >/dev/null
docker run -d --name "$NAME-app" --network "$NAME" \
    -v "$TMP/fake:/fake:ro" "hp-update-test:$PHP_VERSION" sleep 3600 >/dev/null
docker cp "$TMP/app" "$NAME-app:/var/www/honeypot" >/dev/null
docker cp docker/nginx.conf "$NAME-app:/etc/nginx/http.d/default.conf" >/dev/null
docker cp docker/php-fpm.conf "$NAME-app:/usr/local/etc/php-fpm.d/zz-custom.conf" >/dev/null

# --- The rehearsal -----------------------------------------------------------
docker exec -i -e OLD="${OLD#v}" -e NEW="$NEW" -e TRIGGER="$TRIGGER" "$NAME-app" sh -s <<'SH'
cd /var/www/honeypot
failed=0
check() { if [ "$1" = "$2" ]; then echo "  [PASS] $3"; else echo "  [FAIL] $3: expected '$2', got '$1'"; failed=1; fi; }
# Runs as the web user, like a cron job should
asweb() { su -s /bin/sh www-data -c "$1"; }
php_eval() { asweb "php -r '$1'"; }
page_status() { curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1$1"; }
last_check() { asweb "php -r '
    \$f = \"data/update_status.json\"; \$s = json_decode((string) @file_get_contents(\$f), true) ?: [];
    \$s[\"last_check_ts\"] = $1; file_put_contents(\$f, json_encode(\$s));'"; }
columns() { php_eval '$p = new PDO("sqlite:data/honeypot.sqlite"); echo implode(",", array_column($p->query("PRAGMA table_info(honeypot_logs)")->fetchAll(), "name"));'; }
load_report() { echo "  requests: $(cat /tmp/load-*.log | wc -l), server errors or leaks:"; grep -hE '^(5|000)|leak|empty' /tmp/load-*.log | grep -v '^30[12]' | sort | uniq -c | sed 's/^/    /'; }

chown -R www-data:www-data .
asweb "php /fill.php"
last_check "$(date +%s)"
php-fpm -D 2>/tmp/fpm.log; nginx
check "$(page_status /)" 200 "$OLD serves pages"

echo "-- update under load"
for n in 1 2 3 4 5 6; do sh /load.sh $n & done
sleep 2
start=$(date +%s)
if [ "$TRIGGER" = cli ]; then asweb "php cli.php check-update; php cli.php update" | sed 's/^/    /'; else last_check 0; fi
for i in $(seq 1 60); do
    [ "$(cat VERSION)" = "$NEW" ] && ! grep -q '"update_in_progress": *true' data/update_status.json && break
    # Parallel checks of releases up to 1.4.2 can spoil each other's update;
    # the next check three hours later tries again.
    [ $((i % 20)) = 0 ] && { echo "  not updated, next check"; last_check 0; }
    sleep 1
done
echo "  finished after $(($(date +%s) - start)) s"
sleep 5; touch /tmp/stop; wait
load_report
php -r '
    $s = json_decode(file_get_contents("data/update_status.json"), true);
    foreach ($s["history"] ?? [] as $h) { echo "  update run: ", $h["message"], "\n"; }
    foreach ($s["errors"] ?? [] as $e) { echo "  error: ", $e["message"], "\n"; }'

check "$(cat VERSION)" "$NEW" "the new release is installed"
check "$(ls -d "data/backups/backup-$OLD-"* >/dev/null 2>&1 && echo yes)" yes "there is a backup of $OLD"
check "$(find data/tmp -type f | wc -l)" 0 "no temporary files remain"
check "$(find . -name '*.new' | wc -l)" 0 "no half-copied files remain"
check "$(columns | grep -c severity)" 1 "the database has the new columns"
check "$(php -r '
    $zip = new ZipArchive(); $zip->open("/fake/release.zip");
    for ($i = 0; $i < $zip->numFiles; $i++) {
        $e = $zip->statIndex($i); $file = substr($e["name"], strlen("repo-abcdef/"));
        if ($file !== "" && !str_ends_with($file, "/") && @hash_file("crc32b", $file) !== sprintf("%08x", $e["crc"])) { echo $file, " "; }
    }')" "" "every file is identical to the release"

echo "-- new release"
for path in / /wp-login.php /.env /_hp_admin/login; do check "$(page_status "$path")" 200 "GET $path"; done
asweb "php cli.php process-queue" | sed 's/^/    /'
check "$?" 0 "process-queue runs"

echo "-- an installation cut off halfway repairs itself"
backups=$(ls data/backups)
rm src/Core/Router.php; echo "$OLD" > VERSION; last_check 0
sleep 3 # OPcache looks at file times every two seconds
check "$(page_status /)" 500 "a class is missing"
for i in $(seq 1 30); do [ "$(cat VERSION)" = "$NEW" ] && break; sleep 1; done
check "$(cat VERSION)" "$NEW" "the release is installed again"
check "$(page_status /)" 200 "GET /"
for b in $(ls data/backups); do echo "$backups" | grep -q "$b" || rm -r "data/backups/$b"; done

echo "-- rollback"
asweb "php cli.php update --rollback" | sed 's/^/    /'
check "$(cat VERSION)" "$OLD" "$OLD is back"
sleep 3 # OPcache looks at file times every two seconds
for path in / /wp-login.php /.env /_hp_admin/login; do check "$(page_status "$path")" 200 "GET $path"; done
asweb "php cli.php process-queue" >/dev/null; check "$?" 0 "process-queue runs"
last_check 0; for i in 1 2 3; do page_status / >/dev/null; sleep 1; done
check "$(cat VERSION)" "$OLD" "$OLD stays installed after the next check"

echo "-- PHP errors in the log"
grep -hoE '(PHP (Fatal|Parse|Warning|Deprecated)|reportedip-honeypot-server:).*' /tmp/fpm.log | sed 's/ on line.*//' | sort | uniq -c | sort -rn | head -20
exit $failed
SH
