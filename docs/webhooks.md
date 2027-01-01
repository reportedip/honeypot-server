# Webhooks

Besides reporting to reportedIP, the honeypot can forward every detection to your own systems (SIEM, log management, chat alerts, custom dashboards) or third-party abuse databases like **AbuseIPDB** in real time. Webhooks are managed in the admin panel under **Webhooks**.

## How It Works

- Each webhook is an HTTP(S) endpoint that receives a request for every matching detection
- HTTP method (`POST`/`PUT`/`PATCH`/`GET`), custom headers (e.g. API keys), and body format are configurable per endpoint
- Delivery happens after the trap response has been sent to the attacker, so webhooks never slow down the honeypot
- **Filters**: restrict a webhook to specific category IDs and/or analyzer names. Empty filters = all detections. When both filters are set, the webhook triggers when *either* one matches
- **Test button**: every webhook can be verified from the admin panel with a test delivery (`X-ReportedIP-Event: test`). Test deliveries use the loopback IP `127.0.0.1`, so abuse databases reject them instead of storing a real report
- Delivery status, timestamp, and consecutive failure count are shown per webhook
- A target that cannot be reached or answers with a server error three times in a row gets nothing for 15 minutes, then one new attempt. Detections in between are not sent to it later
- **Quick presets** in the admin form fill in URL, method, headers, and body template for AbuseIPDB, Slack, Discord, and generic JSON; just add your API key afterwards

## Body Formats

| Format | Description |
|---|---|
| `json` | Full structured detection payload, see below (default) |
| `form` | Flat key/value fields as `application/x-www-form-urlencoded` |
| `custom` | Free-form body template with placeholders that adapts to any third-party API |

## Template Placeholders

Available in custom body templates **and** in the endpoint URL (for GET-style APIs):

`{{ip}}`, `{{categories}}`, `{{abuseipdb_categories}}`, `{{comment}}`, `{{severity}}`, `{{analyzers}}`, `{{uri}}`, `{{method}}`, `{{user_agent}}`, `{{host}}`, `{{timestamp}}`, `{{version}}`, `{{event}}`

Each placeholder also exists as `{{name_url}}` (URL-encoded) and `{{name_json}}` (JSON-escaped). Multiple detections in one request are aggregated: categories are merged, severity is the maximum, comments are joined.

`{{abuseipdb_categories}}` automatically translates reportedIP category IDs to AbuseIPDB category IDs (IDs 1 to 23 are identical on both platforms; the CMS- and honeypot-specific IDs 24 to 63 map to their closest equivalent, e.g. *WP Login Brute Force* → *Brute-Force* + *Web App Attack*).

## Example: Reporting to AbuseIPDB

Use the **AbuseIPDB preset** in the admin form, or configure manually:

| Field | Value |
|---|---|
| URL | `https://api.abuseipdb.com/api/v2/report` |
| Method | `POST` |
| Body format | `custom` |
| Headers | `Key: YOUR_ABUSEIPDB_API_KEY`<br>`Accept: application/json` |
| Body template | `ip={{ip_url}}&categories={{abuseipdb_categories}}&comment={{comment_url}}` |

Note: AbuseIPDB accepts a report for the same IP only once every 15 minutes per reporter. The honeypot's built-in category cooldown (15 minutes by default) keeps duplicate submissions to a minimum; rejected duplicates show up as a delivery failure (`HTTP 429`) in the webhook status.

## Request Headers

| Header | Value |
|---|---|
| `Content-Type` | `application/json` (format `json`), `application/x-www-form-urlencoded` (format `form`); for `custom` it is derived from the rendered body and can be overridden via custom headers |
| `User-Agent` | `reportedip-honeypot-server/<version>` |
| `X-ReportedIP-Event` | `detection` or `test` |
| `X-ReportedIP-Signature` | `sha256=<HMAC>` (only when a secret is configured) |

Custom headers configured on the webhook override the defaults (e.g. a custom `Content-Type`).

## JSON Payload (body format `json`)

```json
{
  "event": "detection",
  "generated_at": "2026-06-12T14:00:00+00:00",
  "honeypot": {
    "name": "reportedip-honeypot-server",
    "version": "x.y.z",
    "host": "your-honeypot.example.com",
    "profile": "wordpress"
  },
  "request": {
    "ip": "203.0.113.50",
    "method": "POST",
    "uri": "/wp-login.php",
    "user_agent": "sqlmap/1.7"
  },
  "detections": [
    {
      "analyzer": "SqlInjection",
      "categories": [16, 45],
      "category_names": ["SQL Injection", "WP Database Injection"],
      "comment": "SQL injection attempt detected: ...",
      "severity": 85
    }
  ]
}
```

## Verifying Signatures

When a secret is configured, verify the integrity of each delivery by computing the HMAC over the raw request body:

```php
$expected = 'sha256=' . hash_hmac('sha256', $rawBody, $secret);
$valid = hash_equals($expected, $_SERVER['HTTP_X_REPORTEDIP_SIGNATURE'] ?? '');
```
