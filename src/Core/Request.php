<?php

declare(strict_types=1);

namespace ReportedIp\Honeypot\Core;

use ReportedIp\Honeypot\Detection\RequestInput;

/**
 * HTTP request wrapper.
 *
 * Encapsulates superglobals into an immutable object for safe passing
 * through the detection pipeline and trap rendering.
 */
final class Request
{
    private string $uri;
    private string $method;
    /** @var array<string, string> */
    private array $headers;
    private string $body;
    /** @var array<string, mixed> */
    private array $postData;
    /** @var array<string, string> */
    private array $queryParams;
    /** @var array<string, string> */
    private array $cookies;
    /** @var array<string, mixed> */
    private array $server;
    /** @var array<string, mixed> Raw $_FILES structure */
    private array $files;
    private string $ip;

    /**
     * @param array<string, mixed> $server
     * @param array<string, string> $queryParams
     * @param array<string, mixed> $postData
     * @param array<string, string> $cookies
     * @param string $body
     * @param array<string, mixed> $files Raw $_FILES structure.
     */
    public function __construct(
        array $server,
        array $queryParams = [],
        array $postData = [],
        array $cookies = [],
        string $body = '',
        array $files = []
    ) {
        $this->server = $server;
        $this->uri = (string) ($server['REQUEST_URI'] ?? '/');
        $this->method = strtoupper((string) ($server['REQUEST_METHOD'] ?? 'GET'));
        $this->headers = $this->extractHeaders($server);
        $this->body = $body;
        $this->postData = $postData;
        $this->queryParams = $queryParams;
        $this->cookies = $cookies;
        $this->files = $files;
        $this->ip = (string) ($server['REMOTE_ADDR'] ?? '0.0.0.0');
    }

    /**
     * Create a Request from PHP superglobals.
     */
    public static function fromGlobals(): self
    {
        $body = (string) file_get_contents('php://input');

        return new self(
            $_SERVER,
            $_GET,
            $_POST,
            $_COOKIE,
            $body,
            $_FILES
        );
    }

    /**
     * Get the full request URI including query string.
     */
    public function getUri(): string
    {
        return $this->uri;
    }

    /**
     * Get the path component without query string.
     *
     * Leading slashes are collapsed first: scanners request "//xmlrpc.php", and
     * parse_url() would read the first segment after "//" as a host name.
     */
    public function getPath(): string
    {
        $uri = preg_replace('#^/{2,}#', '/', $this->uri) ?? $this->uri;
        $path = parse_url($uri, PHP_URL_PATH);

        if (!is_string($path)) {
            // parse_url() gives up on some malformed URIs; cut by hand so the
            // path-based analyzers still see what was requested.
            $path = preg_split('/[?#]/', $uri, 2)[0] ?? '';
        }

        return $path !== '' ? $path : '/';
    }

    /**
     * Get the HTTP method (uppercase).
     */
    public function getMethod(): string
    {
        return $this->method;
    }

    /**
     * Get all HTTP request headers.
     *
     * @return array<string, string>
     */
    public function getHeaders(): array
    {
        return $this->headers;
    }

    /**
     * Get a single header value by name (case-insensitive).
     */
    public function getHeader(string $name): ?string
    {
        $lower = strtolower($name);
        foreach ($this->headers as $key => $value) {
            if (strtolower($key) === $lower) {
                return $value;
            }
        }
        return null;
    }

    /**
     * Get the raw request body.
     */
    public function getBody(): string
    {
        return $this->body;
    }

    /**
     * Get POST data.
     *
     * @return array<string, mixed>
     */
    public function getPostData(): array
    {
        return $this->postData;
    }

    /**
     * Get all query parameters.
     *
     * @return array<string, string>
     */
    public function getQueryParams(): array
    {
        return $this->queryParams;
    }

    /**
     * Get a single query parameter by name (null when absent or an array).
     */
    public function getQueryParam(string $name): ?string
    {
        $value = $this->queryParams[$name] ?? null;
        return is_scalar($value) ? (string) $value : null;
    }

    /**
     * Get a single POST field by name (null when absent or an array).
     */
    public function getPostParam(string $name): ?string
    {
        $value = $this->postData[$name] ?? null;
        return is_scalar($value) ? (string) $value : null;
    }

    /**
     * Query parameters flattened to strings; nested arrays become "a[b][0]".
     *
     * @return array<string, string>
     */
    public function getFlatQuery(): array
    {
        return self::flatten($this->queryParams);
    }

    /**
     * POST fields flattened to strings; nested arrays become "a[b][0]".
     *
     * @return array<string, string>
     */
    public function getFlatPost(): array
    {
        return self::flatten($this->postData);
    }

    /**
     * Uploaded files as a flat list, whatever nesting the form used.
     *
     * @return list<array{field: string, name: string, type: string, tmp_name: string, size: int}>
     */
    public function getFiles(): array
    {
        $list = [];
        foreach ($this->files as $field => $file) {
            if (!is_array($file) || !isset($file['name'])) {
                continue;
            }
            $names = is_array($file['name']) ? self::flatten($file['name']) : ['' => (string) $file['name']];
            $types = is_array($file['type'] ?? null) ? self::flatten($file['type']) : ['' => (string) ($file['type'] ?? '')];
            $tmps = is_array($file['tmp_name'] ?? null) ? self::flatten($file['tmp_name']) : ['' => (string) ($file['tmp_name'] ?? '')];
            $sizes = is_array($file['size'] ?? null) ? self::flatten($file['size']) : ['' => (string) ($file['size'] ?? '0')];

            foreach ($names as $key => $name) {
                if ($name === '') {
                    continue;
                }
                $list[] = [
                    'field'    => $key === '' ? (string) $field : $field . '[' . $key . ']',
                    'name'     => $name,
                    'type'     => $types[$key] ?? '',
                    'tmp_name' => $tmps[$key] ?? '',
                    'size'     => (int) ($sizes[$key] ?? 0),
                ];
            }
        }

        return $list;
    }

    /**
     * Whether a browser says this request was triggered by another website.
     *
     * Any page can embed a honeypot URL and make its visitors request it, so
     * such a request is no proof that the visitor is an attacker. Any client can
     * send the header too, so it counts only for what a page can really cause.
     * It can never cause a Referer that names our own host.
     */
    public function isCrossSite(): bool
    {
        return strtolower($this->getHeader('Sec-Fetch-Site') ?? '') === 'cross-site'
            && $this->isPossibleFromAnyPage()
            && !RequestInput::hasOwnReferer($this);
    }

    /**
     * Whether a page on another website can make a browser send this method and
     * content type. Everything else needs our consent (CORS); before it the
     * browser only asks with OPTIONS.
     */
    private function isPossibleFromAnyPage(): bool
    {
        $type = strtolower(trim(explode(';', $this->getContentType() ?? '', 2)[0]));

        return in_array($this->method, ['GET', 'HEAD', 'POST', 'OPTIONS'], true)
            && in_array($type, ['', 'application/x-www-form-urlencoded', 'multipart/form-data', 'text/plain'], true);
    }

    /**
     * The same visitor opening the front page: without the URL, the body and the
     * headers that a page on another website can choose.
     */
    public function withoutPageInput(): self
    {
        $server = array_diff_key($this->server, array_flip([
            'HTTP_REFERER', 'HTTP_ORIGIN', 'HTTP_ACCEPT_LANGUAGE', 'HTTP_CONTENT_LANGUAGE', 'HTTP_RANGE',
            'HTTP_CONTENT_TYPE', 'HTTP_CONTENT_LENGTH', 'CONTENT_TYPE', 'CONTENT_LENGTH',
            'HTTP_ACCESS_CONTROL_REQUEST_METHOD', 'HTTP_ACCESS_CONTROL_REQUEST_HEADERS',
        ]));
        $request = new self(
            ['REQUEST_URI' => '/', 'REQUEST_METHOD' => 'GET', 'HTTP_ACCEPT' => '*/*'] + $server,
            cookies: $this->cookies
        );
        $request->setIp($this->ip);

        return $request;
    }

    /**
     * @param array<int|string, mixed> $values
     * @return array<string, string>
     */
    private static function flatten(array $values, string $prefix = '', int $depth = 0): array
    {
        $flat = [];
        foreach ($values as $key => $value) {
            $name = $prefix === '' ? (string) $key : $prefix . '[' . $key . ']';
            if (is_array($value)) {
                if ($depth < 8) {
                    $flat += self::flatten($value, $name, $depth + 1);
                }
            } elseif (is_scalar($value)) {
                $flat[$name] = (string) $value;
            }
        }

        return $flat;
    }

    /**
     * Get all cookies.
     *
     * @return array<string, string>
     */
    public function getCookies(): array
    {
        return $this->cookies;
    }

    /**
     * Get the User-Agent string.
     */
    public function getUserAgent(): string
    {
        return $this->getHeader('User-Agent') ?? '';
    }

    /**
     * Get the resolved client IP address.
     */
    public function getIp(): string
    {
        return $this->ip;
    }

    /**
     * Set the resolved client IP address (called by IpResolver).
     */
    public function setIp(string $ip): void
    {
        $this->ip = $ip;
    }

    /**
     * Get the base URL (scheme + host) derived from the current request.
     */
    public function getBaseUrl(): string
    {
        $scheme = 'http';
        if ((!empty($this->server['HTTPS']) && $this->server['HTTPS'] !== 'off')
            || $this->getHeader('X-Forwarded-Proto') === 'https') {
            $scheme = 'https';
        }

        $host = $this->getHeader('Host') ?? 'localhost';

        return $scheme . '://' . $host;
    }

    /**
     * Get a value from the server parameters.
     */
    public function getServerParam(string $key): ?string
    {
        $value = $this->server[$key] ?? null;
        return $value !== null ? (string) $value : null;
    }

    /**
     * Check if this is a POST request.
     */
    public function isPost(): bool
    {
        return $this->method === 'POST';
    }

    /**
     * Check if this is a GET request.
     */
    public function isGet(): bool
    {
        return $this->method === 'GET';
    }

    /**
     * Get the Content-Type header value.
     */
    public function getContentType(): ?string
    {
        return $this->getHeader('Content-Type');
    }

    /**
     * Extract HTTP headers from $_SERVER array.
     *
     * @param array<string, mixed> $server
     * @return array<string, string>
     */
    private function extractHeaders(array $server): array
    {
        $headers = [];
        foreach ($server as $key => $value) {
            if (str_starts_with($key, 'HTTP_')) {
                $name = str_replace('_', '-', substr($key, 5));
                $name = implode('-', array_map('ucfirst', explode('-', strtolower($name))));
                $headers[$name] = (string) $value;
            }
        }

        // Also capture Content-Type and Content-Length
        if (isset($server['CONTENT_TYPE'])) {
            $headers['Content-Type'] = (string) $server['CONTENT_TYPE'];
        }
        if (isset($server['CONTENT_LENGTH'])) {
            $headers['Content-Length'] = (string) $server['CONTENT_LENGTH'];
        }

        return $headers;
    }
}
