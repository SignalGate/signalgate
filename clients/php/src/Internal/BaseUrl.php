<?php

declare(strict_types=1);

namespace SignalGate\Oss\Internal;

use SignalGate\Oss\ConfigException;
use SignalGate\Oss\Constants;

/**
 * The base URL rule: the only two URLs a client calls, derived from the base
 * URL given to the client, plus the server's origin (scheme://host:port, the
 * scheme's default port filled in), the only form of the URL that log lines
 * and error messages carry.
 *
 * The base URL must be an absolute http or https URL with a host and without
 * user info, a query or a fragment. A path prefix is kept (a server behind a
 * reverse proxy at a sub-path); trailing slashes are stripped.
 *
 * No error message repeats the URL or any part of it, the scheme included,
 * so a password written into it is never printed:
 *
 * - A URL that holds an "@" anywhere is refused before it is parsed. Either
 *   it carries user info, or a password's unescaped "/", "?" or "#" ended the
 *   authority early: http://admin:2024/secret@localhost:8080 reads as host
 *   admin, port 2024 (the head of the password) and a path, with no user
 *   info, so a check of the parsed URL alone would accept it and send the API
 *   key there. An "@" of a path is written %40.
 * - A space, a control character, a backslash or a character outside ASCII
 *   is refused, so the host libcurl finds is the one written here.
 * - The text must start with http:// or https:// (in any case).
 * - A ":" in a host name outside the brackets of an IPv6 address, a host name
 *   of other characters than letters, digits, hyphens, dots and "_", and a
 *   port above 65535 are refused: http://alice:s3cret:8080, user info without
 *   its "@host", would otherwise be read with alice:s3cret as its host. A
 *   port of 0 is accepted, as the other clients do.
 *
 * @internal
 */
final class BaseUrl
{
    public const NOT_PRINTED = 'the URL is not printed, since it may hold a password';

    private function __construct(
        public readonly string $check,
        public readonly string $log,
        public readonly string $origin,
    ) {
    }

    public static function parse(#[\SensitiveParameter] mixed $baseUrl): self
    {
        if (!is_string($baseUrl) || trim($baseUrl) === '') {
            throw new ConfigException('baseUrl must be a non-empty string');
        }
        $raw = trim($baseUrl);
        if (str_contains($raw, '@')) {
            throw new ConfigException('baseUrl holds an "@", the mark of user info (user:password@), which is not '
                . 'allowed: the API key given to the client is the only credential. Write an "@" of a path as %40. '
                . 'The URL is not printed, since it may hold a password.');
        }
        if (preg_match('/[\x00-\x20\x7f\\\\]/', $raw) === 1) {
            throw new ConfigException('baseUrl holds a space, a control character or a backslash, which is not '
                . 'allowed; ' . self::NOT_PRINTED);
        }
        if (preg_match('/[\x80-\xff]/', $raw) === 1) {
            throw new ConfigException('baseUrl holds a character outside ASCII: write an international host name in '
                . 'its xn-- form and percent-encode the path; ' . self::NOT_PRINTED);
        }
        if (preg_match('~^(https?)://~i', $raw, $m) !== 1) {
            throw new ConfigException('baseUrl must be an absolute http or https URL: http://<host>[:<port>] or '
                . 'https://<host>[:<port>], with an optional path');
        }
        $scheme = strtolower($m[1]);
        $rest = substr($raw, strlen($m[0]));
        $authority = substr($rest, 0, strcspn($rest, '/?#'));
        if ($authority === '') {
            throw new ConfigException('baseUrl must include a host');
        }
        if ($authority[0] === '[') {
            $close = strpos($authority, ']');
            if ($close === false) {
                throw new ConfigException('baseUrl is not a valid URL; ' . self::NOT_PRINTED);
            }
            $host = substr($authority, 1, $close - 1);
            $after = substr($authority, $close + 1);
            if ($after !== '' && $after[0] !== ':') {
                throw new ConfigException('baseUrl has an invalid port; ' . self::NOT_PRINTED);
            }
            $port = $after === '' ? '' : substr($after, 1);
            if ($port !== '' && preg_match('/^[0-9]+\z/', $port) !== 1) {
                throw new ConfigException('baseUrl has an invalid port; ' . self::NOT_PRINTED);
            }
            $host = '[' . strtolower($host) . ']';
        } else {
            if (substr_count($authority, ':') > 1) {
                throw new ConfigException('baseUrl has a ":" in its host name, which only an IPv6 address in brackets '
                    . 'may hold (user info without its "@host"?); ' . self::NOT_PRINTED);
            }
            $colon = strpos($authority, ':');
            $host = $colon === false ? $authority : substr($authority, 0, $colon);
            $port = $colon === false ? '' : substr($authority, $colon + 1);
            if ($host === '') {
                throw new ConfigException('baseUrl must include a host');
            }
            if ($port !== '' && preg_match('/^[0-9]+\z/', $port) !== 1) {
                throw new ConfigException('baseUrl is not a valid URL; ' . self::NOT_PRINTED);
            }
            if (preg_match('/^[A-Za-z0-9._-]+\z/', $host) !== 1) {
                throw new ConfigException('baseUrl has a host name that is not a DNS name of letters, digits, hyphens, '
                    . 'dots and "_" or an IP address; ' . self::NOT_PRINTED);
            }
            $host = strtolower($host);
        }
        $port = ltrim($port, '0') === '' && $port !== '' ? '0' : ltrim($port, '0');
        if ($port !== '' && (strlen($port) > 5 || (int) $port > 65535)) {
            throw new ConfigException('baseUrl has a port above 65535; ' . self::NOT_PRINTED);
        }
        if (str_contains($raw, '?') || str_contains($raw, '#')) {
            throw new ConfigException('baseUrl must not carry a query or fragment');
        }
        if ($port === '') {
            $port = $scheme === 'https' ? '443' : '80';
        }
        $base = rtrim($raw, '/');
        return new self(
            $base . '/' . Constants::API_VERSION . '/check',
            $base . '/' . Constants::API_VERSION . '/log',
            $scheme . '://' . $host . ':' . $port,
        );
    }

    /** scheme://host:port of a URL the client calls, or "the server" when it does not split. */
    public static function originOf(#[\SensitiveParameter] string $url): string
    {
        if (preg_match('~^(https?)://(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._-]+)(?::([0-9]{1,5}))?(?:[/?#]|$)~i', $url, $m) !== 1) {
            return 'the server';
        }
        $scheme = strtolower($m[1]);
        $port = isset($m[3]) && $m[3] !== '' ? (string) (int) $m[3] : ($scheme === 'https' ? '443' : '80');
        return $scheme . '://' . strtolower($m[2]) . ':' . $port;
    }
}
