<?php

declare(strict_types=1);

namespace SignalGate\Oss;

use SignalGate\Oss\Internal\BaseUrl;
use SignalGate\Oss\Internal\Exchange;
use SignalGate\Oss\Internal\Secret;

/**
 * The client's own transport, on ext-curl: one POST per attempt, over
 * HTTP/1.1, with one deadline over the whole call (resolving the name,
 * connecting with the other address family started 300 ms in, TLS and a
 * proxy tunnel, waiting for the answer and reading its body; on PHP 8.1 and
 * 8.2, which cannot set CURLOPT_QUICK_EXIT, a lookup the deadline cut off is
 * waited for before the attempt ends), at most
 * {@see Constants::MAX_ANSWER_BYTES} of the answer read, no redirect
 * followed, no compressed answer inflated (Accept-Encoding: identity), no
 * cookie and no .netrc. post() (a check's attempt) opens a connection of
 * its own and closes it after the answer, so libcurl never sends it twice.
 * The client's log delivery reuses kept-alive connections, and libcurl
 * sends a log again, with the same X-Request-Id, on a new connection when
 * the one it reused turns out closed before any answer. The DNS cache, the
 * TLS sessions and the kept-alive connections are shared by the attempts of
 * a transport, and on PHP 8.5 and later, in the CLI or where pcntl is not
 * loaded, by every transport of the process, across a php-fpm worker's
 * requests; a child of pcntl_fork uses none of its parent's.
 *
 * It sends Authorization: Bearer <apiKey>, Content-Type and Accept
 * application/json, Accept-Encoding: identity, the User-Agent and the
 * attempt's X-Request-Id. libcurl reads the proxy variables itself:
 * http_proxy (in lower case only), HTTPS_PROXY or https_proxy, ALL_PROXY and
 * NO_PROXY. On Windows, whose variable names ignore case, an http:// URL in
 * a CGI request goes through no proxy (see {@see proxyEnvironmentIgnored()}).
 * TLS is verified with PHP's and libcurl's CA settings (curl.cainfo or the
 * system's store); there is no option to weaken it. It never logs.
 *
 * The API key is kept beside the object, not in it: no dump or serialisation
 * of a transport shows it.
 */
final class HttpTransport implements Transport
{
    /** The pid of the process that obtained the process's persistent share (PHP 8.5 and later), or null. */
    private static ?int $persistentPid = null;
    private readonly string $userAgent;
    private \CurlShareHandle|\CurlSharePersistentHandle|null $share = null;
    private int $pid;
    /** @var array<int, mixed> further curl options, which only the tests set (a name resolution) */
    private array $extra = [];

    public function __construct(#[\SensitiveParameter] string $apiKey, string $userAgent)
    {
        if ($apiKey === '' || preg_match('/^[\x21-\x7e]+\z/', $apiKey) !== 1) {
            throw new ConfigException('apiKey must be non-empty visible ASCII, with no space or control character');
        }
        if (preg_match('/^[\x20-\x7e]*\z/', $userAgent) !== 1) {
            throw new ConfigException('userAgent must be printable ASCII');
        }
        Secret::put($this, $apiKey);
        $this->userAgent = $userAgent;
        $this->pid = (int) getmypid();
    }

    /**
     * One POST attempt, blocking until the answer, the attempt's timeout or
     * $options->haltAtNs: an attempt the halt cuts off ends at about it.
     *
     * @throws CheckTimeoutException|NetworkException when no answer arrived
     */
    public function post(#[\SensitiveParameter] string $url, string $body, PostOptions $options): HttpResponse
    {
        $x = $this->exchange($url, $body, $options);
        curl_exec($x->handle);
        return $x->result(curl_errno($x->handle));
    }

    /**
     * The attempt post() runs, for a caller that runs it in a curl_multi
     * loop (the client's log delivery). With $reuse (a log's attempt) it may
     * take a kept-alive connection of the share and leaves its own there.
     *
     * @internal
     */
    public function exchange(
        #[\SensitiveParameter] string $url,
        string $body,
        PostOptions $options,
        bool $reuse = false,
    ): Exchange {
        if (preg_match('/^[A-Za-z0-9._-]{1,64}\z/', $options->requestId) !== 1) {
            throw new ConfigException('the request id must be 1 to 64 characters of [A-Za-z0-9._-]');
        }
        $pid = (int) getmypid();
        if ($pid !== $this->pid) {
            // A child of pcntl_fork shares nothing of the parent's handles:
            // not its DNS cache, its TLS sessions or its connections.
            $this->pid = $pid;
            $this->share = null;
        }
        if ($this->share === null) {
            $this->share = self::newShare($pid);
        }
        $origin = BaseUrl::originOf($url);
        $extra = $this->extra;
        if (self::proxyEnvironmentIgnored(PHP_OS_FAMILY, getenv('REQUEST_METHOD', true) !== false, $url)) {
            // An empty proxy is libcurl's "no proxy", the environment's included.
            $extra += [CURLOPT_PROXY => ''];
        }
        $x = new Exchange($url, $body, $options->timeoutMs, $options->haltAtNs, $origin, $this->share, $reuse, $extra);
        // The headers, the API key among them, are set last and alone, by a
        // call that cannot throw for a list of strings: no function that can
        // throw is ever given the key once the client is built, so no frame
        // of a trace holds it, on any PHP version, whichever option curl
        // refused above.
        if (!curl_setopt($x->handle, CURLOPT_HTTPHEADER, $this->headerLines($options->requestId))) {
            throw new NetworkException('network error calling ' . $origin . ': the request could not be set up');
        }
        return $x;
    }

    public function close(): void
    {
        $this->share = null;
    }

    /** @return array<string, string> */
    public function __debugInfo(): array
    {
        return ['userAgent' => $this->userAgent, 'apiKey' => '[redacted]'];
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new \LogicException('an HttpTransport cannot be serialised: it holds the API key');
    }

    /** @param array<mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \LogicException('an HttpTransport cannot be unserialised');
    }

    public function __toString(): string
    {
        return 'SignalGate\Oss\HttpTransport(' . $this->userAgent . ')';
    }

    private function __clone()
    {
    }

    /** @return list<string> */
    private function headerLines(string $requestId): array
    {
        return [
            'Authorization: Bearer ' . Secret::get($this),
            'Content-Type: application/json',
            'Accept: application/json',
            'Accept-Encoding: identity',
            'User-Agent: ' . $this->userAgent,
            'X-Request-Id: ' . $requestId,
            // No "Expect: 100-continue" wait on a large body.
            'Expect:',
        ];
    }

    /**
     * Whether an attempt to $url goes through no proxy, whatever the proxy
     * variables say, on the OS family $os (PHP_OS_FAMILY), $cgi telling
     * whether REQUEST_METHOD is in the process's own environment: on
     * Windows, in a CGI request, to an http:// URL. A CGI server puts a
     * request's Proxy header in the environment as HTTP_PROXY, and Windows
     * does not tell that name from http_proxy, which libcurl reads; so there
     * the HTTP proxy variable is not used, as neither Go's net/http nor
     * Python's urllib uses it in a CGI request. ALL_PROXY goes with it,
     * since an empty CURLOPT_PROXY turns off every proxy. FastCGI passes a
     * request's headers as parameters, not in the environment, and no header
     * can set HTTPS_PROXY, so an https:// URL keeps its proxy.
     *
     * @internal
     */
    public static function proxyEnvironmentIgnored(string $os, bool $cgi, #[\SensitiveParameter] string $url): bool
    {
        return $os === 'Windows' && $cgi && strncasecmp($url, 'http://', 7) === 0;
    }

    /**
     * Whether the transports may use the process's persistent share
     * (curl_share_init_persistent, PHP 8.5 and later) under the SAPI $sapi:
     * only where the pid that guards it from a forked child lives as long as
     * the share (the CLI, whose statics last the whole process), or where no
     * child can be forked (no pcntl_fork). php-fpm, mod_php and php -S reset
     * the statics at each request's end while the share stays, so a child
     * forked early in a later request would take its parent's share, with
     * the parent's connections.
     *
     * @internal
     */
    public static function persistentShareSafe(string $sapi, bool $persistentExists, bool $forkExists): bool
    {
        return $persistentExists && ($sapi === 'cli' || !$forkExists);
    }

    /**
     * The DNS cache, TLS sessions and kept-alive connections the attempts
     * share, in the process $pid. Where {@see persistentShareSafe()} allows
     * it, it is the process's persistent share, kept across a php-fpm
     * worker's requests, but only in the process that first obtained it: a
     * child of pcntl_fork that asked for it again would get its parent's,
     * with the parent's connections. Elsewhere, and in a child, each
     * transport has a share of its own.
     */
    private static function newShare(int $pid): \CurlShareHandle|\CurlSharePersistentHandle
    {
        $persistent = self::persistentShareSafe(PHP_SAPI, function_exists('curl_share_init_persistent'),
            function_exists('pcntl_fork'));
        if ($persistent && (self::$persistentPid ?? $pid) === $pid) {
            self::$persistentPid = $pid;
            return curl_share_init_persistent([CURL_LOCK_DATA_DNS, CURL_LOCK_DATA_SSL_SESSION, CURL_LOCK_DATA_CONNECT]);
        }
        $sh = curl_share_init();
        curl_share_setopt($sh, CURLSHOPT_SHARE, CURL_LOCK_DATA_DNS);
        curl_share_setopt($sh, CURLSHOPT_SHARE, CURL_LOCK_DATA_SSL_SESSION);
        if (defined('CURL_LOCK_DATA_CONNECT')) {
            // PHP 8.1 to 8.3 define it only with libcurl 7.57 or later.
            curl_share_setopt($sh, CURLSHOPT_SHARE, CURL_LOCK_DATA_CONNECT);
        }
        return $sh;
    }
}
