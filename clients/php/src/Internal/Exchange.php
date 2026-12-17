<?php

declare(strict_types=1);

namespace SignalGate\Oss\Internal;

use SignalGate\Oss\CheckTimeoutException;
use SignalGate\Oss\Constants;
use SignalGate\Oss\HttpResponse;
use SignalGate\Oss\NetworkException;

/**
 * One POST attempt on its own curl handle, run by curl_exec (a check) or a
 * curl_multi loop (the log delivery): its one deadline, the 64 KiB cap on
 * the answer's body, the answer's status and headers, and what its curl
 * result means.
 *
 * @internal
 */
final class Exchange
{
    public readonly \CurlHandle $handle;

    /**
     * What has arrived of the answer. The curl callbacks hold it, not the
     * exchange, so the exchange, its handle and the callbacks make no
     * reference cycle and go as soon as the attempt is done.
     */
    private readonly \stdClass $in;
    /** Whether the halt (close()'s or flush()'s deadline), not the attempt's own timeout, bounds this attempt. */
    private bool $haltBound = false;
    private readonly int $timeoutMs;

    /**
     * The request's headers are not set here: they carry the API key, and
     * the caller sets them on {@see $handle} afterwards, so that no frame of
     * this constructor (which throws when curl refuses an option) or of
     * curl_setopt_array holds the key in a trace's arguments.
     *
     * @param bool              $reuse whether the attempt may take a kept-alive connection of the share and
     *                                 leave its own there (a log's); a check's never does
     * @param array<int, mixed> $extra further curl options (the tests' name resolution)
     */
    public function __construct(
        #[\SensitiveParameter] string $url,
        string $body,
        int $timeoutMs,
        ?int $haltAtNs,
        private readonly string $origin,
        \CurlShareHandle|\CurlSharePersistentHandle|null $share,
        bool $reuse,
        array $extra = [],
    ) {
        if ($haltAtNs !== null) {
            $left = intdiv($haltAtNs - hrtime(true), 1_000_000);
            if ($left < $timeoutMs) {
                $timeoutMs = max(1, $left);
                $this->haltBound = true;
            }
        }
        $this->timeoutMs = max(1, $timeoutMs);
        $in = new \stdClass();
        $in->answer = '';
        $in->truncated = false;
        $in->status = null;
        $in->headers = [];
        $in->headersDone = false;
        $this->in = $in;
        $h = curl_init();
        if ($h === false) {
            throw new NetworkException('network error calling ' . $origin . ': curl_init failed');
        }
        $this->handle = $h;
        $options = [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => $body,
            CURLOPT_HTTP_VERSION => CURL_HTTP_VERSION_1_1,
            CURLOPT_NOSIGNAL => true,
            CURLOPT_TIMEOUT_MS => $this->timeoutMs,
            CURLOPT_CONNECTTIMEOUT_MS => $this->timeoutMs,
            CURLOPT_LOW_SPEED_LIMIT => 1,
            CURLOPT_LOW_SPEED_TIME => max(1, intdiv($this->timeoutMs + 999, 1000)),
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS => 0,
            CURLOPT_NETRC => CURL_NETRC_IGNORED,
            CURLOPT_SUPPRESS_CONNECT_HEADERS => true,
            CURLOPT_HEADERFUNCTION => static fn (\CurlHandle $h, string $line): int => self::onHeader($in, $line),
            CURLOPT_WRITEFUNCTION => static fn (\CurlHandle $h, string $data): int => self::onBody($in, $data),
        ];
        if (defined('CURLOPT_PROTOCOLS_STR')) {
            $options[CURLOPT_PROTOCOLS_STR] = 'http,https';
        } else {
            $options[CURLOPT_PROTOCOLS] = CURLPROTO_HTTP | CURLPROTO_HTTPS;
        }
        if (defined('CURLOPT_HAPPY_EYEBALLS_TIMEOUT_MS')) {
            $options[CURLOPT_HAPPY_EYEBALLS_TIMEOUT_MS] = 300;
        }
        if ($reuse) {
            // A log reuses a kept-alive connection idle for less than 30 s,
            // under the server's 60 s idle timeout (PHP 8.1 cannot set it:
            // libcurl's 118 s holds there). libcurl sends the request again,
            // with the same headers and so the same X-Request-Id, on a new
            // connection when one it reused turns out closed before any
            // answer: a log the server had read is then answered 202 and,
            // when its envelope opened, not stored again.
            if (defined('CURLOPT_MAXAGE_CONN')) {
                $options[CURLOPT_MAXAGE_CONN] = 30;
            }
            // The pool keeps up to LOG_CONCURRENCY connections when an
            // attempt run alone (curl_exec) ends, as the delivery's
            // curl_multi loop does: libcurl's default of five would close
            // the oldest of the connections an earlier delivery left.
            $options[CURLOPT_MAXCONNECTS] = Constants::LOG_CONCURRENCY;
        } else {
            // No connection is reused: libcurl sends a request again, with
            // the same headers, when a kept-alive connection it reused turns
            // out closed before any answer, which would be a second attempt
            // of one check with one X-Request-Id (refused as a replay when
            // the server had read the first, and stored twice).
            $options[CURLOPT_FORBID_REUSE] = true;
            $options[CURLOPT_FRESH_CONNECT] = true;
        }
        if ($share !== null) {
            $options[CURLOPT_SHARE] = $share;
        }
        foreach ($extra as $k => $v) {
            $options[$k] = $v;
        }
        if (!curl_setopt_array($h, $options)) {
            throw new NetworkException('network error calling ' . $origin . ': the request could not be set up');
        }
        // The URL is set alone, by a call that cannot throw for it (the base
        // URL holds no NUL byte), so curl_setopt_array's frame, whose
        // arguments no attribute can hide, never holds it.
        if (!curl_setopt($h, CURLOPT_URL, $url)) {
            throw new NetworkException('network error calling ' . $origin . ': the request could not be set up');
        }
        if (defined('CURLOPT_QUICK_EXIT')) {
            // A name lookup the deadline cut off is left to end on its own
            // thread (which then frees itself), instead of being waited for
            // before the attempt ends (libcurl 8.14.1 waits inside
            // curl_exec): without it, a resolver that does not answer holds
            // check() and close() for as long as the system lookup takes,
            // whatever the deadline. PHP 8.3 and later have it
            // (with libcurl 7.87 or later); a libcurl too old for it at run
            // time refuses the option, which changes nothing else.
            curl_setopt($h, CURLOPT_QUICK_EXIT, true);
        }
    }

    private static function onHeader(\stdClass $in, string $line): int
    {
        if (preg_match('~^HTTP/[0-9.]+\s+([0-9]{3})~', $line, $m) === 1) {
            $in->status = (int) $m[1];
            $in->headers = [];
            $in->headersDone = false;
        } elseif (rtrim($line, "\r\n") === '') {
            // The blank line after a 1xx is followed by another status line.
            $in->headersDone = $in->status !== null && $in->status >= 200;
        } elseif (($colon = strpos($line, ':')) !== false && !$in->headersDone) {
            $name = strtolower(trim(substr($line, 0, $colon)));
            $value = trim(substr($line, $colon + 1));
            $in->headers[$name] = isset($in->headers[$name]) ? $in->headers[$name] . ', ' . $value : $value;
        }
        return strlen($line);
    }

    private static function onBody(\stdClass $in, string $data): int
    {
        $in->answer .= $data;
        if (strlen($in->answer) > Constants::MAX_ANSWER_BYTES) {
            // One byte past the cap is enough to know: abort the read.
            $in->truncated = true;
            $in->answer = '';
            return 0;
        }
        return strlen($data);
    }

    /**
     * The answer of a finished attempt whose curl result was $errno, or the
     * exception of an attempt that got none.
     *
     * @throws CheckTimeoutException|NetworkException
     */
    public function result(int $errno): HttpResponse
    {
        $in = $this->in;
        if ($errno === CURLE_OK && $in->status !== null) {
            return new HttpResponse($in->status, $in->headers, $in->answer);
        }
        if ($errno === CURLE_WRITE_ERROR && $in->truncated && $in->status !== null) {
            return new HttpResponse($in->status, $in->headers, null, true);
        }
        $error = $this->error($errno);
        if ($in->headersDone && $in->status !== null) {
            // The status and headers arrived; reading the body failed.
            return new HttpResponse($in->status, $in->headers, null, false, $error);
        }
        throw $error;
    }

    /** Whether $errno is this attempt cut off by the halt rather than by its own timeout. */
    public function haltedBy(int $errno): bool
    {
        return $errno === CURLE_OPERATION_TIMEDOUT && $this->haltBound;
    }

    /**
     * The answer of a finished attempt whose curl result was $errno, or of an
     * attempt still in flight at the halt ($errno null), when its final
     * status and headers arrived (a body the halt or an error cut off is the
     * answer's body error); null when no answer arrived.
     */
    public function answer(?int $errno): ?HttpResponse
    {
        $in = $this->in;
        if ($errno === null) {
            if (!$in->headersDone || $in->status === null) {
                return null;
            }
            return new HttpResponse($in->status, $in->headers, null, false, new NetworkException('cancelled calling '
                . $this->origin . ': the deadline of close() or flush() passed'));
        }
        try {
            return $this->result($errno);
        } catch (CheckTimeoutException|NetworkException) {
            return null;
        }
    }

    private function error(int $errno): CheckTimeoutException|NetworkException
    {
        if ($errno === CURLE_OPERATION_TIMEDOUT) {
            if ($this->haltBound) {
                return new NetworkException('cancelled calling ' . $this->origin . ': the deadline of close() or '
                    . 'flush() passed');
            }
            return new CheckTimeoutException('timed out after ' . $this->timeoutMs . ' ms calling ' . $this->origin);
        }
        if ($errno === CURLE_OK) {
            return new NetworkException('network error calling ' . $this->origin . ': no answer');
        }
        return new NetworkException('network error calling ' . $this->origin . ': ' . curl_strerror($errno)
            . ' (curl error ' . $errno . ')');
    }
}
