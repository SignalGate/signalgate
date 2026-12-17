<?php

declare(strict_types=1);

namespace SignalGate\Oss\Tests\Support;

/**
 * A local HTTP stub server in a subprocess (stub-server.php), so every test
 * drives the client's real transport. It records every request and answers
 * from its config:
 *
 * - answers: the answer to the n-th request (the last one repeats);
 * - by_path: per request path, the answer to the n-th request to it;
 * - big_body: the answer to a request whose body is over 64 KiB.
 *
 * An answer is ['status' => int, 'headers' => [[name, value], ...],
 * 'body' => text] (or 'body_b64', or 'raw_b64' for the exact bytes, then a
 * close), plus: delay_ms (before it is written), dribble_ms (the whole answer
 * a byte at a time), body_dribble_ms (the headers at once, the body a byte at
 * a time), head_only (the headers, then nothing), hold (nothing at all),
 * close (close without an answer), no_length (no Content-Length: the body
 * ends with the connection), keep_alive_then_close (a later request on the
 * same connection is closed unanswered). "$request_id" in a header value or
 * a body is the request's X-Request-Id.
 *
 * With SG_STUB_TRACE=1 in the environment, each stub traces its loop to its
 * stderr.txt (see stub-server.php), and its directory, a
 * sgoss-php-stub-* directory in the system's temporary directory, is kept
 * when it stops.
 */
final class Stub
{
    public const CHECK_ID = '019a7c2e-5b1f-7d3a-9c4e-2f6b8a1d3e57';

    public readonly int $port;
    public readonly string $url;
    /** @var resource */
    private $proc;
    /** @var resource */
    private $stdin;
    private string $dir;
    private bool $stopped = false;

    /** @param array<string, mixed> $config */
    private function __construct(array $config)
    {
        $this->dir = sys_get_temp_dir() . '/sgoss-php-stub-' . bin2hex(random_bytes(6));
        mkdir($this->dir, 0700);
        file_put_contents($this->dir . '/config.json', json_encode($config, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
        touch($this->dir . '/records.jsonl');
        $cmd = [PHP_BINARY, '-d', 'display_errors=stderr', '-d', 'error_reporting=-1', __DIR__ . '/stub-server.php',
            $this->dir . '/config.json', $this->dir . '/records.jsonl'];
        $proc = proc_open($cmd, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['file', $this->dir . '/stderr.txt', 'a']],
            $pipes);
        if (!is_resource($proc)) {
            throw new \RuntimeException('the stub server did not start');
        }
        $this->proc = $proc;
        $this->stdin = $pipes[0];
        $out = $pipes[1];
        $read = [$out];
        $w = $e = null;
        $line = '';
        if (stream_select($read, $w, $e, 10) === 1) {
            $line = (string) fgets($out);
        }
        fclose($out);
        if (preg_match('/^PORT ([0-9]+)$/', trim($line), $m) !== 1) {
            $this->stop();
            throw new \RuntimeException('the stub server did not report its port: ' . $line . $this->stderr());
        }
        $this->port = (int) $m[1];
        $host = $config['host'] ?? '127.0.0.1';
        $this->url = 'http://' . (str_contains($host, ':') ? '[' . $host . ']' : $host) . ':' . $this->port;
    }

    /** @param array<string, mixed> $config */
    public static function start(array $config): self
    {
        return new self($config);
    }

    /**
     * A stub that answers every request with $answers in turn (the last
     * repeats).
     *
     * @param array<string, mixed> ...$answers
     */
    public static function answering(array ...$answers): self
    {
        return new self(['answers' => $answers]);
    }

    /**
     * An answer: $status with exactly $headers (plus a Content-Length) and
     * $body.
     *
     * @param array<string, string>|list<array{0: string, 1: string}> $headers
     * @return array<string, mixed>
     */
    public static function answer(int $status, array $headers, string $body, array $more = []): array
    {
        $pairs = [];
        foreach ($headers as $k => $v) {
            $pairs[] = is_array($v) ? $v : [$k, $v];
        }
        return ['status' => $status, 'headers' => $pairs, 'body_b64' => base64_encode($body)] + $more;
    }

    /** @return array<string, string> */
    public static function jsonHeaders(): array
    {
        return ['Content-Type' => 'application/json; charset=utf-8', 'X-Request-Id' => '$request_id'];
    }

    /** A check verdict, echoing the request's X-Request-Id. */
    public static function verdict(string $action, ?string $envelopeError = null, array $more = []): array
    {
        $data = ['check_id' => self::CHECK_ID, 'action' => $action, 'processing_time_us' => 812];
        if ($envelopeError !== null) {
            $data['envelope_error'] = $envelopeError;
        }
        return self::answer(200, self::jsonHeaders(), (string) json_encode(['ok' => true, 'data' => $data]), $more);
    }

    /** A log's 202. */
    public static function accepted(array $more = []): array
    {
        return self::answer(202, self::jsonHeaders(), '{"ok":true}', $more);
    }

    /** $status with a SignalGate error body. */
    public static function error(int $status, string $code, string $message, array $more = []): array
    {
        $body = json_encode(['ok' => false, 'error' => ['code' => $code, 'message' => $message,
            'request_id' => '$request_id']], JSON_UNESCAPED_SLASHES);
        return self::answer($status, self::jsonHeaders(), (string) $body, $more);
    }

    /** A check answered block and a log 202. */
    public static function checkOrLog(): self
    {
        return self::start(['by_path' => ['/v1/check' => [self::verdict('block')], '/v1/log' => [self::accepted()]],
            'answers' => [self::accepted()]]);
    }

    /** @return list<StubRequest> the requests so far, in order */
    public function requests(): array
    {
        $out = [];
        $lines = file($this->dir . '/records.jsonl', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        foreach ($lines === false ? [] : $lines as $line) {
            $r = json_decode($line, true, 512, JSON_THROW_ON_ERROR);
            $out[] = new StubRequest((int) $r['n'], (int) $r['conn'], $r['method'], $r['path'], $r['headers'],
                (string) base64_decode($r['body_b64'], true));
        }
        return $out;
    }

    public function count(): int
    {
        return count($this->requests());
    }

    /** Wait until the stub has seen $n requests or $seconds have passed; whether it has. */
    public function waitFor(int $n, float $seconds): bool
    {
        $end = microtime(true) + $seconds;
        while ($this->count() < $n) {
            if (microtime(true) > $end) {
                return false;
            }
            usleep(5000);
        }
        return true;
    }

    public function stderr(): string
    {
        $s = @file_get_contents($this->dir . '/stderr.txt');
        return $s === false || $s === '' ? '' : "\nstub stderr: " . $s;
    }

    public function stop(): void
    {
        if ($this->stopped) {
            return;
        }
        $this->stopped = true;
        @fclose($this->stdin);
        $end = microtime(true) + 5;
        while (microtime(true) < $end) {
            $st = proc_get_status($this->proc);
            if (!$st['running']) {
                break;
            }
            usleep(2000);
        }
        if (proc_get_status($this->proc)['running']) {
            proc_terminate($this->proc, 9);
        }
        proc_close($this->proc);
        if (getenv('SG_STUB_TRACE') === '1') {
            // The trace (see stub-server.php) stays, with the config and the records.
            return;
        }
        foreach (['config.json', 'records.jsonl', 'stderr.txt'] as $f) {
            @unlink($this->dir . '/' . $f);
        }
        @rmdir($this->dir);
    }

    public function __destruct()
    {
        $this->stop();
    }

    /** An http URL on loopback that nothing listens on: a port drawn and released at once. */
    public static function closedPortUrl(): string
    {
        $s = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        if ($s === false) {
            throw new \RuntimeException('listen: ' . $errstr);
        }
        $name = (string) stream_socket_get_name($s, false);
        fclose($s);
        return 'http://127.0.0.1:' . substr($name, strrpos($name, ':') + 1);
    }
}
