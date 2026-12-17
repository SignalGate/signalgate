<?php

declare(strict_types=1);

/*
 * A local HTTP/1.1 stub server for the client's tests, run as a subprocess
 * (the client's curl calls block the test's own process):
 *
 *     php stub-server.php <config.json> <records.jsonl>
 *
 * It listens on the config's host (127.0.0.1 by default) at a free port,
 * prints "PORT <n>" on stdout, and serves until its stdin closes. Each
 * request is appended to the records file as one JSON line (its number, its
 * connection, method, path, headers and base64 body) before it is answered.
 * The answer is chosen from the config: "big_body" for a body over 64 KiB,
 * else the n-th of "by_path"[path] (by the requests to that path), else the
 * n-th of "answers" (the last one repeats). An answer is a status, headers
 * and a body, written at once, after a delay, a byte at a time, or never
 * (see Stub.php for its members). "$request_id" in a header value or a body
 * is the request's X-Request-Id.
 *
 * With SG_STUB_TRACE=1 in its environment it also writes to its stderr (the
 * test's stderr.txt, which Stub then keeps) each stream_select result, accept
 * and read, after the milliseconds since it started. It is off by default.
 */

if ($argc !== 3) {
    fwrite(STDERR, "usage: php stub-server.php <config.json> <records.jsonl>\n");
    exit(2);
}
$config = json_decode((string) file_get_contents($argv[1]), true, 512, JSON_THROW_ON_ERROR);
$records = fopen($argv[2], 'ab');
$host = $config['host'] ?? '127.0.0.1';
$addr = str_contains($host, ':') ? '[' . $host . ']' : $host;
$ctx = stream_context_create(['socket' => ['backlog' => 128]]);
$server = stream_socket_server('tcp://' . $addr . ':' . ($config['port'] ?? 0), $errno, $errstr,
    STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, $ctx);
if ($server === false) {
    fwrite(STDERR, "listen: $errstr\n");
    exit(1);
}
stream_set_blocking($server, false);
$name = stream_socket_get_name($server, false);
$port = (int) substr((string) $name, strrpos((string) $name, ':') + 1);
fwrite(STDOUT, "PORT $port\n");
fflush(STDOUT);
$tracing = getenv('SG_STUB_TRACE') === '1';
if ($tracing) {
    trace_line('PHP ' . PHP_VERSION . ' on ' . PHP_OS_FAMILY . ', listening on ' . $name);
}

/** @var array<int, array{sock: resource, in: string, out: list<array{0: int, 1: string}>, served: int, hold: bool, closing: bool}> $conns */
$conns = [];
$nextConn = 1;
$total = 0;
$byPath = [];

function now_ns(): int
{
    return hrtime(true);
}

/** Writes $line to stderr, after the milliseconds since the first line (SG_STUB_TRACE=1 only). */
function trace_line(string $line): void
{
    static $start = null;
    $start ??= hrtime(true);
    fwrite(STDERR, sprintf("%10.3f ms %s\n", (hrtime(true) - $start) / 1e6, $line));
}

/**
 * The names of $streams for the trace: stdin, the listener, or a
 * connection's number.
 *
 * @param list<resource> $streams
 * @param resource $server
 * @param array<int, array{sock: resource}> $conns
 */
function stream_names(array $streams, $server, array $conns): string
{
    $names = [];
    foreach ($streams as $st) {
        if ($st === STDIN) {
            $names[] = 'stdin';
        } elseif ($st === $server) {
            $names[] = 'listener';
        } else {
            foreach ($conns as $id => $c) {
                if ($c['sock'] === $st) {
                    $names[] = 'conn ' . $id;
                }
            }
        }
    }
    return '[' . implode(', ', $names) . ']';
}

function pick(array $config, string $path, int $total, array &$byPath, int $bodyLen): array
{
    if ($bodyLen > 65536 && isset($config['big_body'])) {
        return $config['big_body'];
    }
    if (isset($config['by_path'][$path])) {
        $byPath[$path] = ($byPath[$path] ?? 0) + 1;
        $list = $config['by_path'][$path];
        return $list[min($byPath[$path], count($list)) - 1];
    }
    $list = $config['answers'] ?? [['status' => 404, 'body' => '']];
    return $list[min($total, count($list)) - 1];
}

function render(array $a, string $rid): string
{
    if (isset($a['raw_b64'])) {
        return str_replace('$request_id', $rid, (string) base64_decode($a['raw_b64'], true));
    }
    $body = isset($a['body_b64']) ? (string) base64_decode($a['body_b64'], true) : (string) ($a['body'] ?? '');
    $body = str_replace('$request_id', $rid, $body);
    $status = (int) ($a['status'] ?? 200);
    $out = ($a['version'] ?? 'HTTP/1.1') . ' ' . $status . ' ' . ($a['reason'] ?? 'Stub') . "\r\n";
    $hasLength = false;
    foreach ($a['headers'] ?? [] as [$k, $v]) {
        $out .= $k . ': ' . str_replace('$request_id', $rid, (string) $v) . "\r\n";
        if (strtolower($k) === 'content-length') {
            $hasLength = true;
        }
    }
    if (!$hasLength && empty($a['no_length'])) {
        $out .= 'Content-Length: ' . strlen($body) . "\r\n";
    }
    if (!empty($a['no_length'])) {
        $out .= "Connection: close\r\n";
    }
    return $out . "\r\n" . $body;
}

function schedule(array &$c, array $a, string $rid): void
{
    $t = now_ns() + (int) ($a['delay_ms'] ?? 0) * 1_000_000;
    if (!empty($a['close'])) {
        $c['out'][] = [$t, "\0CLOSE"];
        return;
    }
    if (!empty($a['hold'])) {
        $c['hold'] = true;
        return;
    }
    $bytes = render($a, $rid);
    $gap = (int) ($a['dribble_ms'] ?? 0);
    $bodyGap = (int) ($a['body_dribble_ms'] ?? 0);
    if (!empty($a['head_only'])) {
        $head = substr($bytes, 0, (int) strpos($bytes, "\r\n\r\n") + 4);
        $c['out'][] = [$t, $head];
        $c['hold'] = true;
        return;
    }
    if ($gap > 0 || $bodyGap > 0) {
        $start = 0;
        if ($gap === 0) {
            $start = (int) strpos($bytes, "\r\n\r\n") + 4;
            $c['out'][] = [$t, substr($bytes, 0, $start)];
            $gap = $bodyGap;
        }
        for ($i = $start, $k = 0, $n = strlen($bytes); $i < $n; $i++, $k++) {
            $c['out'][] = [$t + $k * $gap * 1_000_000, $bytes[$i]];
        }
    } else {
        $c['out'][] = [$t, $bytes];
    }
    if (!empty($a['no_length']) || !empty($a['raw_b64'])) {
        $c['out'][] = [$t, "\0CLOSE"];
    }
}

/** Parse one complete request off the front of $c['in'], or null when it has not all arrived. */
function take_request(array &$c): ?array
{
    $end = strpos($c['in'], "\r\n\r\n");
    if ($end === false) {
        return null;
    }
    $head = substr($c['in'], 0, $end);
    $lines = explode("\r\n", $head);
    $first = explode(' ', array_shift($lines), 3);
    $headers = [];
    $length = 0;
    foreach ($lines as $line) {
        $colon = strpos($line, ':');
        if ($colon === false) {
            continue;
        }
        $k = substr($line, 0, $colon);
        $v = trim(substr($line, $colon + 1));
        $headers[] = [$k, $v];
        if (strtolower($k) === 'content-length') {
            $length = (int) $v;
        }
    }
    if (strlen($c['in']) < $end + 4 + $length) {
        return null;
    }
    $body = substr($c['in'], $end + 4, $length);
    $c['in'] = (string) substr($c['in'], $end + 4 + $length);
    return ['method' => $first[0] ?? '', 'path' => $first[1] ?? '', 'version' => $first[2] ?? '',
        'headers' => $headers, 'body' => $body];
}

while (true) {
    $read = [STDIN, $server];
    foreach ($conns as $c) {
        $read[] = $c['sock'];
    }
    $write = [];
    $wake = null;
    $now = now_ns();
    foreach ($conns as $c) {
        if ($c['out'] !== []) {
            if ($c['out'][0][0] <= $now) {
                $write[] = $c['sock'];
            } else {
                $wake = $wake === null ? $c['out'][0][0] : min($wake, $c['out'][0][0]);
            }
        }
    }
    $wait = $wake === null ? 200_000 : max(0, intdiv($wake - $now, 1000));
    $except = null;
    $n = @stream_select($read, $write, $except, 0, min($wait, 200_000));
    if ($n === false) {
        if ($tracing) {
            trace_line('select failed');
        }
        continue;
    }
    if ($tracing) {
        trace_line('select ' . $n . ': read ' . stream_names($read, $server, $conns) . ', write '
            . stream_names($write, $server, $conns));
    }
    foreach ($read as $r) {
        if ($r === STDIN) {
            $data = fread(STDIN, 8192);
            if ($tracing) {
                trace_line('read stdin: ' . ($data === false ? 'failed' : strlen($data) . ' bytes')
                    . (feof(STDIN) ? ', at its end' : ''));
            }
            if ($data === '' && feof(STDIN)) {
                exit(0);
            }
            continue;
        }
        if ($r === $server) {
            $s = @stream_socket_accept($server, 0);
            if ($tracing) {
                trace_line($s === false ? 'accept failed' : 'accept conn ' . $nextConn . ' from '
                    . stream_socket_get_name($s, true));
            }
            if ($s !== false) {
                stream_set_blocking($s, false);
                $conns[$nextConn] = ['sock' => $s, 'in' => '', 'out' => [], 'served' => 0, 'hold' => false,
                    'closing' => false, 'kaclose' => false];
                $nextConn++;
            }
            continue;
        }
        foreach ($conns as $id => &$c) {
            if ($c['sock'] !== $r) {
                continue;
            }
            $data = @fread($r, 65536);
            if ($tracing) {
                trace_line('read conn ' . $id . ': ' . ($data === false ? 'failed' : strlen($data) . ' bytes')
                    . (feof($r) ? ', at its end' : ''));
            }
            if ($data === '' || $data === false) {
                if (feof($r)) {
                    @fclose($r);
                    unset($conns[$id]);
                }
                break;
            }
            $c['in'] .= $data;
            while (($req = take_request($c)) !== null) {
                $total++;
                $c['served']++;
                $rid = '';
                foreach ($req['headers'] as [$k, $v]) {
                    if (strtolower($k) === 'x-request-id') {
                        $rid = $v;
                    }
                }
                fwrite($records, json_encode(['n' => $total, 'conn' => $id, 'method' => $req['method'],
                    'path' => $req['path'], 'version' => $req['version'], 'headers' => $req['headers'],
                    'body_b64' => base64_encode($req['body'])], JSON_UNESCAPED_SLASHES) . "\n");
                fflush($records);
                if ($c['kaclose']) {
                    $c['out'][] = [now_ns(), "\0CLOSE"];
                    break;
                }
                $a = pick($config, $req['path'], $total, $byPath, strlen($req['body']));
                if (!empty($a['keep_alive_then_close'])) {
                    $c['kaclose'] = true;
                }
                schedule($c, $a, $rid);
            }
            break;
        }
        unset($c);
    }
    $now = now_ns();
    foreach ($conns as $id => &$c) {
        while ($c['out'] !== [] && $c['out'][0][0] <= $now) {
            [$due, $bytes] = $c['out'][0];
            if ($bytes === "\0CLOSE") {
                @fclose($c['sock']);
                unset($conns[$id]);
                continue 2;
            }
            $w = @fwrite($c['sock'], $bytes);
            if ($w === false) {
                @fclose($c['sock']);
                unset($conns[$id]);
                continue 2;
            }
            if ($w < strlen($bytes)) {
                $c['out'][0][1] = substr($bytes, $w);
                break;
            }
            array_shift($c['out']);
        }
    }
    unset($c);
}
