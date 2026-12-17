<?php

declare(strict_types=1);

namespace SignalGate\Oss\Tests;

use SignalGate\Oss\Internal\Shutdown;
use SignalGate\Oss\Tests\Support\ClientTestCase;
use SignalGate\Oss\Tests\Support\Stub;
use SignalGate\Oss\Tests\Support\StubRequest;

/**
 * The shutdown function at the end of a script that a fatal error ended, or
 * that a fatal error or exit() cut off inside flush() or close(): it raises
 * memory_limit after an out-of-memory error, delivers every event or counts
 * its drop, and leaves the shutdown functions registered after it to run.
 *
 * On a PHP that ends at an out-of-memory error with exit code 1 and runs no
 * shutdown function (the PHP 8.1 builds that carry the end-of-life
 * mitigation of CVE-2026-109618 and CVE-2026-109619, in deb.sury.org's php8.1
 * from 8.1.34-9, and, judged from its one-line symptom, the PHP 8.1 that
 * setup-php installs on ubuntu-24.04), each out-of-memory case asserts that
 * end instead of a delivery ({@see ClientTestCase::endedAtOutOfMemory()}).
 */
final class ShutdownTest extends ClientTestCase
{
    /**
     * A shutdown function of the application, registered after the client's
     * (which log() registers): it prints memory_limit, the memory in use, the
     * start of the last error's message and the client's counters.
     */
    private const LATER = 'register_shutdown_function(static function (): void { echo "\nLATER memory_limit=", '
        . 'ini_get("memory_limit"), " usage=", memory_get_usage(true), '
        . '" last=", json_encode(substr(error_get_last()["message"] ?? "", 0, 40), JSON_INVALID_UTF8_SUBSTITUTE), '
        . '" metrics=", json_encode($GLOBALS["c"]->metrics()->snapshotFlat()), "\n"; });';

    /** A client of $argv[1] in $GLOBALS["c"] that has queued one event, then LATER. */
    private const LOGGED = '$GLOBALS["c"] = new Client($argv[1], "sgk_test-placeholder", logger: new DiscardLogger());'
        . '$GLOBALS["c"]->log(new Event("u_end", "198.51.100.7", "m"));' . self::LATER;

    /** -d settings: errors on stderr, and no backtrace of a fatal error (PHP 8.1 to 8.4 give none). */
    private const QUIET = ['display_errors' => 'stderr', 'log_errors' => '0', 'fatal_error_backtraces' => '0'];

    /** The end of a script that fills its 16 MiB of memory with $fill (an expression of $i) until it runs out. */
    private static function outOfMemory(string $fill): string
    {
        return 'ini_set("memory_limit", "16M"); $a = []; $i = 0; while (true) { $a[] = ' . $fill . '; $i++; }';
    }

    /**
     * What LATER printed; it fails when LATER did not run.
     *
     * @return array{limit: string, usage: int, last: string, metrics: array<string, int>}
     */
    private static function later(string $out, string $label): array
    {
        self::assertSame(1, preg_match('/^LATER memory_limit=(\S*) usage=(\d+) last=("(?:[^"\\\\]|\\\\.)*") metrics=(.*)$/m', $out, $m),
            $label . ': LATER did not run');
        return ['limit' => $m[1], 'usage' => (int) $m[2], 'last' => json_decode($m[3]), 'metrics' => json_decode($m[4], true)];
    }

    /**
     * After an out-of-memory fatal error the queue is delivered, and a
     * shutdown function registered after the client's reads memory_limit
     * 8 MiB above the larger of the exhausted limit and the memory in use
     * (which one registered before the client's prints), or PHP 8.5's
     * max_memory_limit where that is lower, with no warning and the fatal
     * error still the last error. A -1 that an earlier shutdown function
     * set is kept.
     */
    public function testAnOutOfMemoryEndRaisesTheLimit(): void
    {
        $earlier = static fn (string $do): string => 'register_shutdown_function(static function (): void { ' . $do . ' });';
        $usage = $earlier('echo "\nEARLIER usage=", memory_get_usage(true), "\n";');
        $cases = [
            'the larger of the limit and the memory in use' => [$usage, [], null],
            'an earlier -1' => [$earlier('ini_set("memory_limit", "-1");'), [], '-1'],
        ];
        if (ini_get('max_memory_limit') !== false) {
            $cases['max_memory_limit 20M'] = [$usage, ['memory_limit' => '16M', 'max_memory_limit' => '20M'], '20971520'];
        }
        foreach ($cases as $name => [$before, $ini, $limit]) {
            $s = $this->stubAnswering(Stub::accepted());
            [$code, $out] = self::runChild($before . self::LOGGED . self::outOfMemory('str_repeat("x", 1 << 20)'), $ini + self::QUIET,
                [$s->url]);
            $label = $name . ': exit ' . $code . ': ' . $out . $s->stderr();
            if (self::endedAtOutOfMemory($code, $out)) {
                self::assertSame(0, $s->count(), $label);
                continue;
            }
            self::assertSame(255, $code, $label);
            self::assertSame(1, $s->count(), $label);
            self::assertStringNotContainsString('Failed to set', $out, $label);
            $later = self::later($out, $label);
            self::assertSame([], $later['metrics'], $label);
            self::assertStringStartsWith('Allowed memory size of 16777216 bytes', $later['last'], $label);
            if ($limit === null) {
                self::assertSame(1, preg_match('/^EARLIER usage=(\d+)$/m', $out, $m), $label);
                $limit = (string) (max(16777216, (int) $m[1]) + Shutdown::MEMORY_MARGIN_BYTES);
            }
            self::assertSame($limit, $later['limit'], $label);
        }
    }

    /**
     * A fatal error inside the delivery (here in the logger: out of memory,
     * or the time limit) cuts a flush() or a close() off: every event it had
     * not finished is still queued, and the shutdown function ends each one
     * exactly once. At the first retry's debug line, with events in flight,
     * in their backoff and never tried, all 20 are sent (one whose attempt
     * was cut off in flight is sent again) and none is dropped; at a
     * refusal's WARNING the refused event is not sent again; at close()'s
     * first drop of an event its deadline left, the other eleven are
     * counted closed by the shutdown function's close.
     */
    public function testAFatalErrorInsideFlushOrCloseEndsEveryEventOnce(): void
    {
        $child = <<<'PHP'
            final class Stall implements SignalGate\Oss\Logger
            {
                private bool $done = false;

                public function __construct(private readonly string $how, private readonly string $at)
                {
                }

                public function log(string $level, string $message, array $context = []): void
                {
                    if ($this->done || !str_contains($message, $this->at)) {
                        return;
                    }
                    $this->done = true;
                    if ($this->how === 'time') {
                        set_time_limit(1);
                        while (true) {
                        }
                    }
                    if ($this->how === 'close, then memory') {
                        // Returns at once: the delivery that runs ends as it.
                        $GLOBALS["c"]->close();
                    }
                    ini_set('memory_limit', '16M');
                    $a = [];
                    $i = 0;
                    while (true) {
                        $a[$i >> 12][($i >> 6) & 63][] = str_repeat('x', 10);
                        $i++;
                    }
                }
            }
            final class SecondIs503 implements Transport
            {
                private int $n = 0;
                /** @var list<string> the user_id of each event answered 202 */
                public array $sent = [];

                public function post(string $url, string $body, PostOptions $options): HttpResponse
                {
                    if (++$this->n === 2) {
                        return new HttpResponse(503, [], '');
                    }
                    $this->sent[] = json_decode($body, true)['user_id'];
                    return new HttpResponse(202, [], '');
                }

                public function close(): void
                {
                }
            }
            [$how, $call, $transport, $at, $events, $timeoutMs] = array_slice($argv, 2);
            $GLOBALS["t"] = $transport === 'injected' ? new SecondIs503() : null;
            $GLOBALS["c"] = new Client($argv[1], "sgk_test-placeholder", logTimeoutMs: (int) $timeoutMs, logMaxRetries: 100,
                logRetryBaseMs: 1, transport: $GLOBALS["t"], logger: new Stall($how, $at));
            for ($i = 0; $i < (int) $events; $i++) {
                $GLOBALS["c"]->log(new Event("u" . $i, "198.51.100.7", "m"));
            }
            PHP . self::LATER . 'register_shutdown_function(static function (): void { echo "SENT ", '
            . 'json_encode($GLOBALS["t"]?->sent), "\n"; }); $GLOBALS["c"]->$call(); echo "RETURNED\n";';
        $retried = [[Stub::accepted(), Stub::error(503, 'INTERNAL_ERROR', 'x'), Stub::accepted()], 20, '5000', []];
        $cases = [
            ['memory', 'flush', 'own', 'retrying', ...$retried],
            ['time', 'close', 'own', 'retrying', ...$retried],
            ['time', 'flush', 'injected', 'retrying', ...$retried],
            ['memory', 'close', 'injected', 'retrying', ...$retried],
            ['close, then memory', 'flush', 'own', 'retrying', ...$retried],
            ['memory', 'flush', 'own', 'refused it', [Stub::error(400, 'VALIDATION_FAILED', 'x')], 1, '5000',
                ['log_dropped_total{reason="rejected"}' => 1]],
            ['memory', 'close', 'own', 'reason=closed', [['hold' => true]], 12, '100', ['log_dropped_total{reason="closed"}' => 12]],
        ];
        foreach ($cases as [$how, $call, $transport, $at, $answers, $events, $timeoutMs, $want]) {
            $s = $this->stubAnswering(...$answers);
            [$code, $out] = self::runChild($child, self::QUIET, [$s->url, $how, $call, $transport, $at, (string) $events, $timeoutMs]);
            $label = $how . ' inside ' . $call . '() at "' . $at . '", ' . $transport . ' transport: exit ' . $code . ': ' . $out
                . $s->stderr();
            self::assertStringNotContainsString('RETURNED', $out, $label);
            self::assertStringContainsString($how === 'time' ? 'Maximum execution time of 1 second' : 'Allowed memory size of', $out, $label);
            if ($how !== 'time' && self::endedAtOutOfMemory($code, $out)) {
                continue;
            }
            self::assertSame(255, $code, $label);
            self::assertSame($want, self::later($out, $label)['metrics'], $label);
            if ($want === []) {
                // Every event was sent: the server, or the injected transport, got each one.
                self::assertSame(1, preg_match('/^SENT (.*)$/m', $out, $m), $label);
                $got = $transport === 'own' ? array_map(static fn (StubRequest $r): string => json_decode($r->body, true)['user_id'],
                    $s->requests()) : json_decode($m[1], true);
                $got = array_values(array_unique($got));
                sort($got, SORT_NATURAL);
                self::assertSame(array_map(static fn (int $i): string => 'u' . $i, range(0, $events - 1)), $got, $label);
            }
            if ($at === 'refused it') {
                self::assertSame(1, $s->count(), $label . ': the refused event is not sent again');
            }
        }
    }

    /**
     * An exit() inside a delivery (here the logger's, at the first retry)
     * unwinds it with no finally block run, so the delivery stays marked as
     * running: the shutdown function clears the mark and delivers the rest
     * of the queue of the client the script still holds.
     */
    public function testAnExitInsideADeliveryLeavesTheQueueToTheShutdownFunction(): void
    {
        [$code, $out] = self::runChild('final class Seq implements Transport { public int $posts = 0; public function post(string $url,'
            . ' string $body, PostOptions $options): HttpResponse { return new HttpResponse(++$this->posts === 1 ? 503 : 202, [], ""); }'
            . ' public function close(): void { } }'
            . 'final class ExitAt implements SignalGate\Oss\Logger { public function log(string $level, string $message,'
            . ' array $context = []): void { if (str_contains($message, "retrying")) { exit(3); } } }'
            . '$GLOBALS["t"] = new Seq(); $GLOBALS["c"] = new Client("http://127.0.0.1:1", "sgk_test-placeholder", logRetryBaseMs: 1,'
            . ' transport: $GLOBALS["t"], logger: new ExitAt()); for ($i = 0; $i < 3; $i++) { $GLOBALS["c"]->log(new Event("u" . $i,'
            . ' "198.51.100.7", "m")); } register_shutdown_function(static function (): void { echo "\nLATER posts ",'
            . ' $GLOBALS["t"]->posts, "\n"; }); $GLOBALS["c"]->flush();');
        $label = 'exit ' . $code . ': ' . $out;
        self::assertSame(3, $code, $label);
        self::assertStringContainsString('LATER posts 4', $out, $label);
    }

    /**
     * A client that never queues an event leaves the shutdown function
     * alone: none is registered and the list stays empty.
     */
    public function testAClientThatNeverLogsLeavesTheShutdownFunctionAlone(): void
    {
        [$code, $out] = self::runChild('$c = new Client("http://127.0.0.1:1", "sgk_test-placeholder", logger: new DiscardLogger());'
            . '$c->close(0.05); $s = SignalGate\Oss\Internal\Shutdown::class; echo "SHUTDOWN ", json_encode([(new ReflectionProperty($s,'
            . ' "registered"))->getValue(), count((new ReflectionProperty($s, "clients"))->getValue())]), "\n";');
        self::assertSame(0, $code, $out);
        self::assertStringContainsString('SHUTDOWN [false,0]', $out);
    }

    /**
     * Where ini_set or ini_get is disabled (a shared host's
     * disable_functions), check() still sends a float in its shortest form
     * (with the host's serialize_precision, here its default, -1), and the
     * event log() queued is delivered at the end of the script.
     */
    public function testTheClientWorksWithIniFunctionsDisabled(): void
    {
        foreach (['ini_set', 'ini_get'] as $disabled) {
            $s = $this->stub(['by_path' => ['/v1/check' => [Stub::verdict('allow')], '/v1/log' => [Stub::accepted()]]]);
            [$code, $out] = self::runChild('$c = new Client($argv[1], "sgk_test-placeholder", logger: new DiscardLogger());'
                . 'echo "CHECK ", $c->check(new Event("u_end", "198.51.100.7", "m", custom: ["f" => 0.1]))->action, "\n";'
                . '$c->log(new Event("u_end", "198.51.100.7", "m"));',
                ['disable_functions' => $disabled, 'serialize_precision' => '-1'] + self::QUIET, [$s->url]);
            $label = $disabled . ' disabled: exit ' . $code . ': ' . $out . $s->stderr();
            self::assertSame(0, $code, $label);
            self::assertStringContainsString('CHECK allow', $out, $label);
            $bodies = array_map(static fn ($r): string => $r->body, $s->requests());
            self::assertCount(2, $bodies, $label);
            self::assertStringContainsString('"custom":{"f":0.1}', $bodies[0], $label);
        }
    }
}
