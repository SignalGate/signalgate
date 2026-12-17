<?php

declare(strict_types=1);

namespace SignalGate\Oss\Tests;

use SignalGate\Oss\Client;
use SignalGate\Oss\Constants;
use SignalGate\Oss\Event;
use SignalGate\Oss\HttpResponse;
use SignalGate\Oss\HttpTransport;
use SignalGate\Oss\Internal\LogQueue;
use SignalGate\Oss\NetworkException;
use SignalGate\Oss\PostOptions;
use SignalGate\Oss\Tests\Support\ClientTestCase;
use SignalGate\Oss\Tests\Support\Contract;
use SignalGate\Oss\Tests\Support\FakeTransport;
use SignalGate\Oss\Tests\Support\Stub;
use SignalGate\Oss\Tests\Support\StubRequest;

/** log(), the queue, its delivery by close() and flush(), and the end of the script. */
final class LogTest extends ClientTestCase
{
    /** A logger that calls $then once, at a delivery's first "retrying" line. */
    private static function atRetry(\Closure $then): \SignalGate\Oss\Logger
    {
        return new class ($then) implements \SignalGate\Oss\Logger {
            public function __construct(public ?\Closure $then)
            {
            }

            public function log(string $level, string $message, array $context = []): void
            {
                if ($this->then !== null && str_contains($message, 'retrying')) {
                    [$then, $this->then] = [$this->then, null];
                    $then();
                }
            }
        };
    }

    /** An injected transport whose first post() is answered 503, and every other one 202. */
    private static function first503(): FakeTransport
    {
        return new FakeTransport(static fn (string $u, string $b, PostOptions $o, int $n): HttpResponse
            => new HttpResponse($n === 1 ? 503 : 202, [], ''));
    }

    /** log() returns at once and never throws, whatever the event and the transport; it makes no request. */
    public function testLogNeverThrowsAndReturnsAtOnce(): void
    {
        $t = new FakeTransport(static function (): HttpResponse {
            usleep(500_000);
            return new HttpResponse(202, [], '');
        });
        [$c, $logs] = $this->client('http://127.0.0.1:1', transport: $t);
        self::within(100, static function () use ($c): void {
            foreach ([self::sampleEvent(), null, ['user_id' => 'u'], new Event('u', 'ip', 'm', custom: ['x' => NAN]),
                self::sampleEvent()] as $ev) {
                $c->log($ev);
            }
        });
        self::assertSame([], $t->calls);
        self::assertSame(['log_dropped_total{reason="invalid_event"}' => 3], $c->metrics()->snapshotFlat());
        self::assertSame(2, $c->__debugInfo()['queued']);
        self::assertSame(3, $logs->count('warning'));
    }

    /** A full queue drops the new event (never the oldest), warned the first time only. */
    public function testAFullQueueDropsTheNewEventAndWarnsOnce(): void
    {
        $t = FakeTransport::status(202);
        [$c, $logs] = $this->client('http://127.0.0.1:1', transport: $t, logQueueCapacity: 2);
        foreach (['u1', 'u2', 'u3', 'u4', 'u5'] as $u) {
            $c->log(new Event($u, '198.51.100.7', 'm'));
        }
        self::assertSame(3, $c->metrics()->get('log_dropped_total', ['reason' => 'queue_full']));
        $warn = $logs->at('warning');
        self::assertCount(1, $warn);
        self::assertSame('signalgate-oss: log dropped: the queue is full (warned once; every drop is counted in log_dropped_total) '
            . 'server=http://127.0.0.1:1 capacity=2', $warn[0][1]);
        $c->close();
        self::assertSame(['u1', 'u2'], array_map(static fn (array $call): string => json_decode($call['body'], true)['user_id'],
            $t->calls));
        self::assertSame(['log_dropped_total{reason="queue_full"}' => 3], $c->metrics()->snapshotFlat(), 'u1 and u2 are sent');
    }

    /** close() delivers every queued event to <base>/v1/log, each once on a 2xx, and is idempotent and quick when idle. */
    public function testCloseDeliversTheQueue(): void
    {
        $t = FakeTransport::status(204);
        [$c] = $this->client('http://127.0.0.1:1/p', transport: $t, logTimeoutMs: 700);
        for ($i = 0; $i < 5; $i++) {
            $c->log(self::sampleEvent());
        }
        $c->close();
        self::within(20, static fn () => $c->close());
        self::assertCount(5, $t->calls);
        foreach ($t->calls as $call) {
            self::assertSame('http://127.0.0.1:1/p/v1/log', $call['url']);
            self::assertSame(700, $call['options']->timeoutMs);
            self::assertNotNull($call['options']->haltAtNs);
        }
        self::assertSame([], $c->metrics()->snapshotFlat());
        self::assertFalse($t->closed, 'an injected transport is left open');
        $c->log(self::sampleEvent());
        self::assertSame(1, $c->metrics()->get('log_dropped_total', ['reason' => 'closed']));
    }

    /** A 3xx or a 4xx is rejected at once, never retried, with a WARNING naming the status, code and request id. */
    public function testARefusedLogIsRejectedWithAWarning(): void
    {
        foreach ([[400, 'VALIDATION_FAILED', '[400] VALIDATION_FAILED: bad'], [307, 'REDIRECT_REFUSED', '[307] REDIRECT_REFUSED']] as
            [$status, $code, $error]) {
            $t = FakeTransport::status($status, '{"ok":false,"error":{"code":"VALIDATION_FAILED","message":"bad","request_id":"rq"}}',
                ['X-Request-Id' => 'rq']);
            [$c, $logs] = $this->client('http://127.0.0.1:1', transport: $t);
            $c->log(self::sampleEvent());
            $c->close();
            self::assertCount(1, $t->calls);
            self::assertSame(['log_dropped_total{reason="rejected"}' => 1], $c->metrics()->snapshotFlat());
            $warn = $logs->at('warning');
            self::assertCount(1, $warn);
            self::assertStringStartsWith('signalgate-oss: log dropped: the server refused it server=http://127.0.0.1:1 status='
                . $status . ' code=' . $code . ' error="' . $error, $warn[0][1]);
            self::assertSame('rq', $warn[0][2]['request_id']);
        }
    }

    /**
     * A 5xx or a network error is retried up to logMaxRetries times, each
     * attempt with the same bytes and a fresh X-Request-Id, then counted
     * retry_exhausted; the backoff doubles from logRetryBaseMs.
     */
    public function testAFailingLogIsRetriedAndExhausted(): void
    {
        foreach (['503' => static fn () => new HttpResponse(503, [], ''), 'network' => static fn () => throw new NetworkException('n')] as
            $label => $answer) {
            $times = [];
            $t = new FakeTransport(static function () use (&$times, $answer): HttpResponse {
                $times[] = hrtime(true);
                return $answer();
            });
            [$c, $logs] = $this->client('http://127.0.0.1:1', transport: $t, logRetryBaseMs: 40);
            $c->log(self::sampleEvent());
            $c->close();
            self::assertCount(4, $t->calls);
            self::assertCount(1, array_unique(array_column($t->calls, 'body')));
            self::assertCount(4, array_unique(array_map(static fn (array $call): string => $call['options']->requestId, $t->calls)));
            self::assertSame(['log_dropped_total{reason="retry_exhausted"}' => 1], $c->metrics()->snapshotFlat(), (string) $label);
            foreach ([40, 80, 160] as $i => $ms) {
                self::assertGreaterThanOrEqual($ms, ($times[$i + 1] - $times[$i]) / 1e6, 'backoff ' . $i);
            }
            self::assertCount(3, array_filter($logs->at('debug'), static fn (array $l): bool => str_contains($l[1],
                'log attempt failed; retrying')));
            self::assertSame(0, $logs->count('warning'));
        }
    }

    /** The backoff is base × 2^attempt, capped at 60 s whatever the base and the attempt. */
    public function testTheBackoffDoublesAndIsCapped(): void
    {
        self::assertSame([200, 400, 800, 1600], array_map(static fn (int $a): int => LogQueue::backoffMs(200, $a), [0, 1, 2, 3]));
        self::assertSame(60000, LogQueue::backoffMs(200, 9));
        self::assertSame(60000, LogQueue::backoffMs(2147483647, 40));
        self::assertSame(0, LogQueue::backoffMs(0, 5));
    }

    /**
     * The delivery leaves the one-at-a-time attempts for its curl_multi loop
     * only once a lookup has put the server's addresses in the share
     * handle's cache: not after a lookup that failed (the name's or the
     * proxy's), which libcurl does not cache, nor after one the attempt's
     * timeout cut off, nor after an attempt that opened no connection (one
     * that reused a kept-alive connection looked no name up).
     */
    public function testOnlyALookupThatEndedLeavesTheNameKnown(): void
    {
        self::assertTrue(LogQueue::nameLookedUp(CURLE_OK, 120, 1));
        self::assertTrue(LogQueue::nameLookedUp(CURLE_OK, 0, 1));
        self::assertTrue(LogQueue::nameLookedUp(CURLE_COULDNT_CONNECT, 80, 1));
        self::assertTrue(LogQueue::nameLookedUp(CURLE_OPERATION_TIMEDOUT, 80, 1));
        self::assertFalse(LogQueue::nameLookedUp(CURLE_OPERATION_TIMEDOUT, 0, 1));
        self::assertFalse(LogQueue::nameLookedUp(CURLE_COULDNT_RESOLVE_HOST, 0, 1));
        self::assertFalse(LogQueue::nameLookedUp(CURLE_COULDNT_RESOLVE_HOST, 30_000, 1));
        self::assertFalse(LogQueue::nameLookedUp(CURLE_COULDNT_RESOLVE_PROXY, 0, 1));
        self::assertFalse(LogQueue::nameLookedUp(CURLE_OK, 0, 0));
        self::assertFalse(LogQueue::nameLookedUp(CURLE_OK, 120, 0));
        self::assertFalse(LogQueue::nameLookedUp(CURLE_COULDNT_CONNECT, 80, 0));
        self::assertFalse(LogQueue::nameLookedUp(CURLE_OPERATION_TIMEDOUT, 80, 0));
    }

    /** close()'s deadline cuts a long backoff off: the event is counted closed at once. */
    public function testCloseInterruptsTheBackoff(): void
    {
        $t = FakeTransport::status(503);
        [$c] = $this->client('http://127.0.0.1:1', transport: $t, logRetryBaseMs: 10000);
        $c->log(self::sampleEvent());
        self::within(400, static fn () => $c->close(0.3));
        self::assertCount(1, $t->calls);
        self::assertSame(['log_dropped_total{reason="closed"}' => 1], $c->metrics()->snapshotFlat());
    }

    /** close()'s deadline cuts the real attempt in flight off: a held answer does not hold close(). */
    public function testCloseCutsTheAttemptInFlight(): void
    {
        $s = $this->stubAnswering(['hold' => true]);
        [$c] = $this->client($s->url, logTimeoutMs: 5000);
        $c->log(self::sampleEvent());
        $c->log(self::sampleEvent());
        self::within(450, static fn () => $c->close(0.3));
        self::assertSame(['log_dropped_total{reason="closed"}' => 2], $c->metrics()->snapshotFlat());
    }

    /**
     * No attempt begins after one that close()'s or flush()'s deadline cut
     * off: libcurl counts an attempt's timeout in whole milliseconds, so it
     * can end an attempt the deadline bounds a little before the deadline.
     * Here a curl option of the tests has libcurl end those attempts long
     * before flush()'s deadline: the first attempt alone, held or with its
     * 202's body coming a byte at a time (the event is sent), with three
     * events behind it that would be answered at once; and in the
     * curl_multi loop, eight attempts held, with a ninth event behind them
     * and the first event's retry after its 503's 300 ms backoff. The flush
     * then ends at once: the attempts cut off are counted, no other begins,
     * and every event without an outcome stays queued.
     */
    public function testNoAttemptBeginsAfterOneTheDeadlineCutOff(): void
    {
        $made = static fn (Client $c): array => array_map(static fn (array $e): int => $e[1], array_values((new \ReflectionProperty(
            LogQueue::class, 'items'))->getValue((new \ReflectionProperty(Client::class, 'queue'))->getValue($c))));
        $cases = [
            'the first attempt alone' => [[['hold' => true], Stub::accepted()], 40, 4, 0, [1, 0, 0, 0], 1],
            "the first attempt alone, its answer's body" => [[Stub::accepted(['body_dribble_ms' => 400]), Stub::accepted()], 40, 4, 0,
                [0, 0, 0], 1],
            'the curl_multi loop' => [array_merge([Stub::error(503, 'INTERNAL_ERROR', 'x')], array_fill(0, Constants::LOG_CONCURRENCY,
                ['hold' => true]), [Stub::accepted()]), 100, Constants::LOG_CONCURRENCY + 2, 1,
                array_merge(array_fill(0, Constants::LOG_CONCURRENCY + 1, 1), [0]), Constants::LOG_CONCURRENCY + 1],
        ];
        foreach ($cases as $name => [$answers, $cutMs, $events, $retries, $want, $requests]) {
            $s = $this->stubAnswering(...$answers);
            $t = new HttpTransport(self::KEY, Constants::userAgent());
            (new \ReflectionProperty(HttpTransport::class, 'extra'))->setValue($t, [CURLOPT_TIMEOUT_MS => $cutMs]);
            [$c] = $this->client($s->url, transport: $t, logTimeoutMs: 5000, logMaxRetries: $retries, logRetryBaseMs: 300);
            for ($i = 0; $i < $events; $i++) {
                $c->log(new Event('u' . $i, '198.51.100.7', 'm'));
            }
            $start = hrtime(true);
            $c->flush(3.0);
            $ms = (hrtime(true) - $start) / 1e6;
            $label = $name . ': ' . json_encode($c->metrics()->snapshotFlat()) . ' in ' . round($ms) . ' ms';
            self::assertSame($want, $made($c), $label . ': the attempts made of each event');
            self::assertLessThan(1500, $ms, $label . ': the flush ends with the attempts the deadline cut off');
            self::assertSame($requests, $s->count(), $label);
        }
    }

    /**
     * Without a timeout, close() waits five log timeouts. The attempts run
     * back to back (no backoff), so the last one is cut short at the
     * deadline whatever each attempt's overhead: with a backoff, an attempt
     * that ends just before the deadline would leave no room for another,
     * and close() would return early by the overhead of the attempts.
     */
    public function testTheDefaultCloseDeadlineIsFiveLogTimeouts(): void
    {
        $s = $this->stubAnswering(['hold' => true]);
        [$c] = $this->client($s->url, logTimeoutMs: 80, logMaxRetries: 100, logRetryBaseMs: 0);
        $c->log(self::sampleEvent());
        $t = hrtime(true);
        $c->close();
        $ms = (hrtime(true) - $t) / 1e6;
        self::assertGreaterThanOrEqual(395, $ms);
        self::assertLessThan(600, $ms);
        foreach ([0, -1, NAN, INF, '1', true] as $bad) {
            [$c] = $this->client($s->url, logTimeoutMs: 20, logMaxRetries: 100, logRetryBaseMs: 0);
            $c->log(self::sampleEvent());
            $t = hrtime(true);
            $c->close($bad);
            $ms = (hrtime(true) - $t) / 1e6;
            self::assertGreaterThanOrEqual(95, $ms, Contract::label($bad));
            self::assertLessThan(300, $ms, Contract::label($bad));
        }
    }

    /**
     * Every queued event ends exactly once: each one answered a 2xx is
     * posted once and dropped under no reason, a refused one once as
     * rejected, a failing one four times and once as retry_exhausted.
     */
    public function testEveryQueuedEventEndsOnce(): void
    {
        $answers = [202, 400, 503, 202, 307, 500];
        $t = new FakeTransport(static function (string $u, string $body) use ($answers): HttpResponse {
            $i = (int) json_decode($body, true)['custom']['i'];
            return new HttpResponse($answers[$i % count($answers)], [], '');
        });
        [$c] = $this->client('http://127.0.0.1:1', transport: $t, logRetryBaseMs: 1, logQueueCapacity: 20);
        for ($i = 0; $i < 30; $i++) {
            $c->log(new Event('u', '198.51.100.7', 'm', custom: ['i' => $i]));
        }
        $c->close(2.0);
        $posts = array_count_values(array_map(static fn (array $call): int => json_decode($call['body'], true)['custom']['i'],
            $t->calls));
        ksort($posts);
        self::assertSame(array_map(static fn (int $i): int => $answers[$i % 6] >= 500 ? 4 : 1, range(0, 19)), $posts);
        self::assertSame(['log_dropped_total{reason="queue_full"}' => 10, 'log_dropped_total{reason="rejected"}' => 7,
            'log_dropped_total{reason="retry_exhausted"}' => 6], $c->metrics()->snapshotFlat());
    }

    /** An unexpected throw of an injected transport is counted and logged at ERROR, and the delivery goes on. */
    public function testTheDeliverySurvivesAnUnexpectedFailure(): void
    {
        $t = new FakeTransport(static function (string $u, string $b, PostOptions $o, int $n): HttpResponse {
            if ($n === 1) {
                throw new \LogicException('detail 4711');
            }
            return new HttpResponse(202, [], '');
        });
        [$c, $logs] = $this->client('http://127.0.0.1:1', transport: $t);
        $c->log(self::sampleEvent());
        $c->log(self::sampleEvent());
        $c->close();
        self::assertCount(2, $t->calls, 'the second event is posted');
        self::assertSame(['log_dropped_total{reason="retry_exhausted"}' => 1], $c->metrics()->snapshotFlat());
        $err = $logs->at('error');
        self::assertCount(1, $err);
        self::assertSame('signalgate-oss: the log transport threw an unexpected error server=http://127.0.0.1:1 '
            . 'error_type=LogicException', $err[0][1]);
        self::assertStringNotContainsString('4711', $logs->text());
    }

    /**
     * A close() or flush() called during a delivery of the same client (here
     * by its logger, at a retry's line; a signal handler under
     * pcntl_async_signals can call one too) does nothing and returns at once:
     * the delivery that runs goes on, so every event is sent, once (four
     * posts with the retry). A close() makes that delivery end as a close:
     * the flush() it ran inside counts what it has not delivered by its own
     * deadline as closed and returns the client closed.
     */
    public function testACloseOrFlushInsideADeliveryLeavesTheQueueToIt(): void
    {
        $cases = [
            'a close() at a retry' => ['close', false, [], [], 4],
            'a flush() at a retry' => ['flush', false, [], [], 4],
            'a close() at a retry, own transport' => ['close', true, [], [], 4],
            "a close() at a retry the flush()'s deadline cuts off" => ['close', false, ['logRetryBaseMs' => 1000, 'logTimeoutMs' => 10],
                ['log_dropped_total{reason="closed"}' => 3], 1],
        ];
        $closeDone = new \ReflectionProperty(Client::class, 'closeDone');
        foreach ($cases as $name => [$inner, $own, $options, $want, $wantPosts]) {
            $c = null;
            $logger = self::atRetry(static function () use (&$c, $inner): void {
                $c->$inner();
            });
            $s = $own ? $this->stubAnswering(Stub::accepted(), Stub::error(503, 'INTERNAL_ERROR', 'x'), Stub::accepted()) : null;
            $t = $own ? null : self::first503();
            $c = new Client($s?->url ?? 'http://127.0.0.1:1', self::KEY, ...$options + ['transport' => $t,
                'logger' => $logger, 'logRetryBaseMs' => 1]);
            for ($i = 0; $i < 3; $i++) {
                $c->log(self::sampleEvent());
            }
            $c->flush();
            $label = $name . ': ' . json_encode($c->metrics()->snapshotFlat()) . ($s === null ? '' : $s->stderr());
            self::assertNull($logger->then, $label . ': the inner call was made');
            self::assertSame($want, $c->metrics()->snapshotFlat(), $label);
            self::assertSame($inner === 'close', $closeDone->getValue($c), $label . ': closed when flush() returns');
            $c->close();
            self::assertSame($want, $c->metrics()->snapshotFlat(), $label . ': after the last close()');
            self::assertSame($wantPosts, $s === null ? count($t->calls) : $s->count(), $label . ': the posts');
        }
    }

    /**
     * An event logged during a delivery (here by the client's logger, at a
     * retry's line, on an injected transport and on the own transport) is
     * delivered by it: the flush() that runs sends it once before it
     * returns, also when a flush() or a close() is called right after that
     * log(), where the close() leaves the event sent, not counted as closed.
     */
    public function testAnEventLoggedDuringADeliveryIsDeliveredByIt(): void
    {
        $closeDone = new \ReflectionProperty(Client::class, 'closeDone');
        foreach (['', 'flush', 'close'] as $inner) {
            foreach (['injected', 'own'] as $transport) {
                $c = null;
                $logger = self::atRetry(static function () use (&$c, $inner): void {
                    $c->log(new Event('late', '198.51.100.7', 'm'));
                    if ($inner !== '') {
                        $c->$inner();
                    }
                });
                $s = $transport === 'own' ? $this->stubAnswering(Stub::error(503, 'INTERNAL_ERROR', 'x'), Stub::accepted()) : null;
                $t = $s === null ? self::first503() : null;
                $c = new Client($s?->url ?? 'http://127.0.0.1:1', self::KEY, transport: $t, logger: $logger, logRetryBaseMs: 1);
                for ($i = 0; $i < 3; $i++) {
                    $c->log(new Event('u' . $i, '198.51.100.7', 'm'));
                }
                $c->flush(5);
                $label = $transport . ' transport, then ' . ($inner ?: 'nothing') . ': ' . json_encode($c->metrics()->snapshotFlat());
                self::assertSame([], $c->metrics()->snapshotFlat(), $label);
                self::assertSame($inner === 'close', $closeDone->getValue($c), $label . ': closed when flush() returns');
                $bodies = $s === null ? array_column($t->calls, 'body')
                    : array_map(static fn (StubRequest $r): string => $r->body, $s->requests());
                $users = array_map(static fn (string $b): string => json_decode($b, true)['user_id'], $bodies);
                self::assertCount(5, $users, $label . ': four events and one retry');
                self::assertSame(1, count(array_keys($users, 'late', true)), $label . ': the event is posted once');
                $c->close();
            }
        }
    }

    /**
     * A signal handler under pcntl_async_signals that logs an event and
     * closes the client while a flush() on the client's own transport waits
     * for an answer (a queue worker's SIGTERM handler, here SIGALRM a second
     * into a flush() whose second answer takes two): its close() returns at
     * once, and the flush() sends the handler's event before it returns,
     * with the client closed; nothing is counted as closed.
     */
    public function testASignalHandlersLogAndCloseDuringAFlushLeaveTheEventSent(): void
    {
        foreach (['pcntl_async_signals', 'pcntl_alarm'] as $f) {
            if (!function_exists($f)) {
                self::markTestSkipped('needs ext-pcntl');
            }
        }
        $s = $this->stubAnswering(Stub::accepted(), Stub::accepted(['delay_ms' => 2000]), Stub::accepted());
        [$code, $out] = self::runChild(<<<'PHP'
            $closeDone = new ReflectionProperty(Client::class, "closeDone");
            $GLOBALS["c"] = new Client($argv[1], "sgk_test-placeholder", logTimeoutMs: 5000, logger: new DiscardLogger());
            pcntl_async_signals(true);
            pcntl_signal(SIGALRM, static function () use ($closeDone): void {
                $GLOBALS["c"]->log(new Event("late", "198.51.100.7", "m"));
                $GLOBALS["c"]->close();
                echo "HANDLER closed ", json_encode($closeDone->getValue($GLOBALS["c"])), "\n";
            });
            $GLOBALS["c"]->log(new Event("u0", "198.51.100.7", "m"));
            $GLOBALS["c"]->log(new Event("u1", "198.51.100.7", "m"));
            pcntl_alarm(1);
            $GLOBALS["c"]->flush(5);
            echo "FLUSHED ", json_encode($GLOBALS["c"]->metrics()->snapshotFlat()), " queued ", $GLOBALS["c"]->__debugInfo()["queued"],
                " closed ", json_encode($closeDone->getValue($GLOBALS["c"])), "\n";
            PHP, ['display_errors' => 'stderr', 'log_errors' => '0'], [$s->url]);
        $label = 'exit ' . $code . ': ' . $out . $s->stderr();
        self::assertSame(0, $code, $label);
        self::assertStringContainsString("HANDLER closed false\n", $out, $label . ': the close() was left to the running flush()');
        self::assertStringContainsString('FLUSHED [] queued 0 closed true', $out, $label);
        $users = array_map(static fn (StubRequest $r): string => json_decode($r->body, true)['user_id'], $s->requests());
        sort($users);
        self::assertSame(['late', 'u0', 'u1'], $users, $label);
    }

    /**
     * An exception that leaves a delivery (a signal handler's, or here the
     * destructor of the exception an injected transport threw, which runs
     * when the delivery lets go of it) reaches the caller, and the client
     * still works: the next flush() delivers the rest of the queue.
     */
    public function testAnExceptionOutOfADeliveryLeavesTheClientWorking(): void
    {
        $t = new FakeTransport(static function (string $u, string $b, PostOptions $o, int $n): HttpResponse {
            if ($n === 1) {
                throw new class ('first') extends \LogicException {
                    public function __destruct()
                    {
                        throw new \RuntimeException('out of the delivery');
                    }
                };
            }
            return new HttpResponse(202, [], '');
        });
        [$c] = $this->client('http://127.0.0.1:1', transport: $t);
        for ($i = 0; $i < 3; $i++) {
            $c->log(self::sampleEvent());
        }
        try {
            $c->flush();
            self::fail('the exception did not leave the delivery');
        } catch (\RuntimeException $e) {
            self::assertSame('out of the delivery', $e->getMessage());
        }
        self::assertCount(1, $t->calls);
        $c->flush();
        self::assertCount(3, $t->calls);
        self::assertSame(['log_dropped_total{reason="retry_exhausted"}' => 1], $c->metrics()->snapshotFlat());
    }

    /** flush() delivers the queue and keeps the client open; what it could not deliver stays queued, its attempts kept. */
    public function testFlushDeliversAndKeepsTheClientOpen(): void
    {
        $status = 503;
        $t = new FakeTransport(static function () use (&$status): HttpResponse {
            return new HttpResponse($status, [], '');
        });
        [$c] = $this->client('http://127.0.0.1:1', transport: $t, logRetryBaseMs: 300, logMaxRetries: 1);
        $c->log(self::sampleEvent());
        self::within(250, static fn () => $c->flush(0.15));
        self::assertCount(1, $t->calls);
        self::assertSame([[], 1], [$c->metrics()->snapshotFlat(), $c->__debugInfo()['queued']]);
        $status = 202;
        $c->flush();
        self::assertSame([2, 0], [count($t->calls), $c->__debugInfo()['queued']]);
        $c->log(self::sampleEvent());
        $c->flush();
        self::assertSame([3, 0], [count($t->calls), $c->__debugInfo()['queued']]);
        $c->close();
        $c->flush();
        self::assertSame([3, []], [count($t->calls), $c->metrics()->snapshotFlat()]);

        $status = 503;
        [$c] = $this->client('http://127.0.0.1:1', transport: $t, logRetryBaseMs: 1, logMaxRetries: 1);
        $c->log(self::sampleEvent());
        $c->flush(0.2);
        $c->flush(0.2);
        self::assertSame(1, $c->metrics()->get('log_dropped_total', ['reason' => 'retry_exhausted']), 'the retries are not renewed');

        // An attempt a flush cuts off in flight counts: the event is sent
        // logMaxRetries + 1 times in all, over two flushes, on the client's
        // own transport too.
        $s = $this->stubAnswering(Stub::error(503, 'X', 'y'), ['hold' => true], Stub::error(503, 'X', 'y'));
        [$c] = $this->client($s->url, logRetryBaseMs: 1, logMaxRetries: 1, logTimeoutMs: 5000);
        $c->log(self::sampleEvent());
        $c->flush(0.3);
        self::assertSame(2, $s->count());
        $c->flush(1.0);
        self::assertSame(2, $s->count(), 'no third attempt');
        self::assertSame(['log_dropped_total{reason="retry_exhausted"}' => 1], $c->metrics()->snapshotFlat());
    }

    /**
     * An answer whose status and headers arrived has its outcome, however
     * the deadline of flush() or close() cuts its body off: a 2xx is sent
     * (the log path never reads a 2xx body), posted once and never counted
     * closed; a 4xx is rejected; a 5xx is a failed attempt whose retry the
     * deadline cut off.
     */
    public function testAnAnswerWhoseBodyTheDeadlineCutsOffHasItsOutcome(): void
    {
        foreach (['flush', 'close'] as $end) {
            $s = $this->stubAnswering(Stub::accepted(['body_dribble_ms' => 400]));
            [$c] = $this->client($s->url, logTimeoutMs: 5000);
            $c->log(self::sampleEvent());
            self::within(450, static fn () => $c->$end(0.3));
            self::assertSame([[], 0], [$c->metrics()->snapshotFlat(), $c->__debugInfo()['queued']], $end);
            $c->flush(0.3);
            $c->close(0.3);
            self::assertSame(1, $s->count(), $end . ': the 202 is posted once');
            self::assertSame([], $c->metrics()->snapshotFlat(), $end);
        }
        $s = $this->stubAnswering(Stub::error(400, 'VALIDATION_FAILED', 'ip is not an address', ['body_dribble_ms' => 400]));
        [$c, $logs] = $this->client($s->url, logTimeoutMs: 5000);
        $c->log(self::sampleEvent());
        $c->flush(0.3);
        $c->close(0.3);
        self::assertSame(1, $s->count());
        self::assertSame(['log_dropped_total{reason="rejected"}' => 1], $c->metrics()->snapshotFlat());
        self::assertCount(1, $logs->at('warning'), $logs->text());
        $s = $this->stubAnswering(Stub::error(503, 'INTERNAL_ERROR', 'x', ['body_dribble_ms' => 400]));
        [$c] = $this->client($s->url, logTimeoutMs: 5000, logRetryBaseMs: 1);
        $c->log(self::sampleEvent());
        $c->close(0.3);
        self::assertSame(1, $s->count());
        self::assertSame(['log_dropped_total{reason="closed"}' => 1], $c->metrics()->snapshotFlat());
        [$c] = $this->client($s->url, logTimeoutMs: 5000, logRetryBaseMs: 1, logMaxRetries: 0);
        $c->log(self::sampleEvent());
        $c->close(0.3);
        self::assertSame(['log_dropped_total{reason="retry_exhausted"}' => 1], $c->metrics()->snapshotFlat());
    }

    /**
     * On the client's own transport the queued events are delivered side by
     * side: eight answers of 300 ms each take about two answers (the first
     * attempt alone, which looks the name up, then the other seven at
     * once), not eight.
     */
    public function testTheQueueIsDeliveredSideBySide(): void
    {
        $s = $this->stubAnswering(Stub::accepted(['delay_ms' => 300]));
        [$c] = $this->client($s->url);
        for ($i = 0; $i < Constants::LOG_CONCURRENCY; $i++) {
            $c->log(new Event('u' . $i, '198.51.100.7', 'm'));
        }
        self::within(1200, static fn () => $c->close(5.0));
        self::assertSame([], $c->metrics()->snapshotFlat());
        $users = array_map(static fn (StubRequest $r): string => json_decode($r->body, true)['user_id'], $s->requests());
        sort($users);
        self::assertSame(array_map(static fn (int $i): string => 'u' . $i, range(0, Constants::LOG_CONCURRENCY - 1)), $users);
    }

    /** A real 503 is retried on the client's own transport with a fresh id, then exhausted; a 202 later in the queue is sent. */
    public function testTheOwnTransportRetries(): void
    {
        $s = $this->stub(['by_path' => ['/v1/log' => [Stub::error(503, 'INTERNAL_ERROR', 'x'), Stub::error(502, 'BAD', 'x'),
            Stub::accepted()]]]);
        [$c] = $this->client($s->url, logRetryBaseMs: 1);
        $c->log(self::sampleEvent());
        $c->close(2.0);
        self::assertSame([], $c->metrics()->snapshotFlat());
        $ids = array_map(static fn (StubRequest $r): ?string => $r->header('X-Request-Id'), $s->requests());
        self::assertCount(3, $ids);
        self::assertCount(3, array_unique($ids));
    }

    /** A client nobody holds any more delivers its queue in its destructor. */
    public function testTheDestructorDeliversTheQueue(): void
    {
        $s = $this->stubAnswering(Stub::accepted());
        $c = new Client($s->url, self::KEY, logger: new \SignalGate\Oss\DiscardLogger());
        $c->log(self::sampleEvent());
        self::assertSame(0, $s->count());
        unset($c);
        self::assertSame(1, $s->count());
    }

    /**
     * A script that ends without close() still delivers its queue: at its
     * last line, at exit() and at an uncaught exception, the client's
     * destructor or the shutdown function does; after an out-of-memory
     * fatal error (fills of 1 MiB and 4 KiB strings), which runs no
     * destructor, the shutdown function, which closes every client that
     * queued an event once it has raised memory_limit. On a PHP that ends at
     * an out-of-memory error with exit code 1 and no shutdown function (the
     * PHP 8.1 builds of deb.sury.org from 8.1.34-9, and, judged from the
     * one-line end of this test's 1 MiB case in a CI run, the PHP 8.1 that
     * setup-php installs on ubuntu-24.04), the out-of-memory ends deliver
     * nothing, and the test asserts that end instead
     * ({@see ClientTestCase::endedAtOutOfMemory()}).
     */
    public function testTheShutdownFunctionDeliversTheQueue(): void
    {
        $ends = [
            '' => 0,
            'exit(3);' => 3,
            'throw new RuntimeException("unhandled");' => 255,
            'ini_set("memory_limit", "16M"); $a = []; while (true) { $a[] = str_repeat("x", 1 << 20); }' => 255,
            'ini_set("memory_limit", "16M"); $a = []; while (true) { $a[] = str_repeat("x", 4096); }' => 255,
        ];
        foreach ($ends as $end => $want) {
            $s = $this->stubAnswering(Stub::accepted());
            [$code, $out] = self::runChild('$GLOBALS["c"] = new Client($argv[1], "sgk_test-placeholder", logger: new DiscardLogger());'
                . '$GLOBALS["c"]->log(new Event("u_exit", "198.51.100.7", "m"));' . $end, [], [$s->url]);
            $label = 'end ' . Contract::label($end) . ': exit ' . $code . ': ' . $out . $s->stderr();
            if (str_contains($end, 'memory_limit') && self::endedAtOutOfMemory($code, $out)) {
                self::assertSame(0, $s->count(), $label);
                continue;
            }
            self::assertSame(1, $s->count(), $label);
            self::assertSame($want, $code, $label);
        }
    }

    /**
     * After pcntl_fork the child's client is a client of its own: its
     * counters start at zero (the parent's invalid_event drop stays the
     * parent's), its queue is empty (the parent's queued event stays the
     * parent's, delivered once, by the parent), and the shutdown function of
     * the child delivers only the child's event. A child that
     * frees the client (whose destructor then closes nothing of the
     * parent's) leaves the parent's queue to the parent.
     */
    public function testAForkedChildHasAClientOfItsOwn(): void
    {
        if (!function_exists('pcntl_fork')) {
            self::markTestSkipped('needs ext-pcntl');
        }
        $s = $this->stubAnswering(Stub::accepted());
        [$code, $out] = self::runChild(<<<'PHP'
            $c = new Client($argv[1], "sgk_test-placeholder", logger: new DiscardLogger());
            $c->log(new Event("u_parent", "198.51.100.7", "m"));
            $c->log(null);
            $pid = pcntl_fork();
            if ($pid === 0) {
                echo "child before ", json_encode($c->metrics()->snapshotFlat()), " queued ", $c->__debugInfo()["queued"], "\n";
                $c->log(new Event("u_child", "198.51.100.7", "m"));
                echo "child after queued ", $c->__debugInfo()["queued"], "\n";
                exit(0);
            }
            pcntl_waitpid($pid, $status);
            $c->close(2.0);
            $end = pcntl_wifexited($status) ? "exit " . pcntl_wexitstatus($status)
                : (pcntl_wifsignaled($status) ? "killed by signal " . pcntl_wtermsig($status) : "status " . $status);
            echo "parent ", json_encode($c->metrics()->snapshotFlat()), " child ", $end, "\n";
            PHP, [], [$s->url]);
        self::assertSame(0, $code, $out);
        self::assertStringContainsString('child before [] queued 0', $out);
        self::assertStringContainsString('child after queued 1', $out);
        self::assertStringContainsString('parent {"log_dropped_total{reason=\\"invalid_event\\"}":1} child exit 0', $out);
        $users = array_map(static fn (StubRequest $r): string => json_decode($r->body, true)['user_id'], $s->requests());
        sort($users);
        self::assertSame(['u_child', 'u_parent'], $users);

        $s = $this->stubAnswering(Stub::accepted());
        [$code, $out] = self::runChild(<<<'PHP'
            $c = new Client($argv[1], "sgk_test-placeholder", logger: new DiscardLogger());
            $c->log(new Event("u_parent", "198.51.100.7", "m"));
            $pid = pcntl_fork();
            if ($pid === 0) {
                unset($c);
                exit(0);
            }
            pcntl_waitpid($pid, $status);
            echo "child ", pcntl_wifexited($status) ? "exit " . pcntl_wexitstatus($status) : "status " . $status, "\n";
            $c->close(2.0);
            PHP, [], [$s->url]);
        self::assertSame(0, $code, $out);
        self::assertStringContainsString('child exit 0', $out);
        self::assertSame(['u_parent'], array_map(static fn (StubRequest $r): string => json_decode($r->body, true)['user_id'],
            $s->requests()), $out);
    }

    /**
     * A forked child never sends a request on a connection of its parent's:
     * the parent logs (its connection kept, in the process's persistent
     * share on PHP 8.5 and later), forks, the child logs through the
     * parent's client and through one of its own, each on a connection of
     * its own, and exits; over plain HTTP, as here, the parent then logs
     * again on the connection it kept (over HTTPS the child's libcurl sends
     * a TLS close on the connection it inherited, and the parent's next log
     * opens a new one). Four requests, one per X-Request-Id, nothing
     * dropped.
     */
    public function testAForkedChildLogsOnConnectionsOfItsOwn(): void
    {
        if (!function_exists('pcntl_fork')) {
            self::markTestSkipped('needs ext-pcntl');
        }
        $s = $this->stubAnswering(Stub::accepted());
        [$code, $out] = self::runChild(<<<'PHP'
            $c = new Client($argv[1], "sgk_test-placeholder", logger: new DiscardLogger());
            $c->log(new Event("u_parent_1", "198.51.100.7", "m"));
            $c->flush(2.0);
            $pid = pcntl_fork();
            if ($pid === 0) {
                $c->log(new Event("u_child_1", "198.51.100.7", "m"));
                $c->flush(2.0);
                $d = new Client($argv[1], "sgk_test-placeholder", logger: new DiscardLogger());
                $d->log(new Event("u_child_2", "198.51.100.7", "m"));
                $d->close(2.0);
                echo "child ", json_encode($c->metrics()->snapshotFlat() + $d->metrics()->snapshotFlat()), "\n";
                exit(0);
            }
            pcntl_waitpid($pid, $status);
            $c->log(new Event("u_parent_2", "198.51.100.7", "m"));
            $c->close(2.0);
            echo "parent ", json_encode($c->metrics()->snapshotFlat()), " child ",
                pcntl_wifexited($status) ? "exit " . pcntl_wexitstatus($status) : "status " . $status, "\n";
            PHP, [], [$s->url]);
        self::assertSame(0, $code, $out);
        self::assertStringContainsString('child []', $out);
        self::assertStringContainsString('parent [] child exit 0', $out);
        $reqs = $s->requests();
        self::assertCount(4, $reqs, $out);
        $conn = [];
        foreach ($reqs as $r) {
            $conn[json_decode($r->body, true)['user_id']] = $r->conn;
        }
        ksort($conn);
        self::assertSame(['u_child_1', 'u_child_2', 'u_parent_1', 'u_parent_2'], array_keys($conn), $out);
        self::assertCount(4, array_unique(array_map(static fn (StubRequest $r): ?string => $r->header('X-Request-Id'), $reqs)));
        self::assertSame($conn['u_parent_1'], $conn['u_parent_2'], 'the parent logs again on the connection it kept');
        self::assertCount(3, array_unique([$conn['u_parent_1'], $conn['u_child_1'], $conn['u_child_2']]),
            'each of the child\'s clients on a connection of its own');
    }
}
