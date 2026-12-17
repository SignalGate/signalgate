<?php

declare(strict_types=1);

namespace SignalGate\Oss\Tests;

use SignalGate\Oss\Metrics;
use SignalGate\Oss\Tests\Support\ClientTestCase;
use SignalGate\Oss\Tests\Support\FakeTransport;

/** The counters: their keys, their snapshots, and that a client starts with none. */
final class MetricsTest extends ClientTestCase
{
    public function testTheFlatKeyAndTheSnapshot(): void
    {
        $m = new Metrics();
        $m->inc('log_dropped_total', ['reason' => 'queue_full']);
        $m->inc('log_dropped_total', ['reason' => 'queue_full']);
        $m->inc('check_failed_open_total');
        $m->inc('multi_total', ['b' => '2', 'a' => '1']);
        self::assertSame(2, $m->get('log_dropped_total', ['reason' => 'queue_full']));
        self::assertSame(0, $m->get('log_dropped_total', ['reason' => 'closed']));
        self::assertSame(0, $m->get('log_dropped_total'));
        self::assertSame(1, $m->get('multi_total', ['a' => '1', 'b' => '2']), 'the order of the labels does not matter');
        self::assertSame(1, $m->get('multi_total', ['b' => 2, 'a' => 1]));
        self::assertSame(['check_failed_open_total' => 1, 'log_dropped_total{reason="queue_full"}' => 2,
            'multi_total{a="1",b="2"}' => 1], $m->snapshotFlat());
        self::assertSame([
            ['name' => 'check_failed_open_total', 'labels' => [], 'value' => 1],
            ['name' => 'log_dropped_total', 'labels' => ['reason' => 'queue_full'], 'value' => 2],
            ['name' => 'multi_total', 'labels' => ['a' => '1', 'b' => '2'], 'value' => 1],
        ], $m->snapshot());
        self::assertSame('multi_total{status="503"}', Metrics::key('multi_total', ['status' => 503]));
    }

    /**
     * A client counts a failed-open check and a dropped log, and nothing
     * else: a verdict with an envelope_error, a replaced envelope and a sent
     * log count nothing. A client's counters are its own.
     */
    public function testOnlyAFailedOpenCheckAndADropAreCounted(): void
    {
        [$c] = $this->client('http://127.0.0.1:1', transport: FakeTransport::verdict('block', 'ENVELOPE_MISSING'));
        [$other] = $this->client('http://127.0.0.1:1', transport: FakeTransport::status(503), logMaxRetries: 0);
        $c->check(self::sampleEvent(envelope: 'sgo1.' . str_repeat('A', 50000)));
        $c->log(self::sampleEvent(envelope: 'sgo1.' . str_repeat('B', 50000)));
        $c->close();
        self::assertSame([], $c->metrics()->snapshotFlat());
        self::assertTrue($other->check(self::sampleEvent())->failedOpen);
        $other->log(self::sampleEvent());
        $other->close();
        self::assertSame(['check_failed_open_total' => 1, 'log_dropped_total{reason="retry_exhausted"}' => 1],
            $other->metrics()->snapshotFlat());
        self::assertSame([], $c->metrics()->snapshotFlat());
    }
}
