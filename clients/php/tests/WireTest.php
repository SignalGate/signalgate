<?php

declare(strict_types=1);

namespace SignalGate\Oss\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use SignalGate\Oss\Client;
use SignalGate\Oss\ConfigException;
use SignalGate\Oss\Constants;
use SignalGate\Oss\Event;
use SignalGate\Oss\Internal\Wire;
use SignalGate\Oss\Tests\Support\ClientTestCase;
use SignalGate\Oss\Tests\Support\Contract;
use SignalGate\Oss\Tests\Support\FakeTransport;

/** The request body: what is sent, in which form, and what is refused. */
final class WireTest extends ClientTestCase
{
    /** The body check() sends for $event. */
    private static function body(Event $event): string
    {
        $t = FakeTransport::verdict('allow');
        $c = new Client('http://127.0.0.1:1', self::KEY, transport: $t, logger: new \SignalGate\Oss\DiscardLogger());
        $c->check($event);
        return $t->calls[0]['body'];
    }

    public function testTheBodyIsCompactInTheMemberOrder(): void
    {
        $body = self::body(new Event('u1', '198.51.100.7', 'signup', '2026-04-01T13:08:50.123Z', 'sgo1.x', ['a' => 1]));
        self::assertSame('{"user_id":"u1","ip":"198.51.100.7","method":"signup","timestamp":"2026-04-01T13:08:50.123Z",'
            . '"envelope":"sgo1.x","custom":{"a":1}}', $body);
    }

    /** Only the six members go on the wire, whatever else an event object carries. */
    public function testOnlyTheSixMembersAreSent(): void
    {
        $body = json_decode(self::body(new Event('u1', '198.51.100.7', 'm', null, null, null)), true);
        self::assertSame(['user_id', 'ip', 'method', 'timestamp'], array_keys($body));
    }

    /** Text goes as UTF-8 with no \u escape, and "/", "<", ">", "&", "'" and U+2028 as they are. */
    public function testTextIsSentAsUtf8WithoutHtmlEscapes(): void
    {
        $text = "\u{00e9}\u{4e16}\u{1F600} </script> & 'x' a/b \u{2028}\u{2029}";
        $body = self::body(new Event($text, '198.51.100.7', 'signup', custom: ['k' => $text]));
        self::assertStringContainsString('"user_id":"' . $text . '"', $body);
        self::assertStringContainsString('"custom":{"k":"' . $text . '"}', $body);
        self::assertStringNotContainsString('\u', $body);
        self::assertStringNotContainsString('\/', $body);
    }

    /**
     * Floats are written with the host's serialize_precision (PHP's default,
     * -1, here), an integer keeps every digit, and a value json_encode
     * refuses (here an INF, which no event can carry: encode() refuses it
     * first) is a ConfigException.
     */
    public function testNumbersKeepTheirExactValue(): void
    {
        $body = self::body(new Event('u', '198.51.100.7', 'm', custom: ['ratio' => 0.1, 'third' => 1 / 3, 'tiny' => 1e-7,
            'huge' => 1e21, 'neg' => -2.5, 'whole' => 2.0, 'big' => 9007199254740993, 'max' => PHP_INT_MAX]));
        self::assertStringContainsString('"custom":{"ratio":0.1,"third":0.3333333333333333,"tiny":1.0e-7,"huge":1.0e+21,'
            . '"neg":-2.5,"whole":2.0,"big":9007199254740993,"max":9223372036854775807}', $body);
        try {
            Wire::json(['a' => INF]);
            self::fail('encoded');
        } catch (ConfigException $e) {
            self::assertSame('the event cannot be encoded as JSON: it holds a float that is not finite', $e->getMessage());
        }
    }

    /** custom: [] is sent as {}, a stdClass and a JsonSerializable as objects, a nested [] as an array. */
    public function testTheFormsOfCustom(): void
    {
        $json = new class () implements \JsonSerializable {
            public function jsonSerialize(): mixed
            {
                return ['plan' => 'pro', 'seats' => 3];
            }
        };
        $nested = new \stdClass();
        $nested->empty = new \stdClass();
        $nested->list = [];
        $nested->{'1'} = 'one';
        $cases = [
            [[], '{}'],
            [new \stdClass(), '{}'],
            [['a' => [], 'b' => (object) []], '{"a":[],"b":{}}'],
            [[5 => 'x', 'y' => [1, 2]], '{"5":"x","y":[1,2]}'],
            [$json, '{"plan":"pro","seats":3}'],
            [['inner' => $json], '{"inner":{"plan":"pro","seats":3}}'],
            [$nested, '{"empty":{},"list":[],"1":"one"}'],
            [['deep' => ['a' => ['b' => [null, true, false, 0, '']]]], '{"deep":{"a":{"b":[null,true,false,0,""]}}}'],
        ];
        foreach ($cases as [$custom, $want]) {
            $body = self::body(new Event('u', '198.51.100.7', 'm', custom: $custom));
            self::assertStringEndsWith(',"custom":' . $want . '}', $body);
        }
    }

    /** A custom value is read when check() or log() is called: a later change cannot reach the request. */
    public function testCustomIsReadAtTheCall(): void
    {
        $t = FakeTransport::status(202);
        $c = new Client('http://127.0.0.1:1', self::KEY, transport: $t, logger: new \SignalGate\Oss\DiscardLogger());
        $obj = new \stdClass();
        $obj->n = 1;
        $c->log(new Event('u', '198.51.100.7', 'm', custom: ['o' => $obj]));
        $obj->n = 2;
        $c->close();
        self::assertStringEndsWith('"custom":{"o":{"n":1}}}', $t->calls[0]['body']);
    }

    /** @return iterable<string, array{0: Event, 1: string}> */
    public static function badEvents(): iterable
    {
        $res = fopen('php://memory', 'r');
        $cycle = new \stdClass();
        $cycle->self = $cycle;
        $deep = [];
        for ($i = 0; $i < 600; $i++) {
            $deep = ['d' => $deep];
        }
        $throwing = new class () implements \JsonSerializable {
            public function jsonSerialize(): mixed
            {
                throw new \RuntimeException('the secret value 4711');
            }
        };
        $cases = [
            'missing userId' => [new Event(null, '198.51.100.7', 'm'), 'event.userId must be a string, got null'],
            'empty userId' => [new Event('', '198.51.100.7', 'm'), 'event.userId is required'],
            'int ip' => [new Event('u', 42, 'm'), 'event.ip must be a string, got int'],
            'empty method' => [new Event('u', '198.51.100.7', ''), 'event.method is required'],
            'userId not UTF-8' => [new Event("u\xff", '198.51.100.7', 'm'), 'event.userId holds text that is not valid UTF-8'],
            'timestamp empty' => [new Event('u', '198.51.100.7', 'm', ''), 'event.timestamp is empty'],
            'timestamp int' => [new Event('u', '198.51.100.7', 'm', 1700000000), 'event.timestamp must be a DateTimeInterface'],
            'timestamp year 0' => [new Event('u', '198.51.100.7', 'm', (new \DateTimeImmutable('0001-01-01T00:00:00Z'))->modify('-1 day')),
                'event.timestamp is outside the years 1 to 9999'],
            'timestamp year 10000' => [new Event('u', '198.51.100.7', 'm', (new \DateTimeImmutable('9999-12-31T23:59:59Z'))->modify('+1 day')),
                'event.timestamp is outside the years 1 to 9999'],
            'envelope int' => [new Event('u', '198.51.100.7', 'm', null, 7), 'event.envelope must be a string or null, got int'],
            'envelope not UTF-8' => [new Event('u', '198.51.100.7', 'm', null, "sgo1.\xc3"), 'event.envelope holds text that is not valid UTF-8'],
            'long envelope not UTF-8' => [new Event('u', '198.51.100.7', 'm', null, str_repeat('A', 70000) . "\xed\xa0\x80"),
                'event.envelope holds text that is not valid UTF-8'],
            'custom list' => [new Event('u', '198.51.100.7', 'm', custom: [1, 2]), 'event.custom is a list'],
            'custom string' => [new Event('u', '198.51.100.7', 'm', custom: 'x'), 'event.custom must be an array with string keys, a stdClass or null, got string'],
            'custom object' => [new Event('u', '198.51.100.7', 'm', custom: new \DateTimeImmutable()), 'got DateTimeImmutable'],
            'custom NAN' => [new Event('u', '198.51.100.7', 'm', custom: ['x' => NAN]), 'event.custom holds a float that is not finite'],
            'custom INF' => [new Event('u', '198.51.100.7', 'm', custom: ['x' => [-INF]]), 'event.custom holds a float that is not finite'],
            'custom resource' => [new Event('u', '198.51.100.7', 'm', custom: ['x' => $res]), 'event.custom holds a value of type resource'],
            'custom closure' => [new Event('u', '198.51.100.7', 'm', custom: ['x' => static fn () => 1]), 'event.custom holds a value of type Closure'],
            'custom other object' => [new Event('u', '198.51.100.7', 'm', custom: ['x' => new \ArrayObject()]), 'event.custom holds a value of type ArrayObject'],
            'custom cycle' => [new Event('u', '198.51.100.7', 'm', custom: ['x' => $cycle]), 'event.custom holds a cycle'],
            'custom too deep' => [new Event('u', '198.51.100.7', 'm', custom: $deep), 'event.custom is nested too deeply'],
            'custom text not UTF-8' => [new Event('u', '198.51.100.7', 'm', custom: ['x' => "\xff"]), 'event.custom holds text that is not valid UTF-8'],
            'custom key not UTF-8' => [new Event('u', '198.51.100.7', 'm', custom: ["\xff" => 1]), 'event.custom has a key that is not valid UTF-8'],
            'jsonSerialize throws' => [new Event('u', '198.51.100.7', 'm', custom: ['x' => $throwing]), 'threw RuntimeException'],
            'not an event' => [new Event('u', '198.51.100.7', 'm'), ''],
        ];
        foreach ($cases as $name => $case) {
            yield $name => $case;
        }
    }

    /**
     * A bad event is a ConfigException from check() (nothing sent)
     * whose message names the member and the type, never a value, and a
     * dropped invalid_event with one WARNING from log().
     */
    #[DataProvider('badEvents')]
    public function testABadEventIsRefusedByItsType(Event $event, string $want): void
    {
        $subject = $want === '' ? ['user_id' => 'u'] : $event;
        $want = $want === '' ? 'the event must be a SignalGate\Oss\Event, got array' : $want;
        $t = FakeTransport::status(202);
        [$c, $logs] = $this->client('http://127.0.0.1:1', transport: $t);
        try {
            $c->check($subject);
            self::fail('sent');
        } catch (ConfigException $e) {
            self::assertStringContainsString($want, $e->getMessage());
            foreach (['4711', 'secret', "\xff", 'AAAAAAAA'] as $value) {
                self::assertStringNotContainsString($value, $e->getMessage());
            }
        }
        $c->log($subject);
        $c->close();
        self::assertSame([], $t->calls);
        self::assertSame(['log_dropped_total{reason="invalid_event"}' => 1], $c->metrics()->snapshotFlat());
        $warn = $logs->at('warning');
        self::assertCount(1, $warn);
        self::assertStringStartsWith('signalgate-oss: log dropped: the event cannot be sent', $warn[0][1]);
    }

    /**
     * The timestamp: null is the client's now, a DateTimeInterface is UTC
     * with milliseconds whatever its zone (and is left unchanged), a string
     * goes as it is.
     */
    public function testTheTimestampForms(): void
    {
        $before = microtime(true);
        $now = json_decode(self::body(self::sampleEvent()), true)['timestamp'];
        self::assertMatchesRegularExpression(Contract::CLIENT_TIME, $now);
        $t = (float) (new \DateTimeImmutable($now))->format('U.u');
        self::assertEqualsWithDelta($before, $t, 2.0);
        $local = new \DateTime('2026-04-01 16:08:50.987654', new \DateTimeZone('+03:00'));
        self::assertSame('2026-04-01T13:08:50.987Z', json_decode(self::body(self::sampleEvent(timestamp: $local)), true)['timestamp']);
        self::assertSame('+03:00', $local->getTimezone()->getName());
        self::assertSame('0001-01-01T00:00:00.000Z',
            json_decode(self::body(self::sampleEvent(timestamp: new \DateTimeImmutable('0001-01-01T00:00:00Z'))), true)['timestamp']);
        self::assertSame('not a time',
            json_decode(self::body(self::sampleEvent(timestamp: 'not a time')), true)['timestamp']);
    }

    /**
     * The envelope bound is measured on the encoded form: 24,576 two-byte
     * characters (49,152 bytes) go as they are, 24,577 quotes (49,154 bytes
     * escaped) are replaced, and U+2028 counts its three raw bytes.
     */
    public function testTheEnvelopeBoundIsMeasuredOnTheEncodedForm(): void
    {
        $oversized = Constants::oversizedEnvelope();
        self::assertSame(Constants::MAX_ENVELOPE_BYTES + 1, strlen($oversized));
        self::assertStringStartsWith('sgo1.AAAA', $oversized);
        $cases = [
            [str_repeat("\u{00e9}", 24576), false],
            [str_repeat('"', 24577), true],
            [str_repeat('"', 24576), false],
            [str_repeat("\u{2028}", 16384), false],
            [str_repeat("\u{2028}", 16385), true],
            ['sgo1.' . str_repeat('/', 49147), false],
            ['sgo1.' . str_repeat('A', 49148), true],
        ];
        foreach ($cases as $i => [$envelope, $replaced]) {
            $t = FakeTransport::verdict('allow');
            [$c, $logs] = $this->client('http://127.0.0.1:1', transport: $t);
            $c->check(self::sampleEvent(envelope: $envelope));
            $c->check(self::sampleEvent(envelope: $envelope));
            foreach ($t->calls as $n => $call) {
                self::assertSame($replaced ? $oversized : $envelope, json_decode($call['body'], true)['envelope'], 'case ' . $i
                    . ', call ' . $n);
            }
            self::assertSame($replaced ? 1 : 0, $logs->count('warning'), 'case ' . $i);
        }
    }
}
