<?php

declare(strict_types=1);

namespace SignalGate\Oss\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use SignalGate\Oss\CheckTimeoutException;
use SignalGate\Oss\Client;
use SignalGate\Oss\ClientException;
use SignalGate\Oss\ConfigException;
use SignalGate\Oss\Constants;
use SignalGate\Oss\HttpResponse;
use SignalGate\Oss\MalformedResponseException;
use SignalGate\Oss\NetworkException;
use SignalGate\Oss\PostOptions;
use SignalGate\Oss\ServerException;
use SignalGate\Oss\Tests\Support\ClientTestCase;
use SignalGate\Oss\Tests\Support\Contract;
use SignalGate\Oss\Tests\Support\FakeTransport;
use SignalGate\Oss\Tests\Support\Stub;
use SignalGate\Oss\Transport;

/** check(): the attempt, the verdict, fail-open and its counter. */
final class CheckTest extends ClientTestCase
{
    /** One attempt to <base>/v1/check with the check timeout and a fresh request id, and no halt. */
    public function testCheckMakesOneAttemptToTheCheckUrl(): void
    {
        $t = FakeTransport::verdict('allow');
        [$c] = $this->client('http://127.0.0.1:1/sg/', transport: $t, checkTimeoutMs: 1234);
        $c->check(self::sampleEvent());
        $c->check(self::sampleEvent());
        self::assertCount(2, $t->calls);
        foreach ($t->calls as $call) {
            self::assertSame('http://127.0.0.1:1/sg/v1/check', $call['url']);
            self::assertSame(1234, $call['options']->timeoutMs);
            self::assertNull($call['options']->haltAtNs);
            self::assertMatchesRegularExpression('/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/',
                $call['options']->requestId);
        }
        self::assertNotSame($t->calls[0]['options']->requestId, $t->calls[1]['options']->requestId);
    }

    /** A verdict is returned as answered, and nothing is counted. */
    public function testAVerdictIsReturnedAsAnswered(): void
    {
        foreach (['allow' => false, 'dry_run_block' => false, 'block' => true] as $action => $blocks) {
            [$c, $logs] = $this->client('http://127.0.0.1:1', transport: FakeTransport::verdict($action));
            $r = $c->check(self::sampleEvent());
            self::assertSame([Stub::CHECK_ID, $action, null, 812, 'req-1', false, $blocks],
                [$r->checkId, $r->action, $r->envelopeError, $r->processingTimeUs, $r->requestId, $r->failedOpen, $r->isBlock()]);
            self::assertSame([], $c->metrics()->snapshotFlat());
            self::assertSame(0, $logs->count('warning'));
        }
    }

    /** @return iterable<string, array{0: callable, 1: string, 2: ?string, 3: class-string, 4?: int}> */
    public static function failures(): iterable
    {
        $rid = ['X-Request-Id' => 'req-answer'];
        yield 'timeout' => [static fn () => throw new CheckTimeoutException('timed out'), 'TimeoutError', null,
            CheckTimeoutException::class];
        yield 'network' => [static fn () => throw new NetworkException('refused'), 'NetworkError', null,
            NetworkException::class];
        yield '500' => [static fn () => new HttpResponse(500, $rid, '{"ok":false,"error":{"code":"INTERNAL_ERROR","message":"m"}}'),
            'ServerError', 'req-answer', ServerException::class];
        yield '599 with no body' => [static fn () => new HttpResponse(599, [], ''), 'ServerError', null, ServerException::class];
        yield '600' => [static fn () => new HttpResponse(600, [], ''), 'ServerError', null, ServerException::class];
        yield 'malformed 2xx' => [static fn () => new HttpResponse(200, $rid, '{"data":{"action":"allow"}}'),
            'MalformedResponse', 'req-answer', MalformedResponseException::class];
        yield 'truncated 2xx' => [static fn () => new HttpResponse(200, $rid, null, true), 'MalformedResponse', 'req-answer',
            MalformedResponseException::class];
        yield '2xx body timeout' => [static fn () => new HttpResponse(200, $rid, null, false, new CheckTimeoutException('t')),
            'TimeoutError', 'req-answer', CheckTimeoutException::class];
        yield '2xx body network' => [static fn () => new HttpResponse(204, $rid, null, false, new NetworkException('n')),
            'NetworkError', 'req-answer', NetworkException::class];
        yield 'unexpected throw' => [static fn () => throw new \RuntimeException('boom'), 'NetworkError', null,
            NetworkException::class, 1];
        yield 'unexpected error' => [static fn () => throw new \Error('boom'), 'NetworkError', null, NetworkException::class, 1];
    }

    /**
     * Every failure that is not a refusal fails open (an allow with
     * failedOpen, the answer's request id kept, check_failed_open_total
     * counted, a DEBUG line naming the error's type), or with failOpen off
     * throws its error, and nothing is counted.
     */
    #[DataProvider('failures')]
    public function testTheFailOpenMatrix(callable $answer, string $type, ?string $rid, string $class, int $errors = 0): void
    {
        [$c, $logs] = $this->client('http://127.0.0.1:1', transport: new FakeTransport($answer));
        $r = $c->check(self::sampleEvent());
        self::assertSame(['allow', true, null, null, null, $rid, false],
            [$r->action, $r->failedOpen, $r->checkId, $r->envelopeError, $r->processingTimeUs, $r->requestId, $r->isBlock()]);
        self::assertSame(['check_failed_open_total' => 1], $c->metrics()->snapshotFlat());
        $debug = $logs->at('debug');
        self::assertCount(1, $debug);
        self::assertStringStartsWith('signalgate-oss: check failed open server=http://127.0.0.1:1 error_type=' . $type, $debug[0][1]);
        self::assertSame($errors, $logs->count('error'));

        [$c, $logs] = $this->client('http://127.0.0.1:1', transport: new FakeTransport($answer), failOpen: false);
        try {
            $c->check(self::sampleEvent());
            self::fail('no exception');
        } catch (ClientException $e) {
            self::assertInstanceOf($class, $e);
            self::assertSame($type, $e->errorType());
            if ($e instanceof MalformedResponseException) {
                self::assertSame(['MALFORMED_RESPONSE', 200, $rid], [$e->errorCode, $e->statusCode, $e->requestId]);
                self::assertSame('[200] MALFORMED_RESPONSE: the answer has no string action and check_id, or is longer than 64 KiB',
                    $e->getMessage());
            }
        }
        self::assertSame([], $c->metrics()->snapshotFlat());
    }

    /**
     * An unexpected throw of an injected transport (or a TypeError when it
     * returns no HttpResponse) fails open as a NetworkError with one ERROR
     * line naming its class, and with failOpen off throws a
     * NetworkException whose previous is the throw.
     */
    public function testAnUnexpectedTransportFailureFailsOpenAsANetworkError(): void
    {
        $bad = new class () implements Transport {
            public function post(string $url, string $body, PostOptions $options): HttpResponse
            {
                return json_decode('null');
            }

            public function close(): void
            {
            }
        };
        foreach ([new FakeTransport(static fn () => throw new \LogicException('secret detail')), $bad] as $t) {
            [$c, $logs] = $this->client('http://127.0.0.1:1', transport: $t);
            self::assertTrue($c->check(self::sampleEvent())->failedOpen);
            $err = $logs->at('error');
            self::assertCount(1, $err);
            self::assertStringStartsWith('signalgate-oss: the check transport threw an unexpected error server=http://127.0.0.1:1 '
                . 'error_type=', $err[0][1]);
            self::assertStringNotContainsString('secret detail', $logs->text());
            [$c] = $this->client('http://127.0.0.1:1', transport: $t, failOpen: false);
            try {
                $c->check(self::sampleEvent());
                self::fail('no exception');
            } catch (NetworkException $e) {
                self::assertInstanceOf(\Throwable::class, $e->getPrevious());
                self::assertStringStartsWith('network error calling http://127.0.0.1:1: the transport threw an unexpected ', $e->getMessage());
            }
        }
    }

    /**
     * A 4xx or a 3xx throws a ServerException whatever failOpen (a broken
     * integration is never an allow): a ServerError, not failed open, so
     * nothing is counted; a redirect has its code and the hint.
     */
    public function testARefusalThrowsWhateverFailOpen(): void
    {
        $answers = [
            [400, ['X-Request-Id' => 'req-h'], '{"ok":false,"error":{"code":"VALIDATION_FAILED","message":"bad ip",'
                . '"request_id":"req-b","details":[{"field":"ip","issue":"invalid"},null]}}',
                '[400] VALIDATION_FAILED: bad ip', 'req-b'],
            [401, [], '{"ok":false,"error":{"code":"UNAUTHORIZED","message":"no key"}}',
                '[401] UNAUTHORIZED: no key; ' . Constants::BASE_URL_HINT, null],
            [307, ['Location' => 'http://elsewhere.example/', 'X-Request-Id' => 'req-r'], '{"ok":false}',
                '[307] REDIRECT_REFUSED: the server answered 307, a redirect, which this client never follows (the API key is '
                . 'not sent to another URL); ' . Constants::BASE_URL_HINT, 'req-r'],
            [418, [], '<html>teapot</html>', '[418] the answer carries no SignalGate Open Source error', null],
            [404, [], '{"ok":false,"error":{"code":7}}', '[404] the answer carries no SignalGate Open Source error; '
                . Constants::BASE_URL_HINT, null],
        ];
        foreach ([true, false] as $failOpen) {
            foreach ($answers as [$status, $headers, $body, $message, $rid]) {
                [$c] = $this->client('http://127.0.0.1:1', transport: FakeTransport::status($status, $body, $headers),
                    failOpen: $failOpen);
                try {
                    $c->check(self::sampleEvent());
                    self::fail('no exception for ' . $status);
                } catch (ServerException $e) {
                    self::assertSame([$message, $status, $status, $rid], [$e->getMessage(), $e->statusCode, $e->getCode(), $e->requestId]);
                    self::assertSame('ServerError', $e->errorType());
                }
                self::assertSame([], $c->metrics()->snapshotFlat());
            }
        }
        [$c] = $this->client('http://127.0.0.1:1', transport: FakeTransport::status(400, $answers[0][2]));
        try {
            $c->check(self::sampleEvent());
        } catch (ServerException $e) {
            self::assertSame(['VALIDATION_FAILED', 'bad ip', 'ip', 'invalid', null, '', ''], [$e->errorCode, $e->serverMessage,
                $e->details[0]->field, $e->details[0]->issue, $e->details[0]->message, $e->details[1]->field, $e->details[1]->issue]);
        }
    }

    /** The rendering of a ServerException leaves out the parts the answer did not carry. */
    public function testTheRenderedServerError(): void
    {
        $cases = [
            [[401, 'UNAUTHORIZED', 'no key', Constants::BASE_URL_HINT], '[401] UNAUTHORIZED: no key; ' . Constants::BASE_URL_HINT],
            [[400, 'VALIDATION_FAILED', '', null], '[400] VALIDATION_FAILED'],
            [[400, '', 'plain text', null], '[400] plain text'],
            [[502, '', '', null], '[502] the answer carries no SignalGate Open Source error'],
            [[404, '', '', Constants::BASE_URL_HINT], '[404] the answer carries no SignalGate Open Source error; ' . Constants::BASE_URL_HINT],
        ];
        foreach ($cases as [$args, $want]) {
            self::assertSame($want, ServerException::render(...$args));
            self::assertSame($want, (new ServerException($args[0], $args[1], $args[2], null, [], $args[3]))->getMessage());
        }
    }

    /** Each distinct envelope_error is returned, warned once and not counted. */
    public function testTheEnvelopeErrorIsWarnedOncePerCode(): void
    {
        $codes = ['ENVELOPE_MISSING', 'ENVELOPE_MISSING', 'INVALID_PAYLOAD', 'ENVELOPE_MISSING'];
        $t = new FakeTransport(static fn (string $u, string $b, PostOptions $o, int $n): HttpResponse => new HttpResponse(200,
            ['X-Request-Id' => 'r' . $n], (string) json_encode(['ok' => true, 'data' => ['check_id' => 'c', 'action' => 'allow',
            'envelope_error' => $codes[$n - 1]]])));
        [$c, $logs] = $this->client('http://127.0.0.1:1', transport: $t);
        foreach ($codes as $code) {
            self::assertSame($code, $c->check(self::sampleEvent())->envelopeError);
        }
        self::assertSame([], $c->metrics()->snapshotFlat());
        $warn = $logs->at('warning');
        self::assertCount(2, $warn);
        self::assertStringStartsWith('signalgate-oss: check answered with an envelope_error; the verdict is the ', $warn[0][1]);
        self::assertStringEndsWith(' invalid_envelope_action or a stricter one from a rule on request fields '
            . '(warned once per code) server=http://127.0.0.1:1 envelope_error=ENVELOPE_MISSING request_id=r1', $warn[0][1]);
        self::assertSame(['server' => 'http://127.0.0.1:1', 'envelope_error' => 'INVALID_PAYLOAD', 'request_id' => 'r3'], $warn[1][2]);
    }

    /** An unknown action is passed through verbatim, does not block, and is warned once. */
    public function testAnUnknownActionIsPassedThroughAndWarnedOnce(): void
    {
        [$c, $logs] = $this->client('http://127.0.0.1:1', transport: FakeTransport::verdict('challenge'));
        foreach ([1, 2] as $_) {
            $r = $c->check(self::sampleEvent());
            self::assertSame(['challenge', false, false], [$r->action, $r->isBlock(), $r->failedOpen]);
        }
        $warn = $logs->at('warning');
        self::assertCount(1, $warn);
        self::assertStringStartsWith('signalgate-oss: check answered with an unknown action; it is passed through and does not '
            . 'block (warned once per action) server=http://127.0.0.1:1 action=challenge', $warn[0][1]);
    }

    /** At most 32 distinct codes and actions are remembered: past that, no warning. */
    public function testDistinctValuesAreBounded(): void
    {
        $t = new FakeTransport(static fn (string $u, string $b, PostOptions $o, int $n): HttpResponse => new HttpResponse(200, [],
            (string) json_encode(['data' => ['check_id' => 'c', 'action' => 'act' . $n, 'envelope_error' => 'CODE_' . $n]])));
        [$c, $logs] = $this->client('http://127.0.0.1:1', transport: $t);
        for ($i = 1; $i <= 40; $i++) {
            $c->check(self::sampleEvent());
        }
        self::assertSame(64, $logs->count('warning'));
        $warned = static fn (string $key): array => array_column(array_column($logs->at('warning'), 2), $key);
        self::assertSame(array_map(static fn (int $n): string => 'CODE_' . $n, range(1, 32)), $warned('envelope_error'));
        self::assertSame(array_map(static fn (int $n): string => 'act' . $n, range(1, 32)), $warned('action'));
    }

    /** A closed client refuses a check without counting it. */
    public function testAClosedClientRefusesACheckAndCountsNothing(): void
    {
        $t = FakeTransport::verdict('allow');
        [$c] = $this->client('http://127.0.0.1:1', transport: $t);
        $c->close();
        try {
            $c->check(self::sampleEvent());
            self::fail('accepted');
        } catch (ConfigException $e) {
            self::assertSame('client is closed', $e->getMessage());
        }
        self::assertSame([], $c->metrics()->snapshotFlat());
        self::assertSame([], $t->calls);
        self::assertFalse($t->closed, 'an injected transport is left open');
    }

    /** check() never queues a log on the caller's behalf. */
    public function testCheckNeverQueuesALog(): void
    {
        $t = FakeTransport::verdict('allow');
        [$c] = $this->client('http://127.0.0.1:1', transport: $t);
        $c->check(self::sampleEvent());
        $c->close();
        self::assertCount(1, $t->calls, 'close() delivered a log');
    }

    /** A verdict is read strictly: one JSON object with a data object holding a string action and check_id. */
    public function testAVerdictIsReadStrictly(): void
    {
        $malformed = ['', ' ', 'null', '[]', '{"data":[]}', '{"data":{}}', "\xEF\xBB\xBF{\"data\":{\"action\":\"allow\",\"check_id\":\"c\"}}",
            '{"data":{"action":"allow","check_id":"c"}} x', '{"data":{"action":"allow","check_id":"c"}}{}',
            '{"data":{"action":"allow","check_id":NaN}}', '{"data":{"action":"allow","check_id":1}}',
            "{\"data\":{\"action\":\"allow\xff\",\"check_id\":\"c\"}}", '{"data":{"action":true,"check_id":"c"}}'];
        foreach ($malformed as $body) {
            [$c, $logs] = $this->client('http://127.0.0.1:1', transport: FakeTransport::status(200, $body));
            $r = $c->check(self::sampleEvent());
            self::assertTrue($r->failedOpen, Contract::label($body));
            self::assertSame(['MalformedResponse'], $logs->failedOpenTypes(), Contract::label($body));
        }
        $ok = ['{"data":{"action":"allow","check_id":""}}' => null,
            '{"data":{"action":"allow","check_id":"c","processing_time_us":12.5,"envelope_error":""}}' => null,
            '{"data":{"action":"allow","check_id":"c","processing_time_us":"12","envelope_error":7}}' => null,
            '{"data":{"action":"allow","check_id":"c","processing_time_us":99999999999999999999}}' => null,
            '{"data":{"action":"allow","check_id":"c","processing_time_us":7,"extra":[1]},"more":{}}' => 7];
        foreach ($ok as $body => $ptu) {
            [$c] = $this->client('http://127.0.0.1:1', transport: FakeTransport::status(200, $body));
            $r = $c->check(self::sampleEvent());
            self::assertFalse($r->failedOpen, $body);
            self::assertSame([$ptu, null], [$r->processingTimeUs, $r->envelopeError], $body);
        }
    }
}
