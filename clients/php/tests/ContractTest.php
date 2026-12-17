<?php

declare(strict_types=1);

namespace SignalGate\Oss\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use SignalGate\Oss\CheckResult;
use SignalGate\Oss\Client;
use SignalGate\Oss\Constants;
use SignalGate\Oss\ServerException;
use SignalGate\Oss\Tests\Support\ClientTestCase;
use SignalGate\Oss\Tests\Support\Contract;
use SignalGate\Oss\Tests\Support\Stub;
use SignalGate\Oss\Tests\Support\StubRequest;

/**
 * The shared contract fixtures of testdata/contract, fed through the real
 * HTTP transport: every answer comes from a local stub server.
 */
final class ContractTest extends ClientTestCase
{
    public function testTheConstantsAreTheFixtures(): void
    {
        $req = Contract::requests();
        $res = Contract::responses();
        self::assertSame('/v1/check', $req->paths->check);
        self::assertSame('/v1/log', $req->paths->log);
        self::assertSame(Constants::BASE_URL_HINT, $res->hint);
        self::assertSame(Constants::MAX_ANSWER_BYTES, Contract::int($res->max_answer_bytes));
    }

    /** @return iterable<string, array{0: int, 1: string, 2: string}> */
    public static function requestCases(): iterable
    {
        foreach (Contract::requests()->cases as $i => $c) {
            foreach (['check', 'log'] as $route) {
                foreach ([Contract::TS_TEXT, Contract::TS_NATIVE] as $form) {
                    yield Contract::name($c->name) . ' / ' . $route . ' / ' . $form => [$i, $route, $form];
                }
            }
        }
    }

    /**
     * Every event of requests.v1.json, given to check() and to log() (with an
     * explicit timestamp as text and as a DateTimeImmutable), reaches the
     * stub as exactly the fixture's wire body, at the fixture's path, with
     * the fixture's headers on every attempt and none of the forbidden ones.
     * The log side answers 503 first, so the retry is seen to resend the same
     * bytes (the defaulted timestamp included) with a fresh X-Request-Id. The
     * stub refuses a body over the server's 64 KiB cap with its 413, so an
     * envelope sent as given where the fixture replaces it fails here as it
     * would against the server; the client warns that it replaced the
     * envelope for the case whose wire envelope is not the event's, and for
     * no other.
     */
    #[DataProvider('requestCases')]
    public function testRequests(int $i, string $route, string $form): void
    {
        $f = Contract::requests();
        $case = $f->cases[$i];
        $now = Contract::nowMs(new \DateTimeImmutable('-1 minute'));
        $stub = $this->stub([
            'big_body' => Stub::error(413, 'PAYLOAD_TOO_LARGE', 'the request body is larger than 64 KiB'),
            'by_path' => [
                '/v1/check' => [Stub::verdict('allow')],
                '/v1/log' => [Stub::error(503, 'INTERNAL_ERROR', 'try again'), Stub::accepted()],
            ],
        ]);
        [$c, $logs] = $this->client($stub->url, logRetryBaseMs: 1);
        $ev = Contract::event($case->event, $now, Contract::resolveFill(...), $form);
        $before = microtime(true);
        if ($route === 'check') {
            $res = $c->check($ev);
            self::assertFalse($res->failedOpen, $logs->text());
            self::assertSame(Stub::CHECK_ID, $res->checkId);
            $wantAttempts = 1;
        } else {
            $c->log($ev);
            $c->close(5.0);
            self::assertSame([], $c->metrics()->snapshotFlat(), 'the log was dropped: ' . $logs->text());
            $wantAttempts = 2;
        }
        $after = microtime(true);
        $reqs = $stub->requests();
        self::assertCount($wantAttempts, $reqs);
        $path = $f->paths->{$route};
        $errs = [];
        foreach ($reqs as $n => $r) {
            if ($r->method !== 'POST' || $r->path !== $path) {
                $errs[] = 'attempt ' . ($n + 1) . ': ' . $r->method . ' ' . $r->path . ', want POST ' . $path;
            }
            $errs = array_merge($errs, self::checkHeaders($f, $r));
            $errs = array_merge($errs, Contract::checkWire($case->wire, $r->body, Contract::clientTime($now),
                $before, $after));
        }
        $wireEnvelope = $case->wire->envelope ?? null;
        $replaced = is_string($wireEnvelope) && Contract::resolveFill($wireEnvelope) !== $ev->envelope ? 1 : 0;
        $warned = count(array_filter($logs->at('warning'), static fn (array $l): bool => str_contains($l[1],
            'an envelope longer than the server accepts was replaced')));
        if ($warned !== $replaced) {
            $errs[] = $warned . ' warnings of a replaced envelope, want ' . $replaced;
        }
        if ($route === 'log') {
            if ($reqs[0]->body !== $reqs[1]->body) {
                $errs[] = 'the retry sent another body';
            }
            if ($reqs[0]->header('X-Request-Id') === $reqs[1]->header('X-Request-Id')) {
                $errs[] = 'the retry reused X-Request-Id';
            }
        }
        self::assertNoErrors($errs, $logs);
    }

    /** @return list<string> */
    private static function checkHeaders(\stdClass $f, StubRequest $r): array
    {
        $errs = [];
        foreach ($f->headers as $name => $want) {
            $got = $r->header($name);
            switch ($name) {
                case 'Authorization':
                    if ($want !== 'Bearer $api_key' || $got !== 'Bearer ' . self::KEY) {
                        $errs[] = 'Authorization = ' . Contract::show($got) . ', want ' . $want . ' with the client\'s key';
                    }
                    break;
                case 'Content-Type':
                    $media = strtolower(trim(explode(';', (string) $got)[0]));
                    if ($got === null || $media !== $want) {
                        $errs[] = 'Content-Type = ' . Contract::show($got) . ', want the media type ' . $want;
                    }
                    break;
                case 'User-Agent':
                    // The fixture's value is the first product of the header; a
                    // comment ("(php/<version>; <os>)") may follow it.
                    $product = str_replace(['$lang', '$version'], ['php', Constants::SDK_VERSION], $want);
                    if ($got !== $product && !str_starts_with((string) $got, $product . ' ')) {
                        $errs[] = 'User-Agent = ' . Contract::show($got) . ', want the product ' . $product . ' first';
                    }
                    break;
                case 'X-Request-Id':
                    if ($want !== '$request_id' || preg_match(Contract::REQUEST_ID, (string) $got) !== 1) {
                        $errs[] = 'X-Request-Id = ' . Contract::show($got) . ', want a fresh 1 to 64 characters of [A-Za-z0-9._-]';
                    }
                    break;
                default:
                    $errs[] = 'header ' . $name . ': no rule in this test for the fixture\'s value ' . Contract::show($want);
            }
        }
        $sent = array_map('strtolower', $r->headerNames());
        foreach ($f->forbidden_headers as $name) {
            if (in_array(strtolower($name), $sent, true)) {
                $errs[] = 'forbidden header ' . $name . ' sent';
            }
        }
        return $errs;
    }

    /** @return iterable<string, array{0: int}> */
    public static function responseCases(): iterable
    {
        foreach (Contract::responses()->cases as $i => $c) {
            yield Contract::name($c->name) => [$i];
        }
    }

    /**
     * Every answer of responses.v1.json, served by the stub, gives the
     * fixture's outcome: the result or the error of check() (twice, so a
     * "once" warning is seen not to repeat), or the fate of a log() after
     * close(), with the attempts (the requests the stub received), the
     * WARNING lines and the two counters, which follow from the expectation
     * (Contract::counterOutcome()). The log retry base is 1 ms (the attempt
     * count is the default 3 retries); every other option is the default.
     */
    #[DataProvider('responseCases')]
    public function testResponses(int $i): void
    {
        $f = Contract::responses();
        $case = $f->cases[$i];
        $body = Contract::answerBody($case);
        if (property_exists($case, 'body_bytes')) {
            self::assertSame(Contract::int($case->body_bytes), strlen($body));
        }
        $wantPath = ($case->path ?? null) ?: '/v1/' . $case->route;
        $stub = $this->stubAnswering(Stub::answer(Contract::int($case->status),
            Contract::headerPairs($case->headers), $body));
        [$c, $logs] = $this->client($stub->url . Contract::basePrefix($case), logRetryBaseMs: 1);
        $expect = $case->expect;
        $errs = [];
        if ($case->route === 'check') {
            $first = 0;
            foreach ([1, 2] as $call) {
                $result = null;
                $error = null;
                try {
                    $result = $c->check(self::sampleEvent());
                } catch (ServerException $e) {
                    $error = $e;
                }
                foreach (Contract::checkOutcome($expect, $f->hint, $result, $error) as $e) {
                    $errs[] = ($call === 1 ? '' : 'second call: ') . $e;
                }
                if ($call === 1) {
                    $errs = array_merge($errs, Contract::counterOutcome($expect, 'check', $c->metrics()));
                    if (property_exists($expect, 'attempts') && $stub->count() !== Contract::int($expect->attempts)) {
                        $errs[] = $stub->count() . ' requests, want ' . Contract::int($expect->attempts);
                    }
                    $first = $logs->count('warning');
                }
            }
            $errs = array_merge($errs, Contract::warnOutcome($expect->warn ?? null, $first, $logs->count('warning')));
        } else {
            $c->log(self::sampleEvent());
            $c->close(2.0);
            $errs = array_merge($errs, Contract::counterOutcome($expect, 'log', $c->metrics()));
            if (property_exists($expect, 'attempts') && $stub->count() !== Contract::int($expect->attempts)) {
                $errs[] = $stub->count() . ' requests, want ' . Contract::int($expect->attempts);
            }
            $n = $logs->count('warning');
            $errs = array_merge($errs, Contract::warnOutcome($expect->warn ?? null, $n, $n));
        }
        foreach ($stub->requests() as $r) {
            if ($r->path !== $wantPath) {
                $errs[] = 'request to ' . $r->path . ', want ' . $wantPath;
            }
        }
        self::assertNoErrors($errs, $logs);
    }

    /**
     * An explicit timestamp given as the client-form text, as a DateTime in
     * UTC and as one in another zone (sub-millisecond digits dropped) is sent
     * as the same string, and the caller's DateTime is left as it was.
     */
    public function testTimestampFormsSendTheSameText(): void
    {
        $s = $this->stubAnswering(Stub::verdict('allow'));
        [$c] = $this->client($s->url);
        $when = new \DateTime('2026-04-01T13:08:50.123999Z');
        $zoned = (new \DateTimeImmutable('2026-04-01T13:08:50.123999Z'))->setTimezone(new \DateTimeZone('Asia/Tokyo'));
        foreach (['2026-04-01T13:08:50.123Z', $when, $zoned] as $ts) {
            $c->check(self::sampleEvent(timestamp: $ts));
        }
        $stamps = array_map(static fn (StubRequest $r): string => json_decode($r->body)->timestamp,
            $s->requests());
        self::assertSame(array_fill(0, 3, '2026-04-01T13:08:50.123Z'), $stamps);
        self::assertSame('2026-04-01T13:08:50.123999+00:00', $when->format('Y-m-d\TH:i:s.uP'));
    }
}
