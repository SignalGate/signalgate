<?php

declare(strict_types=1);

namespace SignalGate\Oss\Tests\Support;

use PHPUnit\Framework\Assert;
use SignalGate\Oss\CheckResult;
use SignalGate\Oss\Event;
use SignalGate\Oss\Metrics;
use SignalGate\Oss\ServerException;

/**
 * The shared contract fixtures of testdata/contract, read in place.
 *
 * The repository root is four directories up from this file
 * (clients/php/tests/Support), checked by the go.mod that declares the
 * repository's module. A missing directory or file fails the test; nothing
 * is skipped. Every loader is strict: an unknown member, a missing one or
 * data after the value fails. Fixtures and bodies are read with json_decode
 * (objects as stdClass) and compared as values, a number as the same double.
 */
final class Contract
{
    public const ROOT_MODULE = 'github.com/SignalGate/signalgate';
    public const CLIENT_TIME = '/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/';
    public const UUIDV7 = '/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/';
    public const REQUEST_ID = '/^[A-Za-z0-9._-]{1,64}$/';
    public const DROP_REASONS = ['queue_full', 'closed', 'retry_exhausted', 'rejected', 'invalid_event'];
    public const TS_TEXT = 'text';
    public const TS_NATIVE = 'native';

    private const EXPECT = ['result', 'raises', 'log', 'reason', 'attempts', 'warn'];
    private const RESULT = ['action', 'is_block', 'check_id', 'envelope_error', 'processing_time_us', 'request_id',
        'failed_open'];
    private const RAISES = ['class', 'status', 'code', 'message_contains', 'hint', 'details', 'request_id'];

    /** @var array<string, mixed> */
    private static array $cache = [];

    public static function repoRoot(): string
    {
        $root = dirname(__DIR__, 4);
        $gomod = @file_get_contents($root . '/go.mod');
        if ($gomod === false) {
            Assert::fail('no go.mod at ' . $root . ': the contract fixtures cannot be read');
        }
        if (preg_match('/^module\s+(\S+)/m', $gomod, $m) !== 1 || trim($m[1], '"') !== self::ROOT_MODULE) {
            Assert::fail($root . '/go.mod does not declare ' . self::ROOT_MODULE);
        }
        return $root;
    }

    public static function dir(string $sub): string
    {
        $d = self::repoRoot() . '/testdata/contract/' . $sub;
        if (!is_dir($d)) {
            Assert::fail('contract fixture directory ' . $d . ' is missing');
        }
        return $d;
    }

    public static function load(string $path): mixed
    {
        $text = @file_get_contents($path);
        if ($text === false) {
            Assert::fail('read fixture ' . $path);
        }
        try {
            return json_decode($text, false, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            Assert::fail($path . ': ' . $e->getMessage());
        }
    }

    /**
     * $obj must be an object with every $required member and no member
     * outside $required and $optional.
     *
     * @param list<string> $required
     * @param list<string> $optional
     */
    public static function members(mixed $obj, string $where, array $required, array $optional = []): \stdClass
    {
        if (!$obj instanceof \stdClass) {
            Assert::fail($where . ': want an object, got ' . self::show($obj));
        }
        $keys = array_keys(get_object_vars($obj));
        $missing = array_diff($required, $keys);
        $unknown = array_diff($keys, $required, $optional);
        if ($missing !== []) {
            Assert::fail($where . ': missing members ' . implode(', ', $missing));
        }
        if ($unknown !== []) {
            Assert::fail($where . ': unknown members ' . implode(', ', $unknown));
        }
        return $obj;
    }

    private static function checkExpect(mixed $x, string $where): void
    {
        $x = self::members($x, $where, [], self::EXPECT);
        if (property_exists($x, 'result')) {
            self::members($x->result, $where . '.result', [], self::RESULT);
        }
        if (property_exists($x, 'raises')) {
            $r = self::members($x->raises, $where . '.raises', ['class'], self::RAISES);
            foreach ($r->details ?? [] as $i => $d) {
                self::members($d, $where . '.raises.details[' . $i . ']', ['field', 'issue'], ['message']);
            }
        }
    }

    public static function requests(): \stdClass
    {
        return self::$cache['requests'] ??= (static function (): \stdClass {
            $path = self::dir('clients') . '/requests.v1.json';
            $f = self::members(self::load($path), 'requests.v1.json', ['contract', 'version', 'description',
                'directives', 'paths', 'headers', 'forbidden_headers', 'cases']);
            if ($f->contract !== 'client-request' || $f->version !== 1 || $f->cases === []) {
                Assert::fail('requests.v1.json: not the client-request contract version 1');
            }
            self::members($f->paths, 'paths', ['check', 'log']);
            foreach ($f->cases as $i => $c) {
                $c = self::members($c, 'cases[' . $i . ']', ['name', 'description', 'event', 'wire'],
                    ['stored_ip', 'stored_envelope_error']);
                self::members($c->event, 'cases[' . $i . '].event', ['user_id', 'ip', 'method'],
                    ['timestamp', 'envelope', 'custom']);
            }
            return $f;
        })();
    }

    public static function responses(): \stdClass
    {
        return self::$cache['responses'] ??= (static function (): \stdClass {
            $path = self::dir('clients') . '/responses.v1.json';
            $f = self::members(self::load($path), 'responses.v1.json', ['contract', 'version', 'description',
                'directives', 'expectations', 'hint', 'max_answer_bytes', 'cases']);
            if ($f->contract !== 'client-response' || $f->version !== 1 || $f->cases === []) {
                Assert::fail('responses.v1.json: not the client-response contract version 1');
            }
            foreach ($f->cases as $i => $c) {
                $c = self::members($c, 'cases[' . $i . ']', ['name', 'description', 'route', 'status', 'headers',
                    'documented', 'expect'], ['path', 'body', 'raw_body', 'body_bytes']);
                if (property_exists($c, 'body') === property_exists($c, 'raw_body')) {
                    Assert::fail('cases[' . $i . '] ' . $c->name . ': exactly one of body and raw_body');
                }
                self::checkExpect($c->expect, 'cases[' . $i . '].expect');
            }
            return $f;
        })();
    }

    public static function t1(): \stdClass
    {
        return self::$cache['t1'] ??= (static function (): \stdClass {
            $path = self::dir('clients') . '/t1-scenarios.v1.json';
            $f = self::members(self::load($path), 't1-scenarios.v1.json', ['contract', 'version', 'description',
                'directives', 'expectations', 'setup', 'scenarios']);
            if ($f->contract !== 'client-t1' || $f->version !== 1 || $f->scenarios === []) {
                Assert::fail('t1-scenarios.v1.json: not the client-t1 contract version 1');
            }
            foreach ($f->scenarios as $i => $s) {
                $s = self::members($s, 'scenarios[' . $i . ']', ['name', 'description', 'base_url', 'api_key', 'call',
                    'event', 'expect', 'stored'], ['calls']);
                self::members($s->event, 'scenarios[' . $i . '].event', ['user_id', 'ip', 'method'],
                    ['timestamp', 'envelope', 'custom']);
                self::checkExpect($s->expect, 'scenarios[' . $i . '].expect');
            }
            return $f;
        })();
    }

    public static function int(mixed $v): int
    {
        if (!is_int($v)) {
            Assert::fail('want an integer, got ' . self::show($v));
        }
        return $v;
    }

    /** A value for a message: a string quoted and cut at 60 bytes, an object as "an object". */
    public static function show(mixed $v): string
    {
        if ($v instanceof \stdClass) {
            return 'an object';
        }
        if (is_string($v)) {
            return '"' . (strlen($v) > 60 ? substr($v, 0, 60) . '…' : $v) . '"';
        }
        return var_export($v, true);
    }

    /**
     * The first difference between two values json_decode read, or null:
     * members in any order, strings exactly, numbers as the same double.
     */
    public static function diff(string $path, mixed $want, mixed $got): ?string
    {
        if ($want instanceof \stdClass) {
            if (!$got instanceof \stdClass) {
                return $path . ': want an object, got ' . self::show($got);
            }
            $w = get_object_vars($want);
            $g = get_object_vars($got);
            $keys = array_unique(array_merge(array_keys($w), array_keys($g)));
            sort($keys, SORT_STRING);
            foreach ($keys as $k) {
                if (!array_key_exists($k, $g)) {
                    return $path . '.' . $k . ': missing member';
                }
                if (!array_key_exists($k, $w)) {
                    return $path . '.' . $k . ': unexpected member';
                }
                $d = self::diff($path . '.' . $k, $w[$k], $g[$k]);
                if ($d !== null) {
                    return $d;
                }
            }
            return null;
        }
        if (is_array($want)) {
            if (!is_array($got) || count($got) !== count($want)) {
                return $path . ': want an array of ' . count($want) . ', got ' . self::show($got);
            }
            foreach ($want as $i => $w) {
                $d = self::diff($path . '[' . $i . ']', $w, $got[$i]);
                if ($d !== null) {
                    return $d;
                }
            }
            return null;
        }
        if (is_int($want) || is_float($want)) {
            return (is_int($got) || is_float($got)) && (float) $want === (float) $got ? null
                : $path . ': want the number ' . var_export($want, true) . ', got ' . self::show($got);
        }
        return $want === $got ? null : $path . ': want ' . self::show($want) . ', got ' . self::show($got);
    }

    /**
     * A value as a PHPUnit data set name: printable, with no double quote (the
     * report's name shape) and no line break.
     */
    public static function label(mixed $v): string
    {
        if (is_string($v)) {
            $esc = preg_replace_callback('/[^\x20-\x7e]|["\\\\]/', static fn (array $m): string => sprintf('\\x%02x', ord($m[0])), $v);
            return "'" . $esc . "'";
        }
        if (is_object($v)) {
            return get_class($v);
        }
        return str_replace('"', "'", var_export($v, true));
    }

    /** A case name as a PHPUnit data set name: no double quote (the report's name shape). */
    public static function name(string $s): string
    {
        return str_replace('"', "'", $s);
    }

    // ---------------------------------------------------------------- events

    public static function clientTime(\DateTimeInterface $t): string
    {
        return \DateTimeImmutable::createFromInterface($t)->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d\TH:i:s.v\Z');
    }

    /** Now, to the millisecond, as the fixtures' "$now". */
    public static function nowMs(\DateTimeImmutable $t): \DateTimeImmutable
    {
        return new \DateTimeImmutable($t->format('Y-m-d\TH:i:s.v\Z'));
    }

    /**
     * The string a "$fill:<length>:<prefix>:<char>" directive of
     * requests.v1.json stands for, or $s itself when it is none.
     */
    public static function resolveFill(string $s): string
    {
        if (!str_starts_with($s, '$fill:')) {
            return $s;
        }
        $parts = explode(':', substr($s, 6), 3);
        if (count($parts) !== 3 || preg_match('/^[0-9]+\z/', $parts[0]) !== 1 || preg_match('/^.\z/su', $parts[2]) !== 1) {
            Assert::fail(substr($s, 0, 40) . ' is not $fill:<length>:<prefix>:<char>');
        }
        [$n, $prefix, $char] = [(int) $parts[0], $parts[1], $parts[2]];
        $plen = preg_match_all('/./su', $prefix);
        if ($n < $plen) {
            Assert::fail(substr($s, 0, 40) . ' is shorter than its prefix');
        }
        return $prefix . str_repeat($char, $n - $plen);
    }

    /**
     * An Event from a fixture event (the shared member names). A member that
     * is absent or null is null. "$now" is $now, passed as the client-form
     * string (form text) or as a DateTimeImmutable in a +03:00 zone (form
     * native); $resolve maps the other strings ($fill).
     *
     * @param callable(string): string $resolve
     */
    public static function event(\stdClass $raw, \DateTimeImmutable $now, ?callable $resolve = null,
        string $form = self::TS_TEXT): Event
    {
        $resolve ??= static fn (string $s): string => $s;
        $text = static function (string $name) use ($raw, $resolve): mixed {
            $v = $raw->{$name} ?? null;
            return is_string($v) ? $resolve($v) : $v;
        };
        $ts = $raw->timestamp ?? null;
        if ($ts === '$now') {
            $ts = $form === self::TS_TEXT ? self::clientTime($now) : $now->setTimezone(new \DateTimeZone('+03:00'));
        }
        return new Event($text('user_id'), $text('ip'), $text('method'), $ts, $text('envelope'), $raw->custom ?? null);
    }

    // ------------------------------------------------------------------ wire

    /**
     * Compare a request body with the fixture's wire: "$now" is $nowText,
     * "$client_now" the client's own clock between $before and $after
     * (within 5 s), in the client form.
     *
     * @return list<string>
     */
    public static function checkWire(\stdClass $wire, string $body, string $nowText, float $before, float $after): array
    {
        try {
            $got = json_decode($body, false, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            return ['the body is not one JSON value: ' . $e->getMessage() . ': ' . substr($body, 0, 200)];
        }
        if (!$got instanceof \stdClass) {
            return ['the body is not an object: ' . substr($body, 0, 200)];
        }
        $errs = [];
        $want = new \stdClass();
        foreach ($wire as $k => $v) {
            if ($k === 'envelope' && is_string($v)) {
                $v = self::resolveFill($v);
            }
            if ($k === 'timestamp' && $v === '$now') {
                $v = $nowText;
            } elseif ($k === 'timestamp' && $v === '$client_now') {
                $s = $got->timestamp ?? null;
                if (!is_string($s) || preg_match(self::CLIENT_TIME, $s) !== 1) {
                    $errs[] = 'timestamp ' . self::show($s) . ' is not UTC RFC 3339 with three fractional digits and Z';
                } else {
                    $t = (float) (new \DateTimeImmutable($s))->format('U.u');
                    if ($t < $before - 5 || $t > $after + 5) {
                        $errs[] = 'timestamp ' . $s . ' is not the client\'s now';
                    }
                }
                $v = $s;
            }
            $want->{$k} = $v;
        }
        $d = self::diff('body', $want, $got);
        if ($d !== null) {
            $errs[] = substr($d, 0, 600) . '; got ' . substr($body, 0, 600);
        }
        return $errs;
    }

    // --------------------------------------------------------------- answers

    /** The exact body the stub writes for a responses.v1.json case. */
    public static function answerBody(\stdClass $case): string
    {
        if (!property_exists($case, 'raw_body')) {
            return json_encode($case->body, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRESERVE_ZERO_FRACTION
                | JSON_THROW_ON_ERROR);
        }
        $s = (string) $case->raw_body;
        if (property_exists($case, 'body_bytes')) {
            $n = self::int($case->body_bytes);
            if (substr_count($s, '$pad') !== 1) {
                Assert::fail($case->name . ': body_bytes needs exactly one $pad');
            }
            $fill = $n - (strlen($s) - 4);
            if ($fill < 0) {
                Assert::fail($case->name . ': body_bytes is shorter than the raw body');
            }
            $s = str_replace('$pad', str_repeat('x', $fill), $s);
        }
        return $s;
    }

    /** The base path the case's client is built with: its path minus the route's own /v1/<route>. */
    public static function basePrefix(\stdClass $case): string
    {
        $route = '/v1/' . $case->route;
        $path = $case->path ?? null;
        if ($path === null || $path === '') {
            return '';
        }
        if (!str_ends_with($path, $route)) {
            Assert::fail($case->name . ': path ' . $path . ' does not end in ' . $route);
        }
        return substr($path, 0, -strlen($route));
    }

    /** @return list<array{0: string, 1: string}> a fixture's headers object as pairs */
    public static function headerPairs(\stdClass $h): array
    {
        $out = [];
        foreach ($h as $k => $v) {
            $out[] = [(string) $k, (string) $v];
        }
        return $out;
    }

    // -------------------------------------------------------------- outcomes

    /**
     * @param list<string> $errs
     */
    private static function optText(array &$errs, string $name, \stdClass $want, string $member, ?string $got): void
    {
        if (!property_exists($want, $member)) {
            return;
        }
        $w = $want->{$member};
        if ($w === null) {
            if ($got !== null && $got !== '') {
                $errs[] = $name . ' = ' . self::show($got) . ', want empty';
            }
        } elseif ($w === '$uuidv7') {
            if ($got === null || preg_match(self::UUIDV7, $got) !== 1) {
                $errs[] = $name . ' = ' . self::show($got) . ', want a UUIDv7';
            }
        } elseif ($got !== $w) {
            $errs[] = $name . ' = ' . self::show($got) . ', want ' . self::show($w);
        }
    }

    /**
     * Compare a check() outcome with the fixture's result or raises.
     *
     * @return list<string>
     */
    public static function checkOutcome(\stdClass $expect, string $hint, ?CheckResult $result, ?\Throwable $error): array
    {
        $errs = [];
        if (property_exists($expect, 'result')) {
            if ($error !== null || $result === null) {
                return ['check() threw ' . ($error === null ? 'nothing' : get_class($error) . ': ' . $error->getMessage())
                    . ', want a result'];
            }
            $r = $expect->result;
            self::optText($errs, 'action', $r, 'action', $result->action);
            if (property_exists($r, 'is_block') && $result->isBlock() !== $r->is_block) {
                $errs[] = 'isBlock() = ' . var_export($result->isBlock(), true) . ', want ' . var_export($r->is_block, true);
            }
            self::optText($errs, 'checkId', $r, 'check_id', $result->checkId);
            self::optText($errs, 'envelopeError', $r, 'envelope_error', $result->envelopeError);
            if (property_exists($r, 'processing_time_us')) {
                $w = $r->processing_time_us;
                $want = $w === null ? null : self::int($w);
                if ($result->processingTimeUs !== $want) {
                    $errs[] = 'processingTimeUs = ' . var_export($result->processingTimeUs, true) . ', want '
                        . var_export($want, true);
                }
            }
            self::optText($errs, 'requestId', $r, 'request_id', $result->requestId);
            if (property_exists($r, 'failed_open') && $result->failedOpen !== $r->failed_open) {
                $errs[] = 'failedOpen = ' . var_export($result->failedOpen, true) . ', want '
                    . var_export($r->failed_open, true);
            }
            return $errs;
        }
        if (property_exists($expect, 'raises')) {
            $x = $expect->raises;
            if ($x->class !== 'ServerError') {
                return ['unknown error class ' . self::show($x->class) . ' in the fixture'];
            }
            if (!$error instanceof ServerException) {
                return ['check() = ' . ($result === null ? 'no result' : 'a result ' . $result->action) . ' and '
                    . ($error === null ? 'no error' : get_class($error)) . ', want a ServerException'];
            }
            $text = $error->getMessage();
            if (property_exists($x, 'status') && $error->statusCode !== self::int($x->status)) {
                $errs[] = 'statusCode = ' . $error->statusCode . ', want ' . self::int($x->status);
            }
            if (property_exists($x, 'status') && $error->getCode() !== $error->statusCode) {
                $errs[] = 'getCode() = ' . $error->getCode() . ', want the status';
            }
            if (property_exists($x, 'code') && $error->errorCode !== ($x->code ?? '')) {
                $errs[] = 'errorCode = ' . self::show($error->errorCode) . ', want ' . self::show($x->code);
            }
            foreach ($x->message_contains ?? [] as $sub) {
                if (!str_contains($error->serverMessage, $sub) || !str_contains($text, $sub)) {
                    $errs[] = 'serverMessage ' . self::show($error->serverMessage) . ' / getMessage() '
                        . self::show($text) . ' lacks ' . self::show($sub);
                }
            }
            if (property_exists($x, 'hint')) {
                $has = $error->hint === $hint && str_ends_with($text, '; ' . $hint);
                if ($x->hint !== $has || (!$x->hint && $error->hint !== null)) {
                    $errs[] = 'hint = ' . self::show($error->hint) . ' in ' . self::show($text) . ', want the hint '
                        . var_export($x->hint, true);
                }
            }
            if (property_exists($x, 'details')) {
                $want = $x->details;
                if (count($error->details) !== count($want)) {
                    $errs[] = count($error->details) . ' details, want ' . count($want);
                } else {
                    foreach ($want as $i => $d) {
                        $g = $error->details[$i];
                        if ($g->field !== $d->field || $g->issue !== $d->issue
                            || (property_exists($d, 'message') && $g->message !== $d->message)) {
                            $errs[] = 'details[' . $i . '] = ' . $g->field . '/' . $g->issue . ', want '
                                . $d->field . '/' . $d->issue;
                        }
                    }
                }
            }
            self::optText($errs, 'requestId', $x, 'request_id', $error->requestId);
            return $errs;
        }
        return ['the fixture expects neither a result nor an error for a check'];
    }

    /**
     * Compare the two counters with what the fixture's expect gives for
     * $calls calls of $route: for check, check_failed_open_total is $calls
     * when result.failed_open is true and 0 otherwise (raises included);
     * for log, read after close(), log_dropped_total is $calls under reason
     * when log is dropped and 0 under every other reason, and 0 under every
     * reason when log is sent (every queued event has ended by then, so the
     * event was sent; the caller proves the send by what the server got).
     *
     * @return list<string>
     */
    public static function counterOutcome(\stdClass $expect, string $route, Metrics $metrics, int $calls = 1): array
    {
        if ($route === 'check') {
            $want = ($expect->result->failed_open ?? false) === true ? $calls : 0;
            $got = $metrics->get('check_failed_open_total');
            return $got === $want ? [] : ['check_failed_open_total = ' . $got . ', want ' . $want];
        }
        $log = $expect->log ?? null;
        $reason = $log === 'dropped' ? ($expect->reason ?? null) : null;
        if (($log !== 'sent' && $log !== 'dropped') || ($log === 'dropped' && !in_array($reason, self::DROP_REASONS, true))) {
            return ['unknown log outcome ' . self::show($log) . ' ' . self::show($reason) . ' in the fixture'];
        }
        $errs = [];
        foreach (self::DROP_REASONS as $r) {
            $want = $r === $reason ? $calls : 0;
            $got = $metrics->get('log_dropped_total', ['reason' => $r]);
            if ($got !== $want) {
                $errs[] = 'log_dropped_total{reason="' . $r . '"} = ' . $got . ', want ' . $want . ' for a log ' . $log;
            }
        }
        return $errs;
    }

    /**
     * Compare the WARNING count after the first call ($first) and after
     * every call ($final) with the fixture's warn.
     *
     * @return list<string>
     */
    public static function warnOutcome(?string $want, int $first, int $final): array
    {
        return match ($want) {
            null => [],
            'none' => $final === 0 ? [] : [$final . ' WARNING lines, want none'],
            'once' => $first === 1 && $final === 1 ? [] : [$first . ' WARNING lines after the first call and ' . $final
                . ' after the last, want exactly one'],
            'yes' => $final >= 1 ? [] : ['no WARNING line, want one'],
            default => ['unknown warn expectation ' . $want],
        };
    }
}
