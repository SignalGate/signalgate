<?php

declare(strict_types=1);

namespace SignalGate\Oss\Internal;

use SignalGate\Oss\CheckResult;
use SignalGate\Oss\ConfigException;
use SignalGate\Oss\Constants;
use SignalGate\Oss\Detail;
use SignalGate\Oss\Event;
use SignalGate\Oss\HttpResponse;
use SignalGate\Oss\ServerException;

/**
 * The data plane's wire: the request body and the two kinds of answer.
 *
 * @internal
 */
final class Wire
{
    /**
     * The encoder's flags: UTF-8 as is (no \u escapes), "/" and U+2028/U+2029
     * as is (as the Node, Python and Java clients write them), floats that
     * stay floats, and every failure an exception.
     */
    public const FLAGS = JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_LINE_TERMINATORS
        | JSON_PRESERVE_ZERO_FRACTION | JSON_THROW_ON_ERROR;

    /** The deepest custom value the encoder takes (json_encode's own default). */
    public const MAX_DEPTH = 512;

    private const NOT_UTF8 = 'holds text that is not valid UTF-8';

    private function __construct()
    {
    }

    /**
     * Validate $event and encode it once, at the call, into the bytes every
     * attempt sends: [body, whether the envelope was replaced]. A missing
     * timestamp is $now. Any failure is a ConfigException whose message names
     * the member and the type, never a value.
     *
     * @return array{0: string, 1: bool}
     */
    public static function encode(mixed $event, \DateTimeImmutable $now): array
    {
        if (!$event instanceof Event) {
            throw new ConfigException('the event must be a SignalGate\Oss\Event, got ' . get_debug_type($event));
        }
        $body = [
            'user_id' => self::text('userId', $event->userId),
            'ip' => self::text('ip', $event->ip),
            'method' => self::text('method', $event->method),
            'timestamp' => self::timestamp($event->timestamp, $now),
        ];
        $replaced = false;
        $envelope = $event->envelope;
        if ($envelope !== null) {
            if (!is_string($envelope)) {
                throw new ConfigException('event.envelope must be a string or null, got ' . get_debug_type($envelope));
            }
            if ($envelope !== '') {
                if (self::envelopeSize($envelope) > Constants::MAX_ENVELOPE_BYTES) {
                    $envelope = Constants::oversizedEnvelope();
                    $replaced = true;
                }
                $body['envelope'] = $envelope;
            }
        }
        $custom = $event->custom;
        if ($custom !== null) {
            if (is_array($custom)) {
                if ($custom !== [] && array_is_list($custom)) {
                    throw new ConfigException('event.custom is a list; it must be a JSON object: an array with string '
                        . 'keys or a stdClass');
                }
            } elseif (!$custom instanceof \stdClass && !$custom instanceof \JsonSerializable) {
                throw new ConfigException('event.custom must be an array with string keys, a stdClass or null, got '
                    . get_debug_type($custom));
            }
            $value = self::value($custom, 1, []);
            if (is_array($value) && array_is_list($value)) {
                if ($value !== []) {
                    throw new ConfigException('event.custom is a list; it must be a JSON object');
                }
                $value = new \stdClass();
            } elseif (!is_array($value) && !$value instanceof \stdClass) {
                throw new ConfigException('event.custom must encode as a JSON object, got ' . get_debug_type($value));
            }
            $body['custom'] = $value;
        }
        return [self::json($body), $replaced];
    }

    /**
     * $value as JSON with the client's flags, every float written with the
     * host's serialize_precision (PHP's default, -1, is the shortest form
     * that reads back as the same value).
     */
    public static function json(mixed $value): string
    {
        try {
            return json_encode($value, self::FLAGS, self::MAX_DEPTH + 2);
        } catch (\JsonException $e) {
            throw new ConfigException('the event cannot be encoded as JSON: ' . self::jsonFault($e));
        }
    }

    /**
     * The bytes $envelope takes inside the request body: the JSON string's
     * content as this client's encoder writes it (escapes included, quotes
     * excluded), in UTF-8.
     */
    public static function envelopeSize(string $envelope): int
    {
        if (preg_match('//u', $envelope) !== 1) {
            throw new ConfigException('event.envelope ' . self::NOT_UTF8);
        }
        return strlen(self::json($envelope)) - 2;
    }

    /** UTC RFC 3339 with exactly three fractional digits and Z. */
    public static function formatTimestamp(\DateTimeInterface $ts): string
    {
        $u = \DateTimeImmutable::createFromInterface($ts)->setTimezone(new \DateTimeZone('UTC'));
        $year = (int) $u->format('Y');
        if ($year < 1 || $year > 9999) {
            throw new ConfigException('event.timestamp is outside the years 1 to 9999 in UTC');
        }
        return $u->format('Y-m-d\TH:i:s.v\Z');
    }

    private static function text(string $name, mixed $value): string
    {
        if (!is_string($value)) {
            throw new ConfigException('event.' . $name . ' must be a string, got ' . get_debug_type($value));
        }
        if ($value === '') {
            throw new ConfigException('event.' . $name . ' is required');
        }
        if (preg_match('//u', $value) !== 1) {
            throw new ConfigException('event.' . $name . ' ' . self::NOT_UTF8);
        }
        return $value;
    }

    private static function timestamp(mixed $ts, \DateTimeImmutable $now): string
    {
        if ($ts === null) {
            return self::formatTimestamp($now);
        }
        if ($ts instanceof \DateTimeInterface) {
            return self::formatTimestamp($ts);
        }
        if (is_string($ts)) {
            if ($ts === '') {
                throw new ConfigException('event.timestamp is empty; pass null for now');
            }
            if (preg_match('//u', $ts) !== 1) {
                throw new ConfigException('event.timestamp ' . self::NOT_UTF8);
            }
            return $ts;
        }
        throw new ConfigException('event.timestamp must be a DateTimeInterface, an RFC 3339 string or null, got '
            . get_debug_type($ts));
    }

    /**
     * A copy of the custom value $v that json_encode writes as JSON: null,
     * booleans, integers, finite floats, UTF-8 strings, arrays, stdClass
     * objects and the results of JsonSerializable. Anything else (another
     * object, an enum, a closure, a resource, NAN or INF, a cycle, nesting
     * past MAX_DEPTH) is refused naming its type.
     *
     * @param array<int, true> $path the ids of the objects being walked
     */
    private static function value(mixed $v, int $depth, array $path): mixed
    {
        if ($v === null || is_bool($v) || is_int($v)) {
            return $v;
        }
        if (is_float($v)) {
            if (!is_finite($v)) {
                throw new ConfigException('event.custom holds a float that is not finite (NAN or INF), which JSON '
                    . 'cannot hold');
            }
            return $v;
        }
        if (is_string($v)) {
            if (preg_match('//u', $v) !== 1) {
                throw new ConfigException('event.custom ' . self::NOT_UTF8);
            }
            return $v;
        }
        if ($depth > self::MAX_DEPTH) {
            throw new ConfigException('event.custom is nested too deeply to be sent as JSON');
        }
        if (is_array($v)) {
            $out = [];
            foreach ($v as $k => $item) {
                if (is_string($k) && preg_match('//u', $k) !== 1) {
                    throw new ConfigException('event.custom has a key that is not valid UTF-8');
                }
                $out[$k] = self::value($item, $depth + 1, $path);
            }
            return $out;
        }
        if (is_object($v)) {
            $id = spl_object_id($v);
            if (isset($path[$id])) {
                throw new ConfigException('event.custom holds a cycle (an object inside itself), which JSON cannot '
                    . 'hold');
            }
            $path[$id] = true;
            if ($v instanceof \JsonSerializable) {
                try {
                    $inner = $v->jsonSerialize();
                } catch (\Throwable $e) {
                    throw new ConfigException('event.custom cannot be encoded as JSON: the jsonSerialize() of '
                        . get_class($v) . ' threw ' . get_class($e));
                }
                return self::value($inner, $depth + 1, $path);
            }
            if (get_class($v) === \stdClass::class) {
                $out = new \stdClass();
                foreach (get_object_vars($v) as $k => $item) {
                    $key = (string) $k;
                    if (preg_match('//u', $key) !== 1) {
                        throw new ConfigException('event.custom has a key that is not valid UTF-8');
                    }
                    $out->{$key} = self::value($item, $depth + 1, $path);
                }
                return $out;
            }
        }
        throw new ConfigException('event.custom holds a value of type ' . get_debug_type($v) . ', which is not JSON '
            . '(it takes null, bool, int, finite float, string, array, stdClass and JsonSerializable)');
    }

    /** The rule a JsonException broke, never the value. */
    private static function jsonFault(\JsonException $e): string
    {
        return match ($e->getCode()) {
            JSON_ERROR_DEPTH => 'it is nested too deeply',
            JSON_ERROR_UTF8, JSON_ERROR_UTF16 => 'it holds text that is not valid UTF-8',
            JSON_ERROR_RECURSION => 'it holds a cycle',
            JSON_ERROR_INF_OR_NAN => 'it holds a float that is not finite',
            JSON_ERROR_UNSUPPORTED_TYPE => 'it holds a value of a type JSON cannot hold',
            default => 'json_encode error ' . $e->getCode(),
        };
    }

    /**
     * Exactly one JSON value in UTF-8 with objects as stdClass and integers
     * past PHP_INT_MAX as strings; null (with $ok false) when the body is not
     * JSON (NaN, Infinity, a byte-order mark and data after the value are not).
     */
    private static function strictJson(string $body, ?bool &$ok): mixed
    {
        try {
            $ok = true;
            return json_decode($body, false, 512, JSON_THROW_ON_ERROR | JSON_BIGINT_AS_STRING);
        } catch (\JsonException) {
            $ok = false;
            return null;
        }
    }

    /**
     * A 2xx check answer: {"data": {"check_id", "action",
     * "processing_time_us"?, "envelope_error"?}} with unknown members
     * ignored. null (malformed) when it is not one JSON object, has no data
     * object, lacks a string action or check_id, or was longer than the cap.
     */
    public static function parseVerdict(HttpResponse $resp): ?CheckResult
    {
        if ($resp->truncated || $resp->body === null) {
            return null;
        }
        $top = self::strictJson($resp->body, $ok);
        if (!$ok || !$top instanceof \stdClass) {
            return null;
        }
        $data = self::member($top, 'data');
        if (!$data instanceof \stdClass) {
            return null;
        }
        $action = self::member($data, 'action');
        $checkId = self::member($data, 'check_id');
        if (!is_string($action) || !is_string($checkId)) {
            return null;
        }
        $ptu = self::member($data, 'processing_time_us');
        $env = self::member($data, 'envelope_error');
        return new CheckResult(
            $checkId,
            $action,
            is_string($env) && $env !== '' ? $env : null,
            is_int($ptu) ? $ptu : null,
            $resp->header('X-Request-Id'),
            false,
        );
    }

    /**
     * The ServerException of a non-2xx answer. A 3xx is REDIRECT_REFUSED. A
     * body that is not a SignalGate error (another kind of server, an
     * unreadable body or one over the cap) gives an empty code. A 401, a 404
     * and a 3xx carry the base URL hint.
     */
    public static function serverError(HttpResponse $resp): ServerException
    {
        $status = $resp->statusCode;
        $code = '';
        $message = '';
        $requestId = $resp->header('X-Request-Id');
        $details = [];
        if ($status >= 300 && $status < 400) {
            $code = 'REDIRECT_REFUSED';
            $message = 'the server answered ' . $status . ', a redirect, which this client never follows (the API key '
                . 'is not sent to another URL)';
        } elseif ($resp->bodyError === null && !$resp->truncated && $resp->body !== null) {
            $parsed = self::errorBody($resp->body);
            if ($parsed !== null) {
                [$code, $message, $rid, $details] = $parsed;
                if ($rid !== '') {
                    $requestId = $rid;
                }
            }
        }
        $hint = $status === 401 || $status === 404 || ($status >= 300 && $status < 400) ? Constants::BASE_URL_HINT : null;
        return new ServerException($status, $code, $message, $requestId, $details, $hint);
    }

    /**
     * The error of a SignalGate error answer with typed members: a code, a
     * message, a request id and details of {field, issue, message?}; null when
     * the body is not such an answer (or any member has the wrong type).
     *
     * @return array{0: string, 1: string, 2: string, 3: list<Detail>}|null
     */
    private static function errorBody(string $body): ?array
    {
        $top = self::strictJson($body, $ok);
        if (!$ok || !$top instanceof \stdClass) {
            return null;
        }
        $err = self::member($top, 'error');
        if (!$err instanceof \stdClass) {
            return null;
        }
        $code = self::textOrEmpty(self::member($err, 'code'));
        $message = self::textOrEmpty(self::member($err, 'message'));
        $requestId = self::textOrEmpty(self::member($err, 'request_id'));
        if ($code === null || $message === null || $requestId === null) {
            return null;
        }
        $raw = self::member($err, 'details');
        $details = [];
        if ($raw !== null) {
            if (!is_array($raw)) {
                return null;
            }
            foreach ($raw as $d) {
                if ($d === null) {
                    $details[] = new Detail('', '');
                    continue;
                }
                if (!$d instanceof \stdClass) {
                    return null;
                }
                $f = self::textOrEmpty(self::member($d, 'field'));
                $i = self::textOrEmpty(self::member($d, 'issue'));
                $m = self::member($d, 'message');
                if ($f === null || $i === null || ($m !== null && !is_string($m))) {
                    return null;
                }
                $details[] = new Detail($f, $i, $m);
            }
        }
        return [$code, $message, $requestId, $details];
    }

    private static function member(\stdClass $o, string $name): mixed
    {
        return property_exists($o, $name) ? $o->{$name} : null;
    }

    /** A string member as is, null or absent as "", anything else null (a type mismatch). */
    private static function textOrEmpty(mixed $v): ?string
    {
        if ($v === null) {
            return '';
        }
        return is_string($v) ? $v : null;
    }
}
