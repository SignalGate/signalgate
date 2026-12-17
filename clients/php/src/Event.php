<?php

declare(strict_types=1);

namespace SignalGate\Oss;

/**
 * The input of both check() and log(): one request of an end user at one step
 * of your funnel.
 *
 * userId, ip and method are required non-empty strings. The server bounds
 * userId and method to 128 characters and validates ip; the client sends them
 * unchanged. Pass the client IP from your framework's trusted-proxy setting.
 *
 * The rest are optional (named arguments):
 *
 * - timestamp: null means now, taken when check() is called or when log()
 *   queues the event (a retried log resends the same value). A
 *   DateTimeInterface is sent as UTC RFC 3339 with milliseconds
 *   (2026-04-01T13:08:50.123Z), whatever its time zone; a string is sent as
 *   given (the server takes RFC 3339).
 * - envelope: the opaque "sgo1.…" string from the browser collector,
 *   forwarded verbatim; null or "" when the collector could not run (the
 *   server then answers envelope_error ENVELOPE_MISSING).
 * - custom: an optional JSON object of your own (the server takes at most 16
 *   keys and 1 KiB): an array with string keys or a stdClass; null is left
 *   out, [] is sent as {}. A nested empty object is written (object) [] or
 *   new \stdClass, since a nested [] is a JSON array. It is encoded when
 *   check() or log() is called, so it may be changed as soon as the call
 *   returns. Integers keep every digit.
 *
 * The members are not checked here: an event that cannot be sent (a missing
 * or wrong-typed member, a custom value that is not JSON) makes check() throw
 * a {@see ConfigException} and log() drop it.
 */
final class Event
{
    /**
     * @param mixed $userId    string
     * @param mixed $ip        string
     * @param mixed $method    string
     * @param mixed $timestamp \DateTimeInterface|string|null
     * @param mixed $envelope  string|null
     * @param mixed $custom    array<string, mixed>|\stdClass|null
     */
    public function __construct(
        public readonly mixed $userId,
        public readonly mixed $ip,
        public readonly mixed $method,
        public readonly mixed $timestamp = null,
        public readonly mixed $envelope = null,
        public readonly mixed $custom = null,
    ) {
    }
}
