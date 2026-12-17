<?php

declare(strict_types=1);

namespace SignalGate\Oss;

/**
 * Where the client writes its lines. It has the shape of a PSR-3 logger's
 * log() method, and the client also takes any Psr\Log\LoggerInterface (it
 * depends on no package for it). $level is one of debug, info, warning and
 * error; $message is the client's fixed text with its attributes appended as
 * key=value pairs, and $context holds the same attributes.
 *
 * The client writes INFO once from the constructor (the server's
 * scheme://host:port and the client version), WARNING once per distinct
 * envelope_error code and per distinct unknown action, for every log event
 * the server refuses or the client cannot encode, and once for the first
 * full queue and the first replaced envelope; DEBUG for what an outage
 * causes (a failed-open check, a retried or exhausted log, a drop at close);
 * ERROR only when an injected transport throws something unexpected. No line
 * carries the API key, a request body, an event value or a URL other than the
 * server's scheme://host:port. A logger that throws never reaches the caller.
 */
interface Logger
{
    /** @param array<string, scalar|null> $context */
    public function log(string $level, string $message, array $context = []): void;
}
