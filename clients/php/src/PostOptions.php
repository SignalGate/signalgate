<?php

declare(strict_types=1);

namespace SignalGate\Oss;

/**
 * The options of one {@see Transport::post()} attempt.
 */
final class PostOptions
{
    /**
     * @param string $requestId the X-Request-Id to send: fresh for every attempt
     * @param int    $timeoutMs the attempt's one deadline, in milliseconds: it covers resolving
     *                          the host name, connecting (TLS and a proxy included), waiting for
     *                          the answer and reading its body
     * @param ?int   $haltAtNs  close()'s or flush()'s deadline as an hrtime(true) value, or null:
     *                          the attempt ends at about that time, as a NetworkException (or,
     *                          when the answer's status and headers had arrived, as that
     *                          answer with the error of its body), even if its own timeout is
     *                          longer
     */
    public function __construct(
        public readonly string $requestId,
        public readonly int $timeoutMs,
        public readonly ?int $haltAtNs = null,
    ) {
    }
}
