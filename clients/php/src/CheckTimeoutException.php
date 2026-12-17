<?php

declare(strict_types=1);

namespace SignalGate\Oss;

/**
 * A request exceeded its deadline: the name lookup, the connection, the TLS
 * handshake, the wait for the answer or the read of its body (thrown by
 * check() only with failOpen off; otherwise it fails open). Its type name is
 * TimeoutError.
 */
final class CheckTimeoutException extends ClientException
{
    public function errorType(): string
    {
        return 'TimeoutError';
    }
}
