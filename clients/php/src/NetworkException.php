<?php

declare(strict_types=1);

namespace SignalGate\Oss;

/**
 * No answer arrived: a name that does not resolve, a refused connection, a
 * TLS or I/O failure, or an attempt cut off by close() at its deadline
 * (thrown by check() only with failOpen off; otherwise it fails open). Its
 * message names only the server's scheme://host:port.
 */
final class NetworkException extends ClientException
{
    public function errorType(): string
    {
        return 'NetworkError';
    }
}
