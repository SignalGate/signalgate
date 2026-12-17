<?php

declare(strict_types=1);

namespace SignalGate\Oss;

/**
 * The root of the client's exceptions. Every exception this client throws by
 * design is one of its four kinds, so a caller can tell a client error from
 * any other: {@see ConfigException}, {@see CheckTimeoutException},
 * {@see NetworkException} and {@see ServerException} (with its subclass
 * {@see MalformedResponseException}).
 *
 * No message carries the API key, an event value or any part of the base URL
 * beyond the server's scheme://host:port.
 */
abstract class ClientException extends \RuntimeException
{
    /**
     * The error's type name, as the DEBUG line's error_type shows it:
     * ConfigError, TimeoutError, NetworkError, ServerError or
     * MalformedResponse, the same in every client whatever its class names.
     */
    abstract public function errorType(): string;
}
