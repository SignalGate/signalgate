<?php

declare(strict_types=1);

namespace SignalGate\Oss;

/**
 * An invalid configuration (from the Client constructor), an event that
 * cannot be sent (from check(): a missing user_id, ip or method, a
 * wrong-typed member, a custom value that is not JSON), or a call on a closed
 * client. Its message names the option or the member, never a value.
 */
final class ConfigException extends ClientException
{
    public function errorType(): string
    {
        return 'ConfigError';
    }
}
