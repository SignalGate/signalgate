<?php

declare(strict_types=1);

namespace SignalGate\Oss;

/**
 * A logger that writes nothing, to silence the client.
 */
final class DiscardLogger implements Logger
{
    /** @param array<string, scalar|null> $context */
    public function log(string $level, string $message, array $context = []): void
    {
    }
}
