<?php

declare(strict_types=1);

namespace SignalGate\Oss;

/**
 * The default logger: PHP's error_log(), one line per call as
 * "<LEVEL> <message>", from $minimumLevel up (warning by default, so a client
 * built for every request of a php-fpm pool does not write its INFO line on
 * every request; pass "info" to see it). Where the line goes is PHP's
 * error_log setting: the SAPI's error log, or stderr for the CLI.
 */
final class ErrorLogLogger implements Logger
{
    private const RANK = ['debug' => 0, 'info' => 1, 'warning' => 2, 'error' => 3];

    private readonly int $minimum;

    /** @param string $minimumLevel debug, info, warning or error */
    public function __construct(string $minimumLevel = 'warning')
    {
        if (!isset(self::RANK[$minimumLevel])) {
            throw new ConfigException('minimumLevel must be debug, info, warning or error');
        }
        $this->minimum = self::RANK[$minimumLevel];
    }

    /** @param array<string, scalar|null> $context */
    public function log(string $level, string $message, array $context = []): void
    {
        if ((self::RANK[$level] ?? 3) < $this->minimum) {
            return;
        }
        error_log(strtoupper($level) . ' ' . $message);
    }
}
