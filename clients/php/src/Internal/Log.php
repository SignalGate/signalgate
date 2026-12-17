<?php

declare(strict_types=1);

namespace SignalGate\Oss\Internal;

use SignalGate\Oss\Constants;

/**
 * How the client writes a line: the fixed message with the prefix, then the
 * attributes as key=value (a value with a space, a quote or "=" is quoted as
 * JSON), and the same attributes as the context. A logger that throws never
 * reaches the caller.
 *
 * @internal
 */
final class Log
{
    /** @param object $logger a SignalGate\Oss\Logger or a Psr\Log\LoggerInterface */
    public function __construct(private readonly object $logger)
    {
    }

    /** @param array<string, scalar|null> $attrs */
    public function debug(string $message, array $attrs = []): void
    {
        $this->line('debug', $message, $attrs);
    }

    /** @param array<string, scalar|null> $attrs */
    public function info(string $message, array $attrs = []): void
    {
        $this->line('info', $message, $attrs);
    }

    /** @param array<string, scalar|null> $attrs */
    public function warning(string $message, array $attrs = []): void
    {
        $this->line('warning', $message, $attrs);
    }

    /** @param array<string, scalar|null> $attrs */
    public function error(string $message, array $attrs = []): void
    {
        $this->line('error', $message, $attrs);
    }

    /** @param array<string, scalar|null> $attrs */
    private function line(string $level, string $message, array $attrs): void
    {
        try {
            $text = Constants::LOG_PREFIX . $message;
            foreach ($attrs as $k => $v) {
                $text .= ' ' . $k . '=' . self::render($v);
            }
            $this->logger->log($level, $text, $attrs);
        } catch (\Throwable) {
            // A failing logger never reaches the caller or the delivery.
        }
    }

    private static function render(mixed $v): string
    {
        if ($v === null) {
            return 'null';
        }
        if (is_bool($v)) {
            return $v ? 'true' : 'false';
        }
        $s = (string) $v;
        if ($s === '' || preg_match('/[\s"=]/', $s) === 1) {
            $q = json_encode($s, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
            return $q === false ? '""' : $q;
        }
        return $s;
    }
}
