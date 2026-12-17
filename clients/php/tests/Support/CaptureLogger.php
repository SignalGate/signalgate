<?php

declare(strict_types=1);

namespace SignalGate\Oss\Tests\Support;

use SignalGate\Oss\Logger;

/** Collects every line of one client. */
final class CaptureLogger implements Logger
{
    /** @var list<array{0: string, 1: string, 2: array<string, scalar|null>}> */
    public array $lines = [];

    /** @param array<string, scalar|null> $context */
    public function log(string $level, string $message, array $context = []): void
    {
        $this->lines[] = [$level, $message, $context];
    }

    public function count(string $level): int
    {
        return count(array_filter($this->lines, static fn (array $l): bool => $l[0] === $level));
    }

    /** @return list<array{0: string, 1: string, 2: array<string, scalar|null>}> */
    public function at(string $level): array
    {
        return array_values(array_filter($this->lines, static fn (array $l): bool => $l[0] === $level));
    }

    /** @return list<scalar|null> the error_type of each "check failed open" DEBUG line, in order */
    public function failedOpenTypes(): array
    {
        $out = [];
        foreach ($this->at('debug') as [, $message, $context]) {
            if (str_starts_with($message, 'signalgate-oss: check failed open ')) {
                $out[] = $context['error_type'] ?? null;
            }
        }
        return $out;
    }

    /** Every line as "<LEVEL> <message>", for a failure's message. */
    public function text(): string
    {
        return implode("\n", array_map(static fn (array $l): string => strtoupper($l[0]) . ' ' . $l[1], $this->lines));
    }
}
