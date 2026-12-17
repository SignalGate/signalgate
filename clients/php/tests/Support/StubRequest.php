<?php

declare(strict_types=1);

namespace SignalGate\Oss\Tests\Support;

/** One request a Stub recorded. */
final class StubRequest
{
    /** @param list<array{0: string, 1: string}> $headers the headers as sent, in order */
    public function __construct(
        public readonly int $n,
        public readonly int $conn,
        public readonly string $method,
        public readonly string $path,
        public readonly array $headers,
        public readonly string $body,
    ) {
    }

    /** The header $name (case-insensitive), or null. */
    public function header(string $name): ?string
    {
        foreach ($this->headers as [$k, $v]) {
            if (strcasecmp($k, $name) === 0) {
                return $v;
            }
        }
        return null;
    }

    /** @return list<string> the header names as sent */
    public function headerNames(): array
    {
        return array_map(static fn (array $h): string => $h[0], $this->headers);
    }
}
