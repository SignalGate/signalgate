<?php

declare(strict_types=1);

namespace SignalGate\Oss;

/**
 * One answer, whatever its status, as a {@see Transport} returns it.
 *
 * body holds at most {@see Constants::MAX_ANSWER_BYTES}; truncated reports a
 * longer answer, whose body is then null. bodyError is a
 * {@see CheckTimeoutException} or a {@see NetworkException} when the status
 * and headers arrived but reading the body failed (body is then null, and
 * the client decides on the status alone).
 */
final class HttpResponse
{
    /** @var array<string, string> the headers by lower-cased name (repeated ones joined with ", ") */
    public readonly array $headers;

    /**
     * @param array<string, string> $headers the answer's headers; names are compared case-insensitively
     */
    public function __construct(
        public readonly int $statusCode,
        array $headers,
        public readonly ?string $body,
        public readonly bool $truncated = false,
        public readonly CheckTimeoutException|NetworkException|null $bodyError = null,
    ) {
        $lower = [];
        foreach ($headers as $name => $value) {
            $k = strtolower((string) $name);
            $lower[$k] = isset($lower[$k]) ? $lower[$k] . ', ' . $value : (string) $value;
        }
        $this->headers = $lower;
    }

    /** The header $name (case-insensitive); null when the answer has none or it is empty. */
    public function header(string $name): ?string
    {
        $v = $this->headers[strtolower($name)] ?? null;
        return $v === null || $v === '' ? null : $v;
    }
}
