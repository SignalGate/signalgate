<?php

declare(strict_types=1);

namespace SignalGate\Oss\Tests\Support;

use SignalGate\Oss\HttpResponse;
use SignalGate\Oss\PostOptions;
use SignalGate\Oss\Transport;

/**
 * An injected transport whose every post() is $answer($url, $body,
 * $options, $n): an HttpResponse, or a throw. It records each call.
 */
final class FakeTransport implements Transport
{
    /** @var list<array{url: string, body: string, options: PostOptions}> */
    public array $calls = [];
    public bool $closed = false;
    /** @var \Closure(string, string, PostOptions, int): HttpResponse */
    private \Closure $answer;

    /** @param callable(string, string, PostOptions, int): HttpResponse $answer */
    public function __construct(callable $answer)
    {
        $this->answer = \Closure::fromCallable($answer);
    }

    /** A transport that answers every call with $status and $body. */
    public static function status(int $status, string $body = '', array $headers = []): self
    {
        return new self(static fn (): HttpResponse => new HttpResponse($status, $headers, $body));
    }

    public static function verdict(string $action, ?string $envelopeError = null): self
    {
        $data = ['check_id' => Stub::CHECK_ID, 'action' => $action, 'processing_time_us' => 812];
        if ($envelopeError !== null) {
            $data['envelope_error'] = $envelopeError;
        }
        return self::status(200, (string) json_encode(['ok' => true, 'data' => $data]), ['X-Request-Id' => 'req-1']);
    }

    public function post(string $url, string $body, PostOptions $options): HttpResponse
    {
        $this->calls[] = ['url' => $url, 'body' => $body, 'options' => $options];
        return ($this->answer)($url, $body, $options, count($this->calls));
    }

    public function close(): void
    {
        $this->closed = true;
    }
}
