<?php

declare(strict_types=1);

namespace SignalGate\Oss;

/**
 * The injectable HTTP seam, chiefly so tests can substitute a fake for the
 * network. The client's own is {@see HttpTransport}.
 *
 * post() makes one POST attempt of $body (the JSON the client encoded) to
 * $url within $options->timeoutMs, sending $options->requestId as
 * X-Request-Id, and ends it at about $options->haltAtNs when that is given.
 * It returns the answer whatever its status, and throws a
 * {@see CheckTimeoutException} or a {@see NetworkException} only when no
 * answer arrived. The transport, not the client, sets the Authorization and
 * User-Agent headers. The client never closes a transport it was given.
 */
interface Transport
{
    /** @throws CheckTimeoutException|NetworkException when no answer arrived */
    public function post(string $url, string $body, PostOptions $options): HttpResponse;

    public function close(): void;
}
