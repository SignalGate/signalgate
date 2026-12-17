<?php

declare(strict_types=1);

namespace SignalGate\Oss;

/**
 * An answer that refuses the request: a 3xx (a redirect is never followed:
 * code REDIRECT_REFUSED), a 4xx, and, when fail-open is off, a 5xx or a
 * malformed 2xx ({@see MalformedResponseException}). A 4xx is a bug in the
 * integration (a bad API key, a base URL that is not this server, a bad
 * event); a bad envelope never gives one (it is a 200 verdict with an
 * envelope error).
 *
 * getMessage() renders "[<status>] <CODE>: <message>; <hint>", leaving out
 * the parts the answer did not carry; getCode() is the HTTP status.
 */
class ServerException extends ClientException
{
    /** The HTTP status of the answer. */
    public readonly int $statusCode;

    /**
     * The error code of the answer's body (for example UNAUTHORIZED),
     * REDIRECT_REFUSED for a 3xx, MALFORMED_RESPONSE for a malformed 2xx, and
     * "" when the answer carries no SignalGate Open Source error (another
     * kind of server, or a body over {@see Constants::MAX_ANSWER_BYTES}).
     */
    public readonly string $errorCode;

    /** The server's message, verbatim ("" when it gives none). */
    public readonly string $serverMessage;

    /** The error body's request_id, else the answer's X-Request-Id header, else null. */
    public readonly ?string $requestId;

    /** @var list<Detail> The body's details, for example the fields a 400 names; empty when none. */
    public readonly array $details;

    /** {@see Constants::BASE_URL_HINT} for a 401, a 404 or a refused redirect, else null; the message ends with it. */
    public readonly ?string $hint;

    /**
     * @param list<Detail> $details
     * @internal the client makes these from an answer
     */
    public function __construct(
        int $statusCode,
        string $errorCode,
        string $serverMessage,
        ?string $requestId = null,
        array $details = [],
        ?string $hint = null,
    ) {
        $this->statusCode = $statusCode;
        $this->errorCode = $errorCode;
        $this->serverMessage = $serverMessage;
        $this->requestId = $requestId;
        $this->details = array_values($details);
        $this->hint = $hint;
        parent::__construct(self::render($statusCode, $errorCode, $serverMessage, $hint), $statusCode);
    }

    public function errorType(): string
    {
        return 'ServerError';
    }

    /** "[<status>] <CODE>: <message>; <hint>", leaving out the parts the answer did not carry. */
    public static function render(int $statusCode, string $code, string $message, ?string $hint): string
    {
        $out = '[' . $statusCode . ']';
        if ($code !== '') {
            $out .= ' ' . $code;
        }
        if ($message !== '' && $code !== '') {
            $out .= ': ' . $message;
        } elseif ($message !== '') {
            $out .= ' ' . $message;
        } elseif ($code === '') {
            $out .= ' the answer carries no SignalGate Open Source error';
        }
        if ($hint !== null && $hint !== '') {
            $out .= '; ' . $hint;
        }
        return $out;
    }
}
