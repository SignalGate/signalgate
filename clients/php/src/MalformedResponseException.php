<?php

declare(strict_types=1);

namespace SignalGate\Oss;

/**
 * A 2xx answer that is not a verdict (no string action and check_id, not one
 * JSON object, or longer than {@see Constants::MAX_ANSWER_BYTES}), thrown by
 * check() only with failOpen off; its code is MALFORMED_RESPONSE and its
 * type name MalformedResponse.
 */
final class MalformedResponseException extends ServerException
{
    public function errorType(): string
    {
        return 'MalformedResponse';
    }
}
