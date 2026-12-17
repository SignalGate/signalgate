<?php

declare(strict_types=1);

namespace SignalGate\Oss;

/**
 * One entry of a server error's details: the request field and what is wrong
 * with it, for example field "ip" and issue "invalid".
 */
final class Detail
{
    public function __construct(
        public readonly string $field,
        public readonly string $issue,
        public readonly ?string $message = null,
    ) {
    }
}
