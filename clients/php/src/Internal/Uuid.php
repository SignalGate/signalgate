<?php

declare(strict_types=1);

namespace SignalGate\Oss\Internal;

/**
 * Fresh X-Request-Id values.
 *
 * @internal
 */
final class Uuid
{
    private function __construct()
    {
    }

    /** A random UUID (36 characters of [0-9a-f-], inside the 1 to 64 of [A-Za-z0-9._-] the server keeps). */
    public static function v4(): string
    {
        $b = random_bytes(16);
        $b[6] = chr((ord($b[6]) & 0x0f) | 0x40);
        $b[8] = chr((ord($b[8]) & 0x3f) | 0x80);
        $h = bin2hex($b);
        return substr($h, 0, 8) . '-' . substr($h, 8, 4) . '-' . substr($h, 12, 4) . '-' . substr($h, 16, 4) . '-'
            . substr($h, 20, 12);
    }
}
