<?php

declare(strict_types=1);

namespace SignalGate\Oss\Internal;

use SignalGate\Oss\Constants;

/**
 * Remembers up to MAX_DISTINCT_VALUES values, for the once-only warnings.
 *
 * @internal
 */
final class OnceSet
{
    /** @var array<string, true> */
    private array $seen = [];

    /** Whether $value is new (and remember it); a value past the bound is never new. */
    public function first(string $value): bool
    {
        if (isset($this->seen[$value]) || count($this->seen) >= Constants::MAX_DISTINCT_VALUES) {
            return false;
        }
        $this->seen[$value] = true;
        return true;
    }
}
