<?php

declare(strict_types=1);

namespace SignalGate\Oss\Internal;

/**
 * Where a transport's API key lives: beside the object, not in it, so that
 * no dump of the object (var_dump, print_r, var_export, an (array) cast,
 * serialize, a debugger's view of its properties) can show it. The entry
 * goes with its object.
 *
 * @internal
 */
final class Secret
{
    /** @var \WeakMap<object, string>|null */
    private static ?\WeakMap $values = null;

    private function __construct()
    {
    }

    public static function put(object $owner, #[\SensitiveParameter] string $value): void
    {
        self::$values ??= new \WeakMap();
        self::$values[$owner] = $value;
    }

    public static function get(object $owner): string
    {
        return self::$values[$owner] ?? '';
    }
}
