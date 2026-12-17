<?php

declare(strict_types=1);

namespace SignalGate\Oss\Internal;

use SignalGate\Oss\Client;

/**
 * The one shutdown function of the script: a fatal error runs no destructor,
 * and a script can end before its close(). When the script ends (its last
 * line, exit() or a fatal error), it clears the mark of a delivery the end
 * cut off and closes every client that has queued an event and not finished
 * a close(). It holds each client and its queue weakly, so that a client
 * nothing holds is freed and delivers in its destructor; one freed after a
 * fatal error, or an exit() inside its delivery, loses its queue.
 *
 * It prepares nothing for the end but the raise of memory_limit after an
 * out-of-memory error: it runs with what PHP, and the shutdown functions
 * registered before it (a framework's), leave it. One of them that clears
 * or replaces the last error leaves no raise.
 *
 * @internal
 */
final class Shutdown
{
    /**
     * What run() adds to an exhausted memory_limit. The delivery's own peak,
     * measured on PHP 8.5, is about 0.1 MiB for 2xx answers whatever the
     * queue's length, and 0.85 MiB for 1,000 events each refused with a
     * 60,000-byte error that it decodes and logs. 8 MiB is four of the
     * heap's 2 MiB chunks: the delivery's peak several times over, with room
     * for its classes and a PSR-3 logger's own work. (Sentry's PHP SDK raises
     * the limit by 5 MiB for the same reason.)
     */
    public const MEMORY_MARGIN_BYTES = 8 * 1024 * 1024;

    /**
     * Each client that has queued an event and not finished a close(), by
     * its object id: the client and its queue, both held weakly.
     *
     * @var array<int, array{0: \WeakReference<Client>, 1: \WeakReference<LogQueue>}>
     */
    private static array $clients = [];
    private static bool $registered = false;

    private function __construct()
    {
    }

    /** Close $client, whose queue is $queue, at the end of the script. */
    public static function add(Client $client, LogQueue $queue): void
    {
        if (!self::$registered) {
            self::$registered = true;
            register_shutdown_function(static function (): void {
                self::run();
            });
        }
        self::$clients[spl_object_id($client)] = [\WeakReference::create($client), \WeakReference::create($queue)];
    }

    /** $client's close() is done: the shutdown function leaves it and its queue. */
    public static function remove(Client $client): void
    {
        $id = spl_object_id($client);
        if ((self::$clients[$id][0] ?? null)?->get() === $client) {
            unset(self::$clients[$id]);
        }
    }

    private static function run(): void
    {
        if (self::$clients === []) {
            return;
        }
        try {
            $error = error_get_last();
            if ($error !== null && $error['type'] === E_ERROR) {
                self::raiseMemoryLimit($error['message']);
            }
        } catch (\Throwable) {
            // A shutdown function must not fail the script's end.
        }
        foreach (self::$clients as $id => [$ref, $queue]) {
            unset(self::$clients[$id]);
            $client = $ref->get();
            if ($client === null) {
                continue;
            }
            try {
                // A delivery a fatal error or exit() cut off left its mark.
                $queue->get()?->resetDelivery();
                // Also finishes a close() that a fatal error cut off.
                $client->close();
            } catch (\Throwable) {
                // A shutdown function must not fail the script's end.
            }
        }
    }

    /**
     * After an out-of-memory fatal error ($message begins with php-src's
     * "Allowed memory size of <limit> bytes"): memory_limit 8 MiB above the
     * larger of that limit and the memory in use. A limit of -1, or one in
     * bytes already as high (an earlier shutdown function's), is kept, and
     * PHP 8.5's max_memory_limit caps the raise: PHP would refuse a limit
     * past it, or below the memory in use, with a warning that would replace
     * the fatal error as the last error the later shutdown functions read.
     * Where ini_get or ini_set is disabled, nothing is raised.
     */
    private static function raiseMemoryLimit(string $message): void
    {
        $prefix = 'Allowed memory size of ';
        if (!str_starts_with($message, $prefix) || !function_exists('ini_get') || !function_exists('ini_set')) {
            return;
        }
        $usage = memory_get_usage(true);
        $target = max((int) substr($message, strlen($prefix)), $usage) + self::MEMORY_MARGIN_BYTES;
        $max = ini_get('max_memory_limit');
        if ($max !== false && ini_parse_quantity($max) >= 0) {
            $target = min($target, ini_parse_quantity($max));
        }
        $current = (string) ini_get('memory_limit');
        $kept = $current === '-1' || (preg_match('/^[0-9]+$/D', $current) === 1 && (int) $current >= $target);
        if (!$kept && $target > $usage) {
            ini_set('memory_limit', (string) $target);
        }
    }
}
