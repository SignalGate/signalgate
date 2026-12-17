<?php

declare(strict_types=1);

namespace SignalGate\Oss;

/**
 * The client's counters, labelled. A counter is its name plus a set of label
 * pairs; the order of the labels does not matter. The client increments
 * them; callers read them with get(), snapshot() and snapshotFlat().
 *
 * The counters: check_failed_open_total and log_dropped_total{reason}.
 *
 * They live in the process, like the client: under php-fpm a client and its
 * counters last one request. In a child process made by pcntl_fork the
 * counters start again at zero.
 */
final class Metrics
{
    /** @var array<string, array{name: string, labels: array<string, string>, value: int}> */
    private array $counters = [];

    /** @internal the client makes its own */
    public function __construct()
    {
    }

    /**
     * The flat key of a counter, name{k="v",...} with the labels sorted by
     * key, or the bare name when it has none.
     *
     * @param array<string, string|int> $labels
     */
    public static function key(string $name, array $labels = []): string
    {
        if ($labels === []) {
            return $name;
        }
        ksort($labels, SORT_STRING);
        $parts = [];
        foreach ($labels as $k => $v) {
            $parts[] = $k . '="' . $v . '"';
        }
        return $name . '{' . implode(',', $parts) . '}';
    }

    /**
     * @param array<string, string> $labels
     * @internal
     */
    public function inc(string $name, array $labels = []): void
    {
        $key = self::key($name, $labels);
        if (isset($this->counters[$key])) {
            $this->counters[$key]['value']++;
            return;
        }
        ksort($labels, SORT_STRING);
        $this->counters[$key] = ['name' => $name, 'labels' => array_map('strval', $labels), 'value' => 1];
    }

    /**
     * The value of the counter $name with exactly $labels (0 when it was
     * never counted).
     *
     * @param array<string, string|int> $labels
     */
    public function get(string $name, array $labels = []): int
    {
        return $this->counters[self::key($name, $labels)]['value'] ?? 0;
    }

    /**
     * Every counter, sorted by its flat key: a list of
     * ['name' => ..., 'labels' => [...], 'value' => ...].
     *
     * @return list<array{name: string, labels: array<string, string>, value: int}>
     */
    public function snapshot(): array
    {
        $c = $this->counters;
        ksort($c, SORT_STRING);
        return array_values($c);
    }

    /**
     * Every counter by its flat key, for example
     * log_dropped_total{reason="queue_full"} => 1, sorted by key: stable
     * keys, so two snapshots can be compared.
     *
     * @return array<string, int>
     */
    public function snapshotFlat(): array
    {
        $out = [];
        foreach ($this->counters as $key => $c) {
            $out[$key] = $c['value'];
        }
        ksort($out, SORT_STRING);
        return $out;
    }

    /** @internal the counters of a child process made by pcntl_fork start at zero */
    public function reset(): void
    {
        $this->counters = [];
    }
}
