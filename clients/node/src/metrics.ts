/**
 * Thread-safe (single-event-loop) labeled counters.
 *
 * A counter is keyed by name + the *set* of (key, value) label pairs, so label
 * order is irrelevant to identity. `get` on an un-incremented counter returns 0.
 *
 * Node has no real threads, so "thread-safe" reduces to "no `await` between a
 * counter's read and write" - every mutation here is a single synchronous
 * Map read-modify-write, so it's atomic with respect to the event loop.
 */

export type Labels = Record<string, string>;

interface CounterEntry {
  name: string;
  labels: Labels;
  value: number;
}

export class Metrics {
  readonly #counters = new Map<string, CounterEntry>();

  static #canonicalKey(name: string, labels: Labels): string {
    const keys = Object.keys(labels).sort();
    const parts = keys.map(function (k) {
      return k + "=" + labels[k];
    });
    if (parts.length === 0) {
      return name;
    }
    return name + "|" + parts.join("|");
  }

  /** Increment a counter by `by` (default 1). */
  inc(name: string, labels: Labels = {}, by = 1): void {
    const key = Metrics.#canonicalKey(name, labels);
    const existing = this.#counters.get(key);
    if (existing) {
      existing.value += by;
    } else {
      this.#counters.set(key, { name, labels: { ...labels }, value: by });
    }
  }

  /** Read a counter's current value (0 if never incremented). */
  get(name: string, labels: Labels = {}): number {
    const key = Metrics.#canonicalKey(name, labels);
    return this.#counters.get(key)?.value ?? 0;
  }

  /** Raw snapshot: internal keys -> counts. */
  snapshot(): Record<string, number> {
    const out: Record<string, number> = {};
    for (const [key, entry] of this.#counters) {
      out[key] = entry.value;
    }
    return out;
  }

  /** Prometheus-style flat snapshot (labels sorted), e.g. `log_dropped_total{reason="queue_full"}`. */
  snapshotFlat(): Record<string, number> {
    const out: Record<string, number> = {};
    for (const entry of this.#counters.values()) {
      const labelKeys = Object.keys(entry.labels).sort();
      if (labelKeys.length === 0) {
        out[entry.name] = entry.value;
        continue;
      }
      const rendered = labelKeys
        .map(function (k) {
          return k + '="' + entry.labels[k] + '"';
        })
        .join(",");
      out[entry.name + "{" + rendered + "}"] = entry.value;
    }
    return out;
  }
}
