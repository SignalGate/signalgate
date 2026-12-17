package ai.signalgate.oss;

import java.util.HashMap;
import java.util.Map;
import java.util.TreeMap;

/**
 * The client's counters, labelled and thread-safe. A counter is its name plus a
 * set of label pairs; the order of the labels does not matter. The client
 * increments them; callers read them with {@link #get(String, Map)} and
 * {@link #snapshot()}.
 */
public final class Metrics {
    private final Map<String, Long> counters = new HashMap<>();

    Metrics() {}

    /**
     * The flat key of a counter, {@code name{k="v",...}} with the labels sorted
     * by key, or the bare name when it has none.
     */
    static String key(String name, Map<String, String> labels) {
        if (labels == null || labels.isEmpty()) {
            return name;
        }
        StringBuilder b = new StringBuilder(name).append('{');
        boolean first = true;
        for (Map.Entry<String, String> e : new TreeMap<>(labels).entrySet()) {
            if (!first) {
                b.append(',');
            }
            first = false;
            b.append(e.getKey()).append("=\"").append(e.getValue()).append('"');
        }
        return b.append('}').toString();
    }

    void inc(String name) {
        inc(name, null);
    }

    void inc(String name, String labelKey, String labelValue) {
        inc(name, Map.of(labelKey, labelValue));
    }

    synchronized void inc(String name, Map<String, String> labels) {
        counters.merge(key(name, labels), 1L, Long::sum);
    }

    /**
     * The value of an unlabelled counter.
     *
     * @param name the counter
     * @return its value, 0 when it was never counted
     */
    public long get(String name) {
        return get(name, null);
    }

    /**
     * The value of a counter for one label set.
     *
     * @param name the counter
     * @param labels its labels (null or empty for none)
     * @return its value, 0 when it was never counted
     */
    public synchronized long get(String name, Map<String, String> labels) {
        return counters.getOrDefault(key(name, labels), 0L);
    }

    /**
     * Every counter by its flat key, for example
     * {@code log_dropped_total{reason="queue_full"}}, sorted by key.
     *
     * @return a copy of the counters
     */
    public synchronized Map<String, Long> snapshot() {
        return new TreeMap<>(counters);
    }

    @Override
    public String toString() {
        return "Metrics" + snapshot();
    }
}
