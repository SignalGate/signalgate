package ai.signalgate.oss;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** The counters: flat keys with sorted labels, label order irrelevant, thread-safe. */
class MetricsTest {
    @Test
    void theFlatKeyAndTheSnapshot() {
        Metrics m = new Metrics();
        m.inc("check_failed_open_total");
        m.inc("log_dropped_total", "reason", "closed");
        Map<String, String> l = new LinkedHashMap<>();
        l.put("z", "1");
        l.put("a", "2");
        m.inc("x_total", l);
        assertEquals(1, m.get("x_total", Map.of("a", "2", "z", "1")));
        assertEquals(0, m.get("x_total"));
        assertEquals(0, m.get("never_total", Map.of()));
        assertEquals(List.of("check_failed_open_total", "log_dropped_total{reason=\"closed\"}", "x_total{a=\"2\",z=\"1\"}"),
                List.copyOf(m.snapshot().keySet()));
        assertEquals("check_failed_open_total", Metrics.key("check_failed_open_total", Map.of()));
        assertEquals("check_failed_open_total", Metrics.key("check_failed_open_total", null));
        m.snapshot().clear();
        assertEquals(1, m.get("check_failed_open_total"));
    }

    @Test
    void countersAreThreadSafe() throws Exception {
        Metrics m = new Metrics();
        Thread[] ts = new Thread[8];
        for (int i = 0; i < ts.length; i++) {
            ts[i] = new Thread(() -> {
                for (int j = 0; j < 10000; j++) {
                    m.inc("n_total", "k", "v");
                }
            });
            ts[i].start();
        }
        for (Thread t : ts) {
            t.join();
        }
        assertEquals(80000, m.get("n_total", Map.of("k", "v")));
    }
}
