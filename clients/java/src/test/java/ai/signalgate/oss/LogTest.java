package ai.signalgate.oss;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.System.Logger.Level;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

/** log(), the queue, its thread, the retries and close(). */
class LogTest {
    private static Map<String, String> reason(String r) {
        return Map.of("reason", r);
    }

    private static long ms(long startNanos) {
        return Duration.ofNanos(System.nanoTime() - startNanos).toMillis();
    }

    @Test
    void aLogIsSentOnceOnA2xx() {
        FakeTransport t = new FakeTransport(x -> FakeTransport.status(202, "{\"ok\":true}"));
        try (Client c = FakeTransport.client(t, new CaptureLogger(), b -> b)) {
            c.log(Fixtures.sampleEvent());
            assertTrue(Fixtures.waitFor(Duration.ofSeconds(5), () -> t.count() == 1));
            c.close(Duration.ofSeconds(5));
            assertEquals(0, Fixtures.dropped(c.metrics()), c.metrics().toString());
            assertEquals(1, t.count());
            assertEquals("http://fake.test:8080/v1/log", t.calls().get(0).url());
            assertEquals(Duration.ofMillis(Constants.DEFAULT_LOG_TIMEOUT_MS), t.calls().get(0).options().timeout());
        }
    }

    /** log returns at once and never throws, whatever the event or the transport. */
    @Test
    void logNeverThrowsAndReturnsAtOnce() {
        CaptureLogger logs = new CaptureLogger();
        FakeTransport t = new FakeTransport(x -> FakeTransport.never());
        try (Client c = FakeTransport.client(t, logs, b -> b.logTimeoutMs(60_000))) {
            long start = System.nanoTime();
            for (int i = 0; i < 1000; i++) {
                c.log(Fixtures.sampleEvent());
            }
            assertTrue(ms(start) < 2000, ms(start) + " ms for 1000 logs");
            c.log(null);
            c.log(Event.builder(null, null, null).build());
            c.log(Event.builder("u", "ip", "m").custom(Map.of("v", Double.NaN)).build());
            assertEquals(3, c.metrics().get("log_dropped_total", reason("invalid_event")));
            assertEquals(3, logs.count(Level.WARNING), logs.dump());
            assertTrue(logs.dump().contains("WARN"));
            c.close(Duration.ofMillis(50));
        }
    }

    /** A full queue drops the new event (never the oldest) and warns the first time only. */
    @Test
    void aFullQueueDropsTheNewEventAndWarnsOnce() {
        CaptureLogger logs = new CaptureLogger();
        FakeTransport t = new FakeTransport(x -> FakeTransport.never());
        try (Client c = FakeTransport.client(t, logs, b -> b.logQueueCapacity(2).logTimeoutMs(60_000))) {
            c.log(Event.builder("first", "ip", "m").build());
            assertTrue(Fixtures.waitFor(Duration.ofSeconds(5), () -> t.count() == 1), "the thread holds the first event");
            for (int i = 0; i < 5; i++) {
                c.log(Event.builder("u" + i, "ip", "m").build());
            }
            assertEquals(3, c.metrics().get("log_dropped_total", reason("queue_full")));
            assertEquals(1, logs.count(Level.WARNING), logs.dump());
            assertTrue(logs.dump().contains("capacity=2"));
            c.close(Duration.ofMillis(100));
            assertEquals(3, c.metrics().get("log_dropped_total", reason("closed")));
        }
    }

    /** A 3xx or 4xx is dropped at once as rejected, never retried, with a WARN of the server's error. */
    @Test
    void aRefusedLogIsRejectedWithAWarning() {
        CaptureLogger logs = new CaptureLogger();
        FakeTransport t = new FakeTransport(x -> FakeTransport.status(422,
                "{\"ok\":false,\"error\":{\"code\":\"TIMESTAMP_OUT_OF_WINDOW\",\"message\":\"skewed\",\"request_id\":\"r1\"}}"));
        try (Client c = FakeTransport.client(t, logs, b -> b)) {
            c.log(Fixtures.sampleEvent());
            assertTrue(Fixtures.waitFor(Duration.ofSeconds(5), () -> logs.count(Level.WARNING) == 1));
            assertEquals(1, t.count());
            assertEquals(1, c.metrics().get("log_dropped_total", reason("rejected")));
            assertEquals("WARNING signalgate-oss: log dropped: the server refused it server=http://fake.test:8080 status=422 "
                    + "code=TIMESTAMP_OUT_OF_WINDOW error=\"[422] TIMESTAMP_OUT_OF_WINDOW: skewed\" request_id=r1\n", logs.dump()
                    .lines().filter(l -> l.startsWith("WARNING")).findFirst().orElse("") + "\n");
        }
    }

    /** Network errors and 5xx are retried with a fresh request id and the same bytes, then retry_exhausted. */
    @Test
    void aFailingLogIsRetriedAndExhausted() {
        AtomicInteger n = new AtomicInteger();
        FakeTransport t = new FakeTransport(x -> n.incrementAndGet() % 2 == 0 ? FakeTransport.status(502, "")
                : FakeTransport.failed(new NetworkException("refused")));
        CaptureLogger logs = new CaptureLogger();
        try (Client c = FakeTransport.client(t, logs, b -> b.logRetryBaseMs(1).logMaxRetries(3))) {
            c.log(Fixtures.sampleEvent());
            assertTrue(Fixtures.waitFor(Duration.ofSeconds(5), () -> Fixtures.dropped(c.metrics()) == 1));
            List<FakeTransport.Call> calls = t.calls();
            assertEquals(4, calls.size());
            for (FakeTransport.Call call : calls) {
                assertArrayEquals(calls.get(0).body(), call.body());
            }
            assertEquals(4, calls.stream().map(x -> x.options().requestId()).distinct().count());
            assertEquals(1, c.metrics().get("log_dropped_total", reason("retry_exhausted")));
            assertEquals(0, logs.count(Level.WARNING));
            assertEquals(3, logs.lines().stream().filter(l -> l.text().contains("log attempt failed; retrying")).count());
        }
    }

    @Test
    void theBackoffDoublesAndIsCapped() {
        assertEquals(200, LogQueue.backoffMs(200, 0));
        assertEquals(400, LogQueue.backoffMs(200, 1));
        assertEquals(800, LogQueue.backoffMs(200, 2));
        assertEquals(60_000, LogQueue.backoffMs(200, 40));
        assertEquals(60_000, LogQueue.backoffMs(Integer.MAX_VALUE, 0));
        assertEquals(0, LogQueue.backoffMs(0, 5));
    }

    /** close() halts a backoff: the event in its wait is counted closed, within the deadline plus 100 ms. */
    @Test
    void closeInterruptsTheBackoff() {
        FakeTransport t = new FakeTransport(x -> FakeTransport.status(503, ""));
        try (Client c = FakeTransport.client(t, new CaptureLogger(), b -> b.logRetryBaseMs(30_000))) {
            c.log(Fixtures.sampleEvent());
            assertTrue(Fixtures.waitFor(Duration.ofSeconds(5), () -> t.count() == 1));
            long start = System.nanoTime();
            c.close(Duration.ofMillis(200));
            assertTrue(ms(start) < 200 + 100 + 50, ms(start) + " ms");
            assertEquals(1, c.metrics().get("log_dropped_total", reason("closed")));
            assertEquals(1, t.count());
        }
    }

    /** close() cancels the attempt in flight at its deadline, and counts the rest closed. */
    @Test
    void closeCancelsTheAttemptInFlight() {
        List<CompletableFuture<HttpResponse>> held = new CopyOnWriteArrayList<>();
        FakeTransport t = new FakeTransport(x -> {
            CompletableFuture<HttpResponse> f = FakeTransport.never();
            held.add(f);
            return f;
        });
        try (Client c = FakeTransport.client(t, new CaptureLogger(), b -> b.logTimeoutMs(60_000))) {
            for (int i = 0; i < 5; i++) {
                c.log(Fixtures.sampleEvent());
            }
            assertTrue(Fixtures.waitFor(Duration.ofSeconds(5), () -> held.size() == 1));
            long start = System.nanoTime();
            c.close(Duration.ofMillis(150));
            assertTrue(ms(start) < 150 + 100 + 50, ms(start) + " ms");
            assertTrue(held.get(0).isCancelled());
            assertEquals(5, c.metrics().get("log_dropped_total", reason("closed")));
            assertEquals(1, t.count());
        }
    }

    /** close() keeps delivering, retries included, until the queue is empty: every event is sent, none dropped. */
    @Test
    void closeDrainsTheQueue() {
        AtomicInteger n = new AtomicInteger();
        FakeTransport t = new FakeTransport(x -> n.incrementAndGet() == 1 ? FakeTransport.status(500, "")
                : FakeTransport.status(202, "{}"));
        try (Client c = FakeTransport.client(t, new CaptureLogger(), b -> b.logRetryBaseMs(50))) {
            for (int i = 0; i < 20; i++) {
                c.log(Fixtures.sampleEvent());
            }
            c.close(Duration.ofSeconds(5));
            assertEquals(21, t.count(), "20 events and one retry");
            assertEquals(0, Fixtures.dropped(c.metrics()), c.metrics().toString());
        }
    }

    @Test
    void closeIsIdempotentAndQuickWhenIdle() {
        FakeTransport t = new FakeTransport(x -> FakeTransport.status(202, "{}"));
        Client c = FakeTransport.client(t, new CaptureLogger(), b -> b);
        long start = System.nanoTime();
        c.close();
        c.close(Duration.ofSeconds(1));
        c.close(Duration.ZERO);
        assertTrue(ms(start) < 100);
        assertFalse(t.closed, "an injected transport is never closed by the client");
        c.log(Fixtures.sampleEvent());
        assertEquals(1, c.metrics().get("log_dropped_total", reason("closed")));
        assertEquals(0, t.count());
    }

    /** The default deadline is five times the log timeout. */
    @Test
    void theDefaultCloseDeadlineIsFiveLogTimeouts() {
        FakeTransport t = new FakeTransport(x -> FakeTransport.never());
        for (Duration d : new Duration[] {null, Duration.ZERO, Duration.ofMillis(-5)}) {
            Client c = FakeTransport.client(t, new CaptureLogger(), b -> b.logTimeoutMs(60));
            c.log(Fixtures.sampleEvent());
            c.log(Fixtures.sampleEvent());
            long start = System.nanoTime();
            c.close(d);
            long took = ms(start);
            assertTrue(took >= 250 && took < 300 + 100 + 100, took + " ms");
            assertEquals(2, c.metrics().get("log_dropped_total", reason("closed")), c.metrics().toString());
        }
    }

    /** An unexpected transport failure is not retried, logged at ERROR, and the thread survives for the next event. */
    @Test
    void theThreadSurvivesAnUnexpectedFailure() {
        AtomicInteger n = new AtomicInteger();
        CaptureLogger logs = new CaptureLogger();
        FakeTransport t = new FakeTransport(x -> {
            int i = n.incrementAndGet();
            if (i == 1) {
                throw new IllegalStateException("boom");
            }
            if (i == 2) {
                return FakeTransport.failed(new IllegalArgumentException("boom"));
            }
            if (i == 3) {
                return null;
            }
            return FakeTransport.status(202, "{}");
        });
        try (Client c = FakeTransport.client(t, logs, b -> b.logRetryBaseMs(1))) {
            for (int i = 0; i < 4; i++) {
                c.log(Fixtures.sampleEvent());
            }
            assertTrue(Fixtures.waitFor(Duration.ofSeconds(5), () -> t.count() == 3));
            c.close(Duration.ofSeconds(5));
            assertEquals(3, c.metrics().get("log_dropped_total", reason("retry_exhausted")));
            assertEquals(3, Fixtures.dropped(c.metrics()), "the fourth event is sent: " + c.metrics());
            assertEquals(3, logs.count(Level.ERROR));
            assertEquals(3, t.count(), "the attempt that threw is not recorded by the fake");
        }
    }

    /** One daemon thread named signalgate-oss-log, started by the first event accepted. */
    @Test
    void oneDaemonThreadDeliversTheQueue() {
        FakeTransport t = new FakeTransport(x -> FakeTransport.status(202, "{}"));
        try (Client c = FakeTransport.client(t, new CaptureLogger(), b -> b)) {
            long before = threads().stream().filter(n -> n.equals(Constants.LOG_THREAD_NAME)).count();
            c.log(Fixtures.sampleEvent());
            c.log(Fixtures.sampleEvent());
            assertTrue(Fixtures.waitFor(Duration.ofSeconds(5), () -> t.count() == 2));
            for (Thread th : Thread.getAllStackTraces().keySet()) {
                if (th.getName().equals(Constants.LOG_THREAD_NAME)) {
                    assertTrue(th.isDaemon());
                }
            }
            assertTrue(threads().stream().filter(n -> n.equals(Constants.LOG_THREAD_NAME)).count() <= before + 1);
        }
    }

    private static List<String> threads() {
        return Thread.getAllStackTraces().keySet().stream().map(Thread::getName).toList();
    }

    /** A logger that throws never reaches the caller or the thread. */
    @Test
    void aFailingLoggerNeverReachesTheCaller() {
        System.Logger bad = new System.Logger() {
            @Override
            public String getName() {
                return "bad";
            }

            @Override
            public boolean isLoggable(Level level) {
                return true;
            }

            @Override
            public void log(Level level, java.util.ResourceBundle bundle, String msg, Throwable thrown) {
                throw new IllegalStateException("logger down");
            }

            @Override
            public void log(Level level, java.util.ResourceBundle bundle, String format, Object... params) {
                throw new IllegalStateException("logger down");
            }
        };
        FakeTransport t = new FakeTransport(x -> FakeTransport.status(422, "{}"));
        Client c = Client.builder("http://fake.test", Fixtures.TEST_API_KEY).transport(t).logger(bad).build();
        c.log(Fixtures.sampleEvent());
        c.log(null);
        assertTrue(Fixtures.waitFor(Duration.ofSeconds(5), () -> Fixtures.dropped(c.metrics()) == 2));
        c.close();
        assertEquals(1, c.metrics().get("log_dropped_total", reason("rejected")));
    }
}
