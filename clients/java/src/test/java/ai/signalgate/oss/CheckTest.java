package ai.signalgate.oss;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.System.Logger.Level;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;
import org.junit.jupiter.api.Test;

/** check(): the fail-open matrix, the failed-open count, the warnings and the caller's interrupt. */
class CheckTest {
    private static Client client(Function<FakeTransport.Call, CompletableFuture<HttpResponse>> answer, CaptureLogger logs,
            boolean failOpen) {
        return FakeTransport.client(new FakeTransport(answer), logs, b -> b.failOpen(failOpen));
    }

    @Test
    void aVerdictIsReturned() {
        CaptureLogger logs = new CaptureLogger();
        try (Client c = client(x -> FakeTransport.verdict("allow"), logs, true)) {
            CheckResult r = c.check(Fixtures.sampleEvent());
            assertEquals("allow", r.action());
            assertEquals("answer-rid", r.requestId());
            assertEquals(Fixtures.TEST_CHECK_ID, r.checkId());
            assertNull(r.processingTimeUs());
            assertEquals(0, c.metrics().get("check_failed_open_total"));
            assertEquals(0, logs.count(Level.WARNING));
        }
    }

    /** Every failure with no verdict fails open, counted and logged at DEBUG with its type; with fail-open off it is thrown. */
    @Test
    void theFailOpenMatrix() {
        record Case(String type, Function<FakeTransport.Call, CompletableFuture<HttpResponse>> answer,
                Class<? extends ClientException> thrown, String requestId) {}
        List<Case> cases = List.of(
                new Case("TimeoutError", x -> FakeTransport.failed(new CheckTimeoutException("timed out")), CheckTimeoutException.class,
                        null),
                new Case("NetworkError", x -> FakeTransport.failed(new NetworkException("refused")), NetworkException.class, null),
                new Case("ServerError", x -> FakeTransport.status(503, ""), ServerException.class, "answer-rid"),
                new Case("ServerError", x -> FakeTransport.status(599, "{\"error\":{\"code\":\"X\"}}"), ServerException.class,
                        "answer-rid"),
                new Case("MalformedResponse", x -> FakeTransport.status(200, "{}"), MalformedResponseException.class, "answer-rid"),
                new Case("MalformedResponse", x -> CompletableFuture.completedFuture(new HttpResponse(204, null, null, false, null)),
                        MalformedResponseException.class, null),
                new Case("TimeoutError", x -> CompletableFuture.completedFuture(new HttpResponse(200,
                        Map.of("X-Request-Id", List.of("rid-body")), null, false, new CheckTimeoutException("body"))),
                        CheckTimeoutException.class, "rid-body"),
                new Case("NetworkError", x -> CompletableFuture.completedFuture(new HttpResponse(201, null, null, false,
                        new NetworkException("reset"))), NetworkException.class, null));
        for (Case k : cases) {
            CaptureLogger logs = new CaptureLogger();
            try (Client c = client(k.answer(), logs, true)) {
                CheckResult r = c.check(Fixtures.sampleEvent());
                assertTrue(r.failedOpen(), k.type());
                assertEquals("allow", r.action());
                assertFalse(r.isBlock());
                assertNull(r.checkId());
                assertNull(r.envelopeError());
                assertNull(r.processingTimeUs());
                assertEquals(k.requestId(), r.requestId(), k.type());
                assertEquals(1, c.metrics().get("check_failed_open_total"));
                assertEquals(0, logs.count(Level.WARNING), "a failed-open check is logged at DEBUG only");
                assertTrue(logs.dump().contains("DEBUG signalgate-oss: check failed open server=http://fake.test:8080 error_type="
                        + k.type()), logs.dump());
            }
            try (Client c = client(k.answer(), new CaptureLogger(), false)) {
                ClientException e = assertThrows(k.thrown(), () -> c.check(Fixtures.sampleEvent()));
                assertEquals(k.type(), e.errorType());
                assertEquals(0, c.metrics().get("check_failed_open_total"));
            }
        }
    }

    @Test
    void aMalformedAnswerWithFailOpenOffIsAServerErrorOfItsOwnCode() {
        try (Client c = client(x -> FakeTransport.status(200, "not json"), new CaptureLogger(), false)) {
            MalformedResponseException e = assertThrows(MalformedResponseException.class, () -> c.check(Fixtures.sampleEvent()));
            assertInstanceOf(ServerException.class, e);
            assertEquals("MALFORMED_RESPONSE", e.code());
            assertEquals(200, e.statusCode());
            assertEquals("answer-rid", e.requestId());
            assertEquals("[200] MALFORMED_RESPONSE: the answer has no string action and check_id, or is longer than 64 KiB",
                    e.getMessage());
        }
    }

    /** A 3xx or 4xx throws whatever fail-open says, and is never retried. */
    @Test
    void aRefusalThrows() {
        for (int status : new int[] {301, 307, 400, 401, 404, 413, 422, 499}) {
            FakeTransport t = new FakeTransport(x -> FakeTransport.status(status, "{}"));
            try (Client c = FakeTransport.client(t, new CaptureLogger(), b -> b)) {
                ServerException e = assertThrows(ServerException.class, () -> c.check(Fixtures.sampleEvent()));
                assertEquals(status, e.statusCode());
                assertEquals(1, t.count());
                assertEquals(0, c.metrics().get("check_failed_open_total"));
            }
        }
    }

    @Test
    void aBadEventIsAConfigErrorWithoutARequest() {
        FakeTransport t = new FakeTransport(x -> FakeTransport.verdict("allow"));
        try (Client c = FakeTransport.client(t, new CaptureLogger(), b -> b)) {
            assertThrows(ConfigException.class, () -> c.check(Event.builder("", "ip", "m").build()));
            assertThrows(ConfigException.class, () -> c.check(null));
            assertEquals(0, t.count());
        }
    }

    /** An injected transport that fails in a way no transport should: one ERROR line, then a network error. */
    @Test
    void anUnexpectedTransportFailureFailsOpenAsANetworkError() {
        List<Function<FakeTransport.Call, CompletableFuture<HttpResponse>>> answers = List.of(
                x -> {
                    throw new IllegalStateException("boom");
                },
                x -> FakeTransport.failed(new IllegalStateException("boom")),
                x -> FakeTransport.failed(new ServerException(500, "", "", null, null, null)),
                x -> {
                    CompletableFuture<HttpResponse> f = new CompletableFuture<>();
                    f.cancel(true);
                    return f;
                });
        for (Function<FakeTransport.Call, CompletableFuture<HttpResponse>> a : answers) {
            CaptureLogger logs = new CaptureLogger();
            try (Client c = client(a, logs, true)) {
                CheckResult r = c.check(Fixtures.sampleEvent());
                assertTrue(r.failedOpen());
                assertTrue(logs.dump().contains("check failed open server=http://fake.test:8080 error_type=NetworkError "),
                        logs.dump());
                assertEquals(1, logs.count(Level.ERROR), logs.dump());
                assertFalse(logs.dump().contains("boom"), "the line names the class, not the message");
            }
            try (Client c = client(a, new CaptureLogger(), false)) {
                assertThrows(NetworkException.class, () -> c.check(Fixtures.sampleEvent()));
            }
        }
    }

    /** A transport that ignores the deadline is cut off just after it, and the attempt cancelled. */
    @Test
    void aTransportThatNeverAnswersIsCutOff() {
        AtomicReference<CompletableFuture<HttpResponse>> held = new AtomicReference<>();
        CaptureLogger logs = new CaptureLogger();
        try (Client c = FakeTransport.client(new FakeTransport(x -> {
            CompletableFuture<HttpResponse> f = FakeTransport.never();
            held.set(f);
            return f;
        }), logs, b -> b.checkTimeoutMs(100))) {
            long start = System.nanoTime();
            CheckResult r = c.check(Fixtures.sampleEvent());
            long ms = Duration.ofNanos(System.nanoTime() - start).toMillis();
            assertTrue(r.failedOpen());
            assertTrue(ms < 100 + LogQueue.BACKSTOP_MS + 150, ms + " ms");
            assertTrue(held.get().isCancelled());
            assertTrue(logs.dump().contains("check failed open server=http://fake.test:8080 error_type=TimeoutError "),
                    logs.dump());
        }
    }

    /** An interrupted caller gets a NetworkException, never a failed-open allow, and keeps its interrupt status. */
    @Test
    void anInterruptedCallerIsNotFailedOpen() throws Exception {
        AtomicReference<CompletableFuture<HttpResponse>> held = new AtomicReference<>();
        FakeTransport t = new FakeTransport(x -> {
            CompletableFuture<HttpResponse> f = FakeTransport.never();
            held.set(f);
            return f;
        });
        try (Client c = FakeTransport.client(t, new CaptureLogger(), b -> b.checkTimeoutMs(10_000))) {
            AtomicReference<Throwable> thrown = new AtomicReference<>();
            AtomicReference<Boolean> flag = new AtomicReference<>();
            Thread caller = new Thread(() -> {
                try {
                    c.check(Fixtures.sampleEvent());
                } catch (Throwable e) {
                    thrown.set(e);
                }
                flag.set(Thread.currentThread().isInterrupted());
            });
            caller.start();
            assertTrue(Fixtures.waitFor(Duration.ofSeconds(5), () -> held.get() != null));
            long start = System.nanoTime();
            caller.interrupt();
            caller.join(5000);
            assertTrue(Duration.ofNanos(System.nanoTime() - start).toMillis() < 1000);
            assertInstanceOf(NetworkException.class, thrown.get());
            assertTrue(flag.get(), "the interrupt status is kept");
            assertTrue(held.get().isCancelled(), "the attempt is cancelled");
            assertEquals(0, c.metrics().get("check_failed_open_total"));
            // Interrupted before the call: no request at all.
            int before = t.count();
            Thread.currentThread().interrupt();
            try {
                assertThrows(NetworkException.class, () -> c.check(Fixtures.sampleEvent()));
            } finally {
                assertTrue(Thread.interrupted());
            }
            assertEquals(before, t.count());
        }
    }

    @Test
    void anUnknownActionIsPassedThroughAndWarnedOnce() {
        CaptureLogger logs = new CaptureLogger();
        try (Client c = client(x -> FakeTransport.verdict("quarantine"), logs, true)) {
            for (int i = 0; i < 3; i++) {
                CheckResult r = c.check(Fixtures.sampleEvent());
                assertEquals("quarantine", r.action());
                assertFalse(r.isBlock());
            }
            assertEquals(1, logs.count(Level.WARNING));
            assertTrue(logs.dump().contains("action=quarantine request_id=answer-rid"), logs.dump());
        }
    }

    /** At most 32 distinct envelope codes and actions are remembered; past that no WARN. */
    @Test
    void distinctValuesAreBounded() {
        AtomicReference<Integer> n = new AtomicReference<>(0);
        CaptureLogger logs = new CaptureLogger();
        try (Client c = client(x -> {
            int i = n.getAndUpdate(v -> v + 1);
            return FakeTransport.status(200, "{\"data\":{\"check_id\":\"c\",\"action\":\"a" + i + "\",\"envelope_error\":\"E" + i
                    + "\"}}");
        }, logs, true)) {
            for (int i = 0; i < 40; i++) {
                c.check(Fixtures.sampleEvent());
            }
            assertEquals(64, logs.count(Level.WARNING), "32 codes and 32 actions");
            assertTrue(logs.dump().contains("envelope_error=E31 "), logs.dump());
            assertFalse(logs.dump().contains("envelope_error=E32 "), logs.dump());
        }
    }

    @Test
    void theEnvelopeErrorIsReturnedAndWarnedOncePerCode() {
        CaptureLogger logs = new CaptureLogger();
        try (Client c = client(x -> FakeTransport.status(200,
                "{\"data\":{\"check_id\":\"c\",\"action\":\"dry_run_block\",\"envelope_error\":\"ENVELOPE_MISSING\"}}"), logs, true)) {
            for (int i = 0; i < 2; i++) {
                assertEquals("ENVELOPE_MISSING", c.check(Fixtures.sampleEvent()).envelopeError());
            }
            assertEquals(1, logs.count(Level.WARNING));
            assertTrue(logs.dump().contains("envelope_error=ENVELOPE_MISSING"));
        }
    }

    @Test
    void aClosedClientRefusesACheckWithoutARequest() {
        FakeTransport t = new FakeTransport(x -> FakeTransport.verdict("allow"));
        Client c = FakeTransport.client(t, new CaptureLogger(), b -> b);
        c.close();
        assertEquals("client is closed", assertThrows(ConfigException.class, () -> c.check(Fixtures.sampleEvent())).getMessage());
        assertEquals(0, t.count());
    }

    /** check never enqueues a log, and sends one attempt to the check URL with a fresh request id and the check timeout. */
    @Test
    void checkMakesOneAttemptToTheCheckUrl() {
        FakeTransport t = new FakeTransport(x -> FakeTransport.verdict("allow"));
        try (Client c = FakeTransport.client(t, new CaptureLogger(), b -> b.checkTimeoutMs(1234))) {
            c.check(Fixtures.sampleEvent());
            c.check(Fixtures.sampleEvent());
            List<FakeTransport.Call> calls = t.calls();
            assertEquals(2, calls.size());
            assertEquals("http://fake.test:8080/v1/check", calls.get(0).url());
            assertEquals(Duration.ofMillis(1234), calls.get(0).options().timeout());
            assertFalse(calls.get(0).options().requestId().equals(calls.get(1).options().requestId()));
            assertTrue(calls.get(0).options().requestId().matches("[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"));
            c.close(Duration.ofSeconds(5));
            assertEquals(2, t.count(), "a queued log would have been sent by close");
        }
    }

    /** A client is shared by threads: every check gets its verdict and every log is sent. */
    @Test
    void aClientIsThreadSafe() throws Exception {
        FakeTransport t = new FakeTransport(x -> FakeTransport.verdict("allow"));
        AtomicInteger allowed = new AtomicInteger();
        try (Client c = FakeTransport.client(t, new CaptureLogger(), b -> b)) {
            Thread[] ts = new Thread[8];
            for (int i = 0; i < ts.length; i++) {
                ts[i] = new Thread(() -> {
                    for (int j = 0; j < 200; j++) {
                        if (!c.check(Fixtures.sampleEvent()).failedOpen()) {
                            allowed.incrementAndGet();
                        }
                        c.log(Fixtures.sampleEvent());
                    }
                });
                ts[i].start();
            }
            for (Thread th : ts) {
                th.join();
            }
            assertEquals(1600, allowed.get());
            c.close(Duration.ofSeconds(5));
            assertEquals(0, Fixtures.dropped(c.metrics()), c.metrics().toString());
            assertEquals(3200, t.count(), "1600 checks and 1600 logs");
        }
    }
}
