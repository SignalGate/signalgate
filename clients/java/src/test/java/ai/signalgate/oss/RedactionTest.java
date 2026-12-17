package ai.signalgate.oss;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * The API key is never shown, and no line or message carries an event value
 * or any part of the URL beyond the server's scheme://host:port.
 */
class RedactionTest {
    /** A key only these tests use, so its text found anywhere is a leak. */
    private static final String KEY = "sgk_redaction-sentinel-0123";
    private static final String SECRET_PATH = "/hidden-prefix-x9";

    @Test
    void theKeyIsInNoLineAndNoMessage() throws Exception {
        CaptureLogger logs = new CaptureLogger();
        List<String> messages = new ArrayList<>();
        try (Stub s = new Stub((ex, r, n) -> {
                    if (r.path().endsWith("/check") && n == 1) {
                        Stub.error(ex, r, 401, "UNAUTHORIZED", "Invalid API key");
                    } else if (r.path().endsWith("/check") && n == 2) {
                        Stub.answer(ex, 503, Map.of(), "");
                    } else if (r.path().endsWith("/check")) {
                        Stub.verdict(ex, r, "nope", "ENVELOPE_MISSING");
                    } else {
                        Stub.error(ex, r, 422, "TIMESTAMP_OUT_OF_WINDOW", "skewed");
                    }
                });
                Client c = Client.builder(s.url() + SECRET_PATH, KEY).logger(logs).logRetryBaseMs(1).build()) {
            Event ev = Event.builder("user-sentinel", "198.51.100.99", "method-sentinel").envelope("sgo1.envelope-sentinel")
                    .custom(Map.of("custom", "custom-sentinel")).build();
            try {
                c.check(ev);
            } catch (ServerException e) {
                messages.add(e.getMessage());
                messages.add(e.toString());
            }
            c.check(ev);
            c.check(ev);
            c.log(ev);
            c.log(Event.builder("user-sentinel", "198.51.100.99", "m").custom(Map.of("bad", Double.NaN)).build());
            assertTrue(Fixtures.waitFor(Duration.ofSeconds(5), () -> Fixtures.dropped(c.metrics()) == 2));
            messages.add(c.toString());
            messages.add(c.metrics().toString());
        }
        try (Client c = Client.builder(Stub.closedPortUrl() + SECRET_PATH, KEY).logger(logs).failOpen(false).build()) {
            try {
                c.check(Fixtures.sampleEvent());
            } catch (NetworkException e) {
                messages.add(e.getMessage());
            }
        }
        String all = logs.dump() + String.join("\n", messages);
        for (String secret : new String[] {KEY, "redaction-sentinel", SECRET_PATH, "user-sentinel", "198.51.100.99",
                "method-sentinel", "envelope-sentinel", "custom-sentinel", "/v1/"}) {
            assertFalse(all.contains(secret), "found " + secret + " in:\n" + all);
        }
        assertTrue(logs.dump().contains("server=http://127.0.0.1:"), logs.dump());
    }

    /** No toString of the client, its builder, its transport or its results shows the key. */
    @Test
    void noObjectShowsTheKey() {
        Client.Builder b = Client.builder("http://localhost:8080", KEY).logger(DiscardLogger.INSTANCE);
        HttpTransport t = new HttpTransport(KEY, Constants.userAgent());
        try (Client c = b.build()) {
            for (Object o : new Object[] {b, c, t, c.metrics()}) {
                assertFalse(String.valueOf(o).contains(KEY), o.getClass() + ": " + o);
                assertFalse(String.valueOf(o).contains("sentinel"), o.getClass() + ": " + o);
            }
        } finally {
            t.close();
        }
        // The key is no record component (a record's toString prints every one).
        for (Class<?> k : new Class<?>[] {Client.class, Client.Builder.class, HttpTransport.class, Event.class, PostOptions.class,
                CheckResult.class, HttpResponse.class}) {
            assertFalse(k.isRecord() && List.of(k.getRecordComponents()).stream().anyMatch(rc -> rc.getType() == String.class
                    && rc.getName().toLowerCase(java.util.Locale.ROOT).contains("key")), k.getName());
        }
    }

    /** A refused key is not repeated, nor any part of the base URL. */
    @Test
    void aRefusalRepeatsNothing() {
        ConfigException e = assertThrows(ConfigException.class,
                () -> Client.builder("http://localhost:8080", "sgk_bad key").logger(DiscardLogger.INSTANCE).build());
        assertFalse(e.getMessage().contains("sgk_bad"));
        assertEquals("api_key must be visible ASCII, with no space or control character", e.getMessage());
    }
}
