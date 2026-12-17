package ai.signalgate.oss;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.System.Logger.Level;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.Test;

/** Construction: the base URL rule, the API key, the options and the INFO line. */
class ConfigTest {
    private static ConfigException refused(String baseUrl, String apiKey) {
        return refused(baseUrl, apiKey, b -> b);
    }

    private static ConfigException refused(String baseUrl, String apiKey, UnaryOperator<Client.Builder> opts) {
        CaptureLogger logs = new CaptureLogger();
        ConfigException e = assertThrows(ConfigException.class,
                () -> opts.apply(Client.builder(baseUrl, apiKey).logger(logs)).build().close());
        assertEquals(0, logs.lines().size(), "a refused build logs nothing");
        return e;
    }

    private static String origin(String baseUrl) {
        CaptureLogger logs = new CaptureLogger();
        Client c = Client.builder(baseUrl, Fixtures.TEST_API_KEY).logger(logs).build();
        try {
            List<CaptureLogger.Line> lines = logs.lines();
            assertEquals(1, lines.size(), "one INFO line");
            String text = lines.get(0).text();
            assertTrue(text.startsWith("signalgate-oss: client ready server="), text);
            return text.substring("signalgate-oss: client ready server=".length(), text.indexOf(" version="));
        } finally {
            c.close();
        }
    }

    /** The base URL is required: there is no default host to fall back to. */
    @Test
    void anEmptyBaseUrlIsRefused() {
        for (String u : new String[] {null, "", "   ", "\t\n"}) {
            assertEquals("base_url must be a non-empty string", refused(u, Fixtures.TEST_API_KEY).getMessage());
        }
    }

    @Test
    void anInvalidBaseUrlIsRefused() {
        for (String u : new String[] {"localhost:8080", "ftp://localhost:8080", "http://", "http://:8080", "/v1", "http:host",
                "http:/host", "http:///v1", "http://localhost:8080?x=1", "http://localhost:8080?", "http://localhost:8080#frag",
                "http://localhost:8080#", "http://local host:8080", "http://[localhost]:8080", "http://[::1", "http://[127.0.0.1]",
                "http://[::1]x:80", "http://localhost:80a", "http://my_host:8080",
                "http://host\\@evil", "http://bücher.example", "http://local\nhost", "mailto:x"}) {
            refused(u, Fixtures.TEST_API_KEY);
        }
    }

    /**
     * A host whose authority no server can have is refused, and the refusal
     * names no part of the URL: user info without its "@host" would otherwise
     * be the host, logged and looked up.
     */
    @Test
    void aRefusalNeverPrintsTheUrl() {
        for (String u : new String[] {"http://a:b:8080", "http://alice:s3cret:8080", "http://admin:pw:127.0.0.1:1",
                "http://alice:s3cretpw.localhost:8080", "http://alice:pw＠localhost:8080", "http://localhost:99999",
                "http://localhost:65536", "https://alice:s3cret:443/sg", "http://alice:s3cret@localhost:8080",
                "http://admin:2024/secret@localhost:8080", "alice:s3cret@localhost", "s3cret:8080", "http://[s3cret]:80",
                "http://localhost:8080/p?token=s3cret", "http://localhost:8080/#s3cret"}) {
            String msg = refused(u, Fixtures.TEST_API_KEY).getMessage();
            for (String part : new String[] {"alice", "s3cret", "admin", "pw", "localhost", "127.0.0.1", "99999", "65536", "a:b",
                    "2024", "token"}) {
                assertFalse(msg.contains(part), "the message " + msg + " repeats " + part);
            }
        }
    }

    /** Each rule names its fault, and only the fault. */
    @Test
    void eachRefusalNamesItsFault() {
        Map<String, String> want = Map.of(
                "http://alice:s3cret:8080", "not a valid URL",
                "http://a:b:c", "not a valid URL",
                "http://[localhost]:8080", "not a valid URL",
                "http://localhost:65536", "port above 65535",
                "http://localhost:8080?x=1", "query or fragment",
                "localhost:8080", "absolute http or https URL",
                "http://local host", "a space, a control character or a backslash",
                "http://my_host:8080", "not a valid URL",
                "http://localhost:80a", "not a valid URL");
        want.forEach((u, part) -> {
            String msg = refused(u, Fixtures.TEST_API_KEY).getMessage();
            assertTrue(msg.contains(part), u.replace("s3cret", "x") + ": " + msg);
        });
    }

    /** An "@" anywhere is refused before the URL is parsed, with the fixed message. */
    @Test
    void anAtSignIsRefused() {
        String msg = refused("http://localhost:8080/%40ok/a@b", Fixtures.TEST_API_KEY).getMessage();
        assertTrue(msg.contains("%40"), msg);
    }

    @Test
    void theOriginHasTheDefaultPortAndKeepsIPv6Brackets() {
        Map<String, String> want = Map.of(
                "http://[::1]:8080", "http://[::1]:8080",
                "http://[2001:DB8::7]", "http://[2001:db8::7]:80",
                "http://localhost", "http://localhost:80",
                "http://localhost:0", "http://localhost:0",
                "http://localhost:65535/", "http://localhost:65535",
                "https://127.0.0.1:8443", "https://127.0.0.1:8443",
                "HTTPS://SignalGate.Example.com/sg/", "https://signalgate.example.com:443",
                "http://[::ffff:192.0.2.1]:9", "http://[::ffff:192.0.2.1]:9",
                "  http://localhost:8080/%40team  ", "http://localhost:8080");
        want.forEach((u, o) -> assertEquals(o, origin(u), u));
    }

    /** check and log go to base + /v1/check and base + /v1/log: trailing slashes stripped, a path prefix kept. */
    @Test
    void theBaseUrlRoutesCheckAndLog() throws Exception {
        String[][] cases = {{"", ""}, {"/", ""}, {"/sg//", "/sg"}, {"/a/b", "/a/b"}, {"/%40team/sg", "/%40team/sg"}};
        for (String[] c : cases) {
            try (Stub s = new Stub(Stub::checkOrLog);
                    Client client = Client.builder(s.url() + c[0], Fixtures.TEST_API_KEY).logger(new CaptureLogger()).build()) {
                client.check(Fixtures.sampleEvent());
                client.log(Fixtures.sampleEvent());
                assertTrue(Fixtures.waitFor(Duration.ofSeconds(2), () -> s.count() == 2));
                List<Stub.Request> reqs = s.requests();
                assertEquals(2, reqs.size());
                assertEquals(c[1] + "/v1/check", reqs.get(0).path(), c[0]);
                assertEquals(c[1] + "/v1/log", reqs.get(1).path(), c[0]);
            }
        }
    }

    @Test
    void theApiKeyMustBeVisibleAscii() {
        for (String key : new String[] {null, "", " ", "sgk_has space", "sgk_line\nbreak", "sgk_tab\t", "sgk_é", "sgk_\u007f"}) {
            ConfigException e = refused("http://localhost:8080", key);
            if (key != null && !key.isBlank()) {
                assertFalse(e.getMessage().contains(key.strip()), "the message repeats the key");
            }
        }
        // Any visible ASCII key is sent as it is (the server decides).
        Client.builder("http://localhost:8080", "key_of_another_product_0123456789").logger(DiscardLogger.INSTANCE).build().close();
    }

    @Test
    void theNumericOptionsHaveTheirMinimums() {
        List<UnaryOperator<Client.Builder>> bad = List.of(b -> b.checkTimeoutMs(0), b -> b.checkTimeoutMs(-1),
                b -> b.logTimeoutMs(0), b -> b.logTimeoutMs(-5), b -> b.logMaxRetries(-1), b -> b.logRetryBaseMs(-1),
                b -> b.logQueueCapacity(0), b -> b.logQueueCapacity(-1), b -> b.checkTimeoutMs(Integer.MIN_VALUE));
        for (UnaryOperator<Client.Builder> o : bad) {
            refused("http://localhost:8080", Fixtures.TEST_API_KEY, o);
        }
        Client.builder("http://localhost:8080", Fixtures.TEST_API_KEY).logger(DiscardLogger.INSTANCE).checkTimeoutMs(1)
                .logTimeoutMs(1).logMaxRetries(0).logRetryBaseMs(0).logQueueCapacity(1).build().close();
    }

    @Test
    void aNullLoggerOrTransportIsRefused() {
        assertTrue(refused("http://localhost:8080", Fixtures.TEST_API_KEY, b -> b.logger(null)).getMessage()
                .contains("DiscardLogger.INSTANCE"));
        refused("http://localhost:8080", Fixtures.TEST_API_KEY, b -> b.transport(null));
    }

    /** The build logs the server once at INFO, as scheme://host:port; a check logs no INFO line. */
    @Test
    void theBuildLogsTheServerOnceAtInfo() throws Exception {
        CaptureLogger logs = new CaptureLogger();
        try (Stub s = new Stub(Stub::checkOrLog);
                Client client = Client.builder(s.url() + "/prefix/", Fixtures.TEST_API_KEY).logger(logs).build()) {
            client.check(Fixtures.sampleEvent());
            assertEquals(1, logs.count(Level.INFO));
            assertEquals("signalgate-oss: client ready server=" + s.url() + " version=" + Constants.SDK_VERSION,
                    logs.lines().get(0).text());
        }
    }

    /** Without a logger the client writes to System.getLogger("ai.signalgate.oss"). */
    @Test
    void theDefaultLoggerIsTheSystemLoggerOfThePackage() {
        java.util.logging.Logger jul = java.util.logging.Logger.getLogger(Constants.LOGGER_NAME);
        java.util.List<java.util.logging.LogRecord> got = new java.util.ArrayList<>();
        java.util.logging.Handler h = new java.util.logging.Handler() {
            @Override
            public void publish(java.util.logging.LogRecord r) {
                synchronized (got) {
                    got.add(r);
                }
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        jul.addHandler(h);
        boolean parents = jul.getUseParentHandlers();
        jul.setUseParentHandlers(false);
        try {
            Client.create("http://localhost:8080", Fixtures.TEST_API_KEY).close();
            synchronized (got) {
                assertEquals(1, got.size(), "one record through java.util.logging");
                assertEquals(java.util.logging.Level.INFO, got.get(0).getLevel());
                assertEquals("signalgate-oss: client ready server=http://localhost:8080 version=" + Constants.SDK_VERSION,
                        got.get(0).getMessage());
            }
        } finally {
            jul.removeHandler(h);
            jul.setUseParentHandlers(parents);
        }
    }

    /** DiscardLogger silences the client; nothing it is handed is written. */
    @Test
    void theDiscardLoggerWritesNothing() {
        assertFalse(DiscardLogger.INSTANCE.isLoggable(Level.ERROR));
        Client.builder("http://localhost:8080", Fixtures.TEST_API_KEY).logger(DiscardLogger.INSTANCE).build().close();
    }

    /** No exit hook: a client that is never closed leaves only daemon threads (a child JVM ends at once). */
    @Test
    void anUnclosedClientDoesNotHoldTheJvm() throws Exception {
        ProcessBuilder pb = new ProcessBuilder(javaBin(), "-cp", System.getProperty("java.class.path"),
                ChildMain.class.getName());
        JVM_OPTION_VARIABLES.forEach(pb.environment()::remove);
        pb.redirectErrorStream(true);
        long start = System.nanoTime();
        Process p = pb.start();
        byte[] out = p.getInputStream().readAllBytes();
        assertTrue(p.waitFor(20, java.util.concurrent.TimeUnit.SECONDS), "the child did not end");
        assertEquals(0, p.exitValue(), new String(out, java.nio.charset.StandardCharsets.UTF_8));
        assertTrue(Duration.ofNanos(System.nanoTime() - start).toSeconds() < 15);
    }

    /**
     * The variables a JVM reads options from at its start, which a child JVM
     * of the tests never inherits: each makes it print a "Picked up" line, and
     * the T1 harness drops them from its runners too.
     */
    static final List<String> JVM_OPTION_VARIABLES = List.of("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS");

    static String javaBin() {
        return java.nio.file.Paths.get(System.getProperty("java.home"), "bin", "java").toString();
    }

    /** The child of the test above: it logs to a closed port and returns from main without closing. */
    static final class ChildMain {
        public static void main(String[] args) {
            Client c = Client.builder(Stub.closedPortUrl(), Fixtures.TEST_API_KEY).logger(DiscardLogger.INSTANCE).build();
            c.log(Fixtures.sampleEvent());
            c.check(Fixtures.sampleEvent());
        }
    }
}
