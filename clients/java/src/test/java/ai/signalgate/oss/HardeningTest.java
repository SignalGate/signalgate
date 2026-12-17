package ai.signalgate.oss;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.SocketAddress;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import java.util.zip.GZIPOutputStream;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The network edges through the real HTTP transport: the one deadline over the
 * whole call, the answer cap, redirects, compression, proxies and connection
 * reuse. Raw loopback servers make the answers no HTTP server library would.
 */
class HardeningTest {
    /** How far past its deadline a bounded call may end. */
    private static final long SLACK_MS = 100;

    /** A raw TCP server on loopback that hands each accepted connection to a handler on its own thread. */
    static final class Raw implements AutoCloseable {
        interface Handler {
            void handle(Socket s) throws Exception;
        }

        final ServerSocket server;
        final List<Socket> sockets = new CopyOnWriteArrayList<>();
        final CountDownLatch quit = new CountDownLatch(1);

        Raw(Handler h) throws IOException {
            server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
            Thread t = new Thread(() -> {
                while (!server.isClosed()) {
                    try {
                        Socket s = server.accept();
                        sockets.add(s);
                        Thread c = new Thread(() -> {
                            try {
                                h.handle(s);
                            } catch (Exception e) {
                                // the client went away
                            }
                        }, "test-raw-conn");
                        c.setDaemon(true);
                        c.start();
                    } catch (IOException e) {
                        return;
                    }
                }
            }, "test-raw");
            t.setDaemon(true);
            t.start();
        }

        String url(String scheme) {
            return scheme + "://127.0.0.1:" + server.getLocalPort();
        }

        void hold() {
            try {
                quit.await(30, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }

        @Override
        public void close() throws IOException {
            quit.countDown();
            server.close();
            for (Socket s : sockets) {
                s.close();
            }
        }
    }

    private static void write(OutputStream out, String s) throws IOException {
        out.write(s.getBytes(StandardCharsets.ISO_8859_1));
        out.flush();
    }

    /** Writes the bytes one at a time, waiting between them, until the client goes away. */
    private static void dribble(OutputStream out, String s, long gapMs) throws Exception {
        for (byte b : s.getBytes(StandardCharsets.ISO_8859_1)) {
            out.write(b);
            out.flush();
            Thread.sleep(gapMs);
        }
    }

    private static Client client(String base, CaptureLogger logs, int checkTimeoutMs) {
        return Client.builder(base, Fixtures.TEST_API_KEY).logger(logs).checkTimeoutMs(checkTimeoutMs).build();
    }

    private static long ms(long start) {
        return Duration.ofNanos(System.nanoTime() - start).toMillis();
    }

    private static void assertBounded(long start, long timeoutMs) {
        long took = ms(start);
        assertTrue(took < timeoutMs + SLACK_MS, "took " + took + " ms for a " + timeoutMs + " ms deadline");
    }

    private static final Pattern FAILED_OPEN = Pattern.compile("^signalgate-oss: check failed open .*? error_type=(\\S+)");

    /** The error_type of the one check that failed open, read from its DEBUG line. */
    private static String failedOpenType(CaptureLogger logs) {
        List<String> types = new ArrayList<>();
        for (CaptureLogger.Line l : logs.lines()) {
            java.util.regex.Matcher m = FAILED_OPEN.matcher(l.text());
            if (l.level() == System.Logger.Level.DEBUG && m.find()) {
                types.add(m.group(1));
            }
        }
        assertEquals(1, types.size(), logs.dump());
        return types.get(0);
    }

    /**
     * The tests time a check, not the JVM loading the client's classes and
     * the JDK HTTP client's. The first check of a JVM loads them, partly on
     * the caller's thread before the deadline starts and after it passes,
     * and on a slow runner that ran past the slack. One untimed check
     * through a proxy that never answers loads them first, whichever test
     * runs first.
     */
    @BeforeAll
    static void loadTheCheckPath() throws Exception {
        try (Raw proxy = new Raw(s -> {
            readHead(s.getInputStream());
            r1(s);
        }); Client c = viaEnv(Map.of("http_proxy", "http://127.0.0.1:" + proxy.server.getLocalPort()), "http://signalgate.test",
                100)) {
            assertTrue(c.check(Fixtures.sampleEvent()).failedOpen());
        }
    }

    /** A body that dribbles a byte at a time is cut at the check's deadline: the check fails open in time. */
    @Test
    void theCheckDeadlineCoversADribblingBody() throws Exception {
        try (Raw r = new Raw(HardeningTest::r0)) {
            CaptureLogger logs = new CaptureLogger();
            try (Client c = client(r.url("http"), logs, 200)) {
                long start = System.nanoTime();
                CheckResult res = c.check(Fixtures.sampleEvent());
                assertBounded(start, 200);
                assertTrue(res.failedOpen());
                assertEquals("rid-dribble", res.requestId(), "the answer's headers had arrived");
                assertEquals("TimeoutError", failedOpenType(logs));
            }
            try (Client c = Client.builder(r.url("http"), Fixtures.TEST_API_KEY).logger(logs).checkTimeoutMs(200).failOpen(false)
                    .build()) {
                long start = System.nanoTime();
                assertThrows(CheckTimeoutException.class, () -> c.check(Fixtures.sampleEvent()));
                assertBounded(start, 200);
            }
        }
    }

    private static void r0(Socket s) throws Exception {
        readHead(s.getInputStream());
        OutputStream out = s.getOutputStream();
        write(out, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Request-Id: rid-dribble\r\nContent-Length: 100\r\n\r\n");
        dribble(out, "{\"ok\":true,\"data\":{\"check_id\":\"c\",\"action\":\"allow\"}}" + " ".repeat(48), 50);
    }

    /** Reads up to the end of a request head and its Content-Length body. */
    private static String readHead(InputStream in) throws IOException {
        ByteArrayOutputStream head = new ByteArrayOutputStream();
        int matched = 0;
        while (matched < 4) {
            int b = in.read();
            if (b < 0) {
                return null;
            }
            head.write(b);
            matched = (b == "\r\n\r\n".charAt(matched)) ? matched + 1 : (b == '\r' ? 1 : 0);
        }
        String h = head.toString(StandardCharsets.ISO_8859_1);
        for (String line : h.split("\r\n")) {
            if (line.toLowerCase(Locale.ROOT).startsWith("content-length:")) {
                in.readNBytes(Integer.parseInt(line.substring(15).strip()));
            }
        }
        return h;
    }

    /** A 4xx whose body dribbles past the deadline is still the server's refusal, with no code. */
    @Test
    void aDribbling4xxIsARefusalWithNoCode() throws Exception {
        try (Raw r = new Raw(s -> {
            readHead(s.getInputStream());
            OutputStream out = s.getOutputStream();
            write(out, "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n");
            dribble(out, "{\"ok\":false,\"error\":{\"code\":\"UNAUTHORIZED\"}}" + " ".repeat(60), 50);
        }); Client c = client(r.url("http"), new CaptureLogger(), 200)) {
            long start = System.nanoTime();
            ServerException e = assertThrows(ServerException.class, () -> c.check(Fixtures.sampleEvent()));
            assertBounded(start, 200);
            assertEquals(401, e.statusCode());
            assertEquals("", e.code());
            assertEquals(Constants.BASE_URL_HINT, e.hint());
        }
    }

    /** Status and headers that dribble are cut at the deadline too. */
    @Test
    void theCheckDeadlineCoversDribblingHeaders() throws Exception {
        CaptureLogger logs = new CaptureLogger();
        try (Raw r = new Raw(s -> {
            readHead(s.getInputStream());
            dribble(s.getOutputStream(), "HTTP/1.1 200 OK\r\nX-Padding: " + "x".repeat(200) + "\r\n\r\n", 20);
        }); Client c = client(r.url("http"), logs, 200)) {
            long start = System.nanoTime();
            CheckResult res = c.check(Fixtures.sampleEvent());
            assertBounded(start, 200);
            assertTrue(res.failedOpen());
            assertNull(res.requestId());
            assertEquals("TimeoutError", failedOpenType(logs));
        }
    }

    /** A server that takes the request and never answers. */
    @Test
    void theCheckDeadlineCoversASilentServer() throws Exception {
        try (Raw r = new Raw(s -> {
            readHead(s.getInputStream());
            r1(s);
        }); Client c = client(r.url("http"), new CaptureLogger(), 200)) {
            long start = System.nanoTime();
            assertTrue(c.check(Fixtures.sampleEvent()).failedOpen());
            assertBounded(start, 200);
        }
    }

    private static void r1(Socket s) throws Exception {
        s.getInputStream().read(); // until the client closes
    }

    /** A TLS server that accepts the connection and never answers the handshake. */
    @Test
    void theCheckDeadlineCoversAStalledTlsHandshake() throws Exception {
        CaptureLogger logs = new CaptureLogger();
        try (Raw r = new Raw(HardeningTest::r1); Client c = client(r.url("https"), logs, 300)) {
            long start = System.nanoTime();
            CheckResult res = c.check(Fixtures.sampleEvent());
            assertBounded(start, 300);
            assertTrue(res.failedOpen());
            assertEquals("TimeoutError", failedOpenType(logs));
        }
    }

    /** A refused connection is a network error, failed open, well before the deadline. */
    @Test
    void aRefusedConnectionIsANetworkError() {
        CaptureLogger logs = new CaptureLogger();
        try (Client c = client(Stub.closedPortUrl(), logs, 3000)) {
            long start = System.nanoTime();
            CheckResult res = c.check(Fixtures.sampleEvent());
            assertBounded(start, 3000);
            assertTrue(res.failedOpen());
            assertEquals("NetworkError", failedOpenType(logs));
        }
        try (Client c = Client.builder(Stub.closedPortUrl(), Fixtures.TEST_API_KEY).logger(logs).failOpen(false).build()) {
            NetworkException e = assertThrows(NetworkException.class, () -> c.check(Fixtures.sampleEvent()));
            assertTrue(e.getMessage().startsWith("network error calling http://127.0.0.1:"), e.getMessage());
        }
    }

    /** A name that does not resolve is a network error within the deadline. */
    @Test
    void aNameThatDoesNotResolveIsANetworkError() {
        CaptureLogger logs = new CaptureLogger();
        try (Client c = client("http://signalgate-oss-no-such-host.invalid:8080", logs, 3000)) {
            long start = System.nanoTime();
            CheckResult res = c.check(Fixtures.sampleEvent());
            assertBounded(start, 3000);
            assertTrue(res.failedOpen());
            String type = failedOpenType(logs);
            assertTrue(type.equals("NetworkError") || type.equals("TimeoutError"), type);
        }
    }

    /** A redirect is never followed: the other host sees nothing, and a body without end is read only to the cap. */
    @Test
    void aRedirectIsNeverFollowed() throws Exception {
        try (Stub other = new Stub(Stub::checkOrLog);
                Raw r = new Raw(s -> {
                    readHead(s.getInputStream());
                    OutputStream out = s.getOutputStream();
                    write(out, "HTTP/1.1 307 Temporary Redirect\r\nLocation: " + other.url() + "/v1/check\r\n"
                            + "Content-Type: text/html\r\nContent-Length: 10000000\r\n\r\n");
                    byte[] chunk = "x".repeat(8192).getBytes(StandardCharsets.US_ASCII);
                    for (int i = 0; i < 1220; i++) {
                        out.write(chunk);
                    }
                });
                Client c = client(r.url("http"), new CaptureLogger(), 3000)) {
            long start = System.nanoTime();
            ServerException e = assertThrows(ServerException.class, () -> c.check(Fixtures.sampleEvent()));
            assertTrue(ms(start) < 2000, ms(start) + " ms");
            assertEquals("REDIRECT_REFUSED", e.code());
            assertEquals(307, e.statusCode());
            assertEquals(Constants.BASE_URL_HINT, e.hint());
            c.log(Fixtures.sampleEvent());
            assertTrue(Fixtures.waitFor(Duration.ofSeconds(5), () -> Fixtures.dropped(c.metrics()) == 1));
            assertEquals(1, c.metrics().get("log_dropped_total", Map.of("reason", "rejected")));
            assertEquals(0, other.count(), "the redirect's target got a request");
            assertEquals(2, r.sockets.size());
        }
    }

    /** A 2xx without end is cut at the cap and malformed: the check fails open at once, not at its deadline. */
    @Test
    void anEndless2xxIsCutAtTheCap() throws Exception {
        CaptureLogger logs = new CaptureLogger();
        try (Raw r = new Raw(s -> {
            readHead(s.getInputStream());
            OutputStream out = s.getOutputStream();
            write(out, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n");
            byte[] chunk = ("2000\r\n" + "x".repeat(0x2000) + "\r\n").getBytes(StandardCharsets.US_ASCII);
            while (true) {
                out.write(chunk);
            }
        }); Client c = client(r.url("http"), logs, 5000)) {
            long start = System.nanoTime();
            CheckResult res = c.check(Fixtures.sampleEvent());
            assertTrue(ms(start) < 2000, ms(start) + " ms");
            assertTrue(res.failedOpen());
            assertEquals("MalformedResponse", failedOpenType(logs));
        }
    }

    /** A compressed answer is never inflated: the client asks for identity and reads the bytes as sent. */
    @Test
    void aCompressedAnswerIsNotInflated() throws Exception {
        ByteArrayOutputStream gz = new ByteArrayOutputStream();
        try (GZIPOutputStream z = new GZIPOutputStream(gz)) {
            z.write(("{\"ok\":true,\"data\":{\"check_id\":\"c\",\"action\":\"block\"}}").getBytes(StandardCharsets.UTF_8));
        }
        byte[] body = gz.toByteArray();
        CaptureLogger logs = new CaptureLogger();
        try (Stub s = new Stub((ex, req, n) -> {
            ex.getResponseHeaders().set("Content-Encoding", "gzip");
            ex.getResponseHeaders().set("Content-Type", "application/json");
            ex.sendResponseHeaders(200, body.length);
            try (OutputStream o = ex.getResponseBody()) {
                o.write(body);
            }
        }); Client c = client(s.url(), logs, 3000)) {
            CheckResult res = c.check(Fixtures.sampleEvent());
            assertTrue(res.failedOpen(), "a gzip body is not a verdict");
            assertEquals("MalformedResponse", failedOpenType(logs));
            Stub.Request req = s.requests().get(0);
            assertEquals("identity", req.header("Accept-Encoding"));
            assertEquals("application/json", req.header("Accept"));
        }
    }

    /** The headers of every request: no cookie kept, no proxy credential, HTTP/1.1, the User-Agent's full form. */
    @Test
    void theRequestHeaders() throws Exception {
        try (Stub s = new Stub((ex, r, n) -> {
            ex.getResponseHeaders().add("Set-Cookie", "session=abc; Path=/");
            Stub.checkOrLog(ex, r, n);
        }); Client c = client(s.url(), new CaptureLogger(), 3000)) {
            c.check(Fixtures.sampleEvent());
            c.check(Fixtures.sampleEvent());
            Stub.Request second = s.requests().get(1);
            assertNull(second.header("Cookie"));
            assertNull(second.header("Proxy-Authorization"));
            assertNull(second.header("Upgrade"), "HTTP/1.1 only: no h2c upgrade");
            // The version comes from the constant, so the release commit's version passes too.
            String ua = Pattern.quote(Constants.SDK_NAME + "/" + Constants.SDK_VERSION) + " \\(java/[^ ;()]+; (darwin|linux|windows|[a-z0-9]+)\\)";
            assertTrue(second.header("User-Agent").matches(ua), second.header("User-Agent"));
            assertEquals("Bearer " + Fixtures.TEST_API_KEY, second.header("Authorization"));
        }
    }

    /**
     * One attempt per check: a server that closes each kept-alive connection soon
     * after its answer sees exactly one request per check, each with its own
     * X-Request-Id (no hidden resend on a stale pooled connection).
     */
    @Test
    void oneAttemptPerCheckWhenTheServerClosesIdleConnections() throws Exception {
        try (Raw r = new Raw(s -> {
            InputStream in = s.getInputStream();
            OutputStream out = s.getOutputStream();
            String head = readHead(in);
            if (head == null) {
                return;
            }
            String id = "";
            for (String line : head.split("\r\n")) {
                if (line.toLowerCase(Locale.ROOT).startsWith("x-request-id:")) {
                    id = line.substring(13).strip();
                }
            }
            String body = "{\"ok\":true,\"data\":{\"check_id\":\"c\",\"action\":\"allow\"}}";
            write(out, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: keep-alive\r\nX-Request-Id: " + id
                    + "\r\nContent-Length: " + body.length() + "\r\n\r\n" + body);
            Thread.sleep(30);
            s.close();
        }); Client c = client(r.url("http"), new CaptureLogger(), 3000)) {
            List<String> ids = new ArrayList<>();
            for (int i = 0; i < 6; i++) {
                CheckResult res = c.check(Fixtures.sampleEvent());
                assertFalse(res.failedOpen(), "check " + (i + 1) + " failed open");
                ids.add(res.requestId());
                Thread.sleep(120);
            }
            assertEquals(6, r.sockets.size(), "one connection per check");
            assertEquals(6, ids.stream().distinct().count());
        }
    }

    /** A log attempt is bounded by the log timeout, body included; a 2xx counts as sent whatever its body. */
    @Test
    void theLogDeadlineCoversTheBody() throws Exception {
        try (Raw r = new Raw(s -> {
            readHead(s.getInputStream());
            OutputStream out = s.getOutputStream();
            write(out, "HTTP/1.1 202 Accepted\r\nContent-Length: 100\r\n\r\n");
            dribble(out, "x".repeat(100), 50);
        }); Client c = Client.builder(r.url("http"), Fixtures.TEST_API_KEY).logger(new CaptureLogger()).logTimeoutMs(200).build()) {
            long start = System.nanoTime();
            c.log(Fixtures.sampleEvent());
            c.close(Duration.ofSeconds(5));
            assertTrue(ms(start) < 200 + SLACK_MS + 50, ms(start) + " ms");
            assertEquals(0, Fixtures.dropped(c.metrics()), c.metrics().toString());
            assertEquals(1, r.sockets.size());
        }
    }

    /** close() aborts the attempt in flight through the real transport: the server sees the connection close. */
    @Test
    void closeAbortsTheRealAttemptInFlight() throws Exception {
        CountDownLatch gotRequest = new CountDownLatch(1);
        CountDownLatch sawClose = new CountDownLatch(1);
        try (Raw r = new Raw(s -> {
            readHead(s.getInputStream());
            gotRequest.countDown();
            if (s.getInputStream().read() < 0) {
                sawClose.countDown();
            }
        })) {
            Client c = Client.builder(r.url("http"), Fixtures.TEST_API_KEY).logger(new CaptureLogger()).logTimeoutMs(60_000).build();
            c.log(Fixtures.sampleEvent());
            assertTrue(gotRequest.await(5, TimeUnit.SECONDS));
            long start = System.nanoTime();
            c.close(Duration.ofMillis(100));
            assertTrue(ms(start) < 100 + 100 + 50, ms(start) + " ms");
            assertTrue(sawClose.await(2, TimeUnit.SECONDS), "the attempt's connection stayed open");
            assertEquals(1, c.metrics().get("log_dropped_total", Map.of("reason", "closed")));
        }
    }

    // ------------------------------------------------------------------
    // Proxies
    // ------------------------------------------------------------------

    private static Client viaEnv(Map<String, String> env, String base, int timeoutMs) {
        HttpTransport t = new HttpTransport(Fixtures.TEST_API_KEY, Constants.userAgent(), env);
        return Client.builder(base, Fixtures.TEST_API_KEY).transport(t).logger(new CaptureLogger()).checkTimeoutMs(timeoutMs)
                .build();
    }

    /** HTTP_PROXY carries an http call: the proxy gets the absolute URL, and no proxy credential is sent. */
    @Test
    void theProxyOfTheEnvironmentIsUsed() throws Exception {
        try (Raw proxy = new Raw(s -> {
            String head = readHead(s.getInputStream());
            proxyHeads.add(head);
            String body = "{\"ok\":true,\"data\":{\"check_id\":\"c\",\"action\":\"block\"}}";
            write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + body.length()
                    + "\r\n\r\n" + body);
        })) {
            proxyHeads.clear();
            Map<String, String> env = Map.of("HTTP_PROXY", "127.0.0.1:" + proxy.server.getLocalPort());
            try (Client c = viaEnv(env, "http://signalgate.test:8080/sg", 3000)) {
                assertTrue(c.check(Fixtures.sampleEvent()).isBlock());
            }
            String head = proxyHeads.get(0);
            assertTrue(head.startsWith("POST http://signalgate.test:8080/sg/v1/check HTTP/1.1\r\n"), head);
            assertFalse(head.toLowerCase(Locale.ROOT).contains("proxy-authorization"));
        }
    }

    private static final List<String> proxyHeads = new CopyOnWriteArrayList<>();

    /** A proxy that takes the request and never answers is bounded by the check's deadline. */
    @Test
    void theCheckDeadlineCoversAStalledProxy() throws Exception {
        try (Raw proxy = new Raw(s -> {
            readHead(s.getInputStream());
            r1(s);
        }); Client c = viaEnv(Map.of("http_proxy", "http://127.0.0.1:" + proxy.server.getLocalPort()), "http://signalgate.test",
                200)) {
            long start = System.nanoTime();
            assertTrue(c.check(Fixtures.sampleEvent()).failedOpen());
            assertBounded(start, 200);
        }
    }

    /**
     * The JDK's HTTP client asks the proxy selector on the thread that sends:
     * the JVM's own selector (one that asks the system, with
     * java.net.useSystemProxies) is asked inside the deadline, never on the
     * caller's thread. A selector that does not return ends each check at its
     * deadline, with no request sent.
     */
    @Test
    void aSlowProxySelectorEndsEachCheckAtItsDeadline() throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        ProxySelector before = ProxySelector.getDefault();
        HttpTransport t;
        ProxySelector.setDefault(new ProxySelector() {
            @Override
            public List<Proxy> select(URI uri) {
                try {
                    release.await(5, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                return List.of(Proxy.NO_PROXY);
            }

            @Override
            public void connectFailed(URI uri, SocketAddress sa, IOException e) {
                // nothing to remember
            }
        });
        try {
            // The HTTP client takes the JVM's selector when it is built.
            t = new HttpTransport(Fixtures.TEST_API_KEY, Constants.userAgent(), Map.of());
        } finally {
            ProxySelector.setDefault(before);
        }
        try (Raw r = new Raw(HardeningTest::r1); Client c = Client.builder(r.url("http"), Fixtures.TEST_API_KEY).transport(t)
                .logger(new CaptureLogger()).checkTimeoutMs(200).build()) {
            for (int i = 0; i < 2; i++) {
                long start = System.nanoTime();
                assertTrue(c.check(Fixtures.sampleEvent()).failedOpen());
                assertBounded(start, 200);
            }
            assertEquals(0, r.sockets.size(), "a request went out before the selector returned");
        } finally {
            release.countDown();
            t.close();
        }
    }

    /** No message about a proxy repeats any part of its value. */
    private static void assertNoProxyValue(String message) {
        for (String part : List.of("proxy.example", "squid_proxy", "alice", "s3cret", "1080", "3128", "99999", "65536", "70000")) {
            assertFalse(message.contains(part), message);
        }
    }

    /** One environment and a base URL its proxy applies to. */
    private record Applies(Map<String, String> env, String base) {}

    /** Whether one of {@code env}'s values ends in a decimal port above 65535. */
    private static boolean portAbove65535(Map<String, String> env) {
        for (String v : env.values()) {
            java.util.regex.Matcher m = Pattern.compile(".*:([0-9]+)").matcher(v);
            if (m.matches() && new java.math.BigInteger(m.group(1)).compareTo(java.math.BigInteger.valueOf(65535)) > 0) {
                return true;
            }
        }
        return false;
    }

    /**
     * A proxy this client cannot use (user info, a scheme other than http://, a
     * port above 65535, a value that is not a URL) is refused where it applies:
     * a client whose server
     * would go through it is refused when it is built, on its own transport and on
     * an injected one, and an attempt to such a URL fails with no request. The
     * value is never printed.
     */
    @Test
    void aProxyThisClientCannotUseIsRefusedWhereItApplies() throws Exception {
        List<Applies> cases = List.of(new Applies(Map.of("HTTPS_PROXY", "http://alice:s3cret@proxy.example:3128"), "https://signalgate.test"),
                new Applies(Map.of("HTTP_PROXY", "https://proxy.example:3128"), "http://signalgate.test:8080/sg"),
                new Applies(Map.of("https_proxy", "socks5://proxy.example:1080"), "https://signalgate.test"),
                new Applies(Map.of("HTTP_PROXY", "http://[::1"), "http://signalgate.test"),
                new Applies(Map.of("HTTP_PROXY", "socks5://alice:s3cret@proxy.example:1080", "NO_PROXY", "other.example"),
                        "http://signalgate.test"),
                // A port above 65535: java.net.URI reads one that fits an int as a port, and finds no host with a
                // larger one; the socket address takes none above 65535.
                new Applies(Map.of("HTTPS_PROXY", "http://proxy.example:99999"), "https://signalgate.test"),
                new Applies(Map.of("HTTPS_PROXY", "http://proxy.example:65536"), "https://signalgate.test:8443/sg"),
                new Applies(Map.of("HTTP_PROXY", "proxy.example:70000"), "http://signalgate.test"),
                new Applies(Map.of("http_proxy", "http://[2001:db8::1]:99999999999"), "http://signalgate.test"),
                // A host name with an underscore, which java.net.URI cannot read (Go and Python use it).
                new Applies(Map.of("HTTP_PROXY", "http://squid_proxy:3128"), "http://signalgate.test"),
                new Applies(Map.of("https_proxy", "squid_proxy"), "https://signalgate.test"));
        PostOptions opts = new PostOptions("req-1", Duration.ofSeconds(5));
        for (Applies c : cases) {
            String what = c.env().keySet() + " for " + c.base();
            ConfigException owned = assertThrows(ConfigException.class,
                    () -> new HttpTransport(Fixtures.TEST_API_KEY, Constants.userAgent(), c.env(), c.base() + "/v1/check"), what);
            assertNoProxyValue(owned.getMessage());
            assertTrue(owned.getMessage().contains("NO_PROXY"), owned.getMessage());
            assertEquals(portAbove65535(c.env()), owned.getMessage().contains("has a port above 65535"), owned.getMessage());
            assertEquals(c.env().values().stream().anyMatch(v -> v.contains("squid_proxy")),
                    owned.getMessage().contains("has a host name java.net.URI cannot read (an \"_\", for example)"), owned.getMessage());
            try (HttpTransport t = new HttpTransport(Fixtures.TEST_API_KEY, Constants.userAgent(), c.env())) {
                ConfigException injected = assertThrows(ConfigException.class,
                        () -> Client.builder(c.base(), Fixtures.TEST_API_KEY).transport(t).logger(new CaptureLogger()).build(), what);
                assertEquals(owned.getMessage(), injected.getMessage());
                ExecutionException e = assertThrows(ExecutionException.class,
                        () -> t.post(c.base() + "/v1/log", new byte[] {'{', '}'}, opts).get(5, TimeUnit.SECONDS), what);
                assertTrue(e.getCause() instanceof NetworkException, String.valueOf(e.getCause()));
                assertTrue(e.getCause().getMessage().startsWith(owned.getMessage()), e.getCause().getMessage());
                assertNoProxyValue(e.getCause().getMessage());
            }
        }
        // A CGI process ignores HTTP_PROXY and http_proxy: an http server goes direct.
        new HttpTransport(Fixtures.TEST_API_KEY, Constants.userAgent(),
                Map.of("HTTP_PROXY", "http://alice:s3cret@proxy.example", "REQUEST_METHOD", "GET"), "http://signalgate.test/v1/check")
                .close();
    }

    /**
     * A proxy this client cannot use never stops a client it does not apply to:
     * the variable of the other scheme, a loopback server (never proxied) and a
     * NO_PROXY match each build, and the loopback ones check against the server.
     * Go and Python build and call in the same environments.
     */
    @Test
    void aProxyThatDoesNotApplyNeverStopsTheClient() throws Exception {
        List<Map<String, String>> unusable = List.of(Map.of("HTTPS_PROXY", "socks5://127.0.0.1:1080"),
                Map.of("HTTPS_PROXY", "https://proxy.example:443"), Map.of("HTTP_PROXY", "http://alice:s3cret@proxy.example:3128"),
                Map.of("http_proxy", "socks5://proxy.example:1080", "https_proxy", "http://[::1"),
                Map.of("HTTPS_PROXY", "http://proxy.example:99999"), Map.of("HTTP_PROXY", "http://proxy.example:65536"),
                Map.of("HTTPS_PROXY", "proxy.example:99999", "HTTP_PROXY", "http://[2001:db8::1]:99999999999"));
        try (Stub s = new Stub(Stub::checkOrLog)) {
            for (Map<String, String> env : unusable) {
                for (String base : List.of(s.url(), s.url().replace("127.0.0.1", "localhost"))) {
                    new HttpTransport(Fixtures.TEST_API_KEY, Constants.userAgent(), env, base + "/v1/check").close();
                    try (Client c = viaEnv(env, base, 3000)) {
                        CheckResult res = c.check(Fixtures.sampleEvent());
                        assertFalse(res.failedOpen(), env + " for " + base);
                        assertTrue(res.isBlock());
                    }
                }
            }
        }
        // The other scheme's variable, a NO_PROXY match and * leave a remote server's build alone.
        for (Applies c : List.of(new Applies(Map.of("HTTPS_PROXY", "socks5://proxy.example:1080"), "http://signalgate.test"),
                new Applies(Map.of("HTTP_PROXY", "http://alice:s3cret@proxy.example:3128"), "https://signalgate.test"),
                new Applies(Map.of("HTTPS_PROXY", "https://proxy.example", "NO_PROXY", "other.example,.test"), "https://edge.signalgate.test"),
                new Applies(Map.of("HTTP_PROXY", "socks5://proxy.example", "no_proxy", "signalgate.test:8080"), "http://signalgate.test:8080"),
                new Applies(Map.of("HTTPS_PROXY", "socks5://proxy.example", "NO_PROXY", "*"), "https://signalgate.test"),
                new Applies(Map.of("HTTP_PROXY", "http://proxy.example:70000"), "https://edge.signalgate.test"),
                new Applies(Map.of("HTTPS_PROXY", "http://proxy.example:99999", "NO_PROXY", ".test"), "https://signalgate.test"))) {
            new HttpTransport(Fixtures.TEST_API_KEY, Constants.userAgent(), c.env(), c.base() + "/v1/check").close();
            viaEnv(c.env(), c.base(), 3000).close();
        }
    }

    /**
     * The same through Client.builder and the process's own environment, in a
     * child JVM: with HTTPS_PROXY a SOCKS URL and HTTP_PROXY carrying user info,
     * or both with a port above 65535, a client of an http loopback server
     * builds and checks, and a client of a server HTTP_PROXY applies to is
     * refused when it is built.
     */
    @Test
    void theProcessEnvironmentIsReadAsTheClientsUrlsSelect() throws Exception {
        Map<String, String> schemes = Map.of("HTTPS_PROXY", "socks5://127.0.0.1:1080", "HTTP_PROXY",
                "http://alice:s3cret@proxy.example:3128");
        Map<String, String> ports = Map.of("HTTPS_PROXY", "http://proxy.example:99999", "HTTP_PROXY",
                "http://proxy.example:70000");
        try (Stub s = new Stub(Stub::checkOrLog)) {
            assertEquals("built; check action=block failedOpen=false", proxyChild(s.url(), schemes));
            assertEquals("refused ConfigException", proxyChild("http://signalgate.test", schemes));
            assertEquals("built; check action=block failedOpen=false",
                    proxyChild(s.url().replace("127.0.0.1", "localhost"), ports));
            assertEquals("refused ConfigException", proxyChild("http://signalgate.test", ports));
        }
    }

    private static String proxyChild(String base, Map<String, String> proxies) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(ConfigTest.javaBin(), "-cp", System.getProperty("java.class.path"),
                ProxyChildMain.class.getName(), base);
        Map<String, String> env = pb.environment();
        env.keySet().removeIf(k -> k.toLowerCase(Locale.ROOT).endsWith("_proxy") || k.equals("REQUEST_METHOD"));
        // A JVM option variable makes the child print "Picked up ..." first,
        // into the output compared below (the T1 harness drops them too).
        ConfigTest.JVM_OPTION_VARIABLES.forEach(env::remove);
        env.putAll(proxies);
        pb.redirectErrorStream(true);
        Process p = pb.start();
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8).strip();
        assertTrue(p.waitFor(20, TimeUnit.SECONDS), "the child did not end");
        assertEquals(0, p.exitValue(), out);
        assertNoProxyValue(out);
        return out;
    }

    /** The child of the test above: it builds a client of its argument and checks once. */
    static final class ProxyChildMain {
        public static void main(String[] args) {
            Client c;
            try {
                c = Client.builder(args[0], Fixtures.TEST_API_KEY).logger(DiscardLogger.INSTANCE).build();
            } catch (ConfigException e) {
                assertNoProxyValue(e.getMessage());
                System.out.println("refused " + e.getClass().getSimpleName());
                return;
            }
            try (c) {
                CheckResult res = c.check(Fixtures.sampleEvent());
                System.out.println("built; check action=" + res.action() + " failedOpen=" + res.failedOpen());
            }
        }
    }

    /**
     * A check over https succeeds with the JVM's own trust store, loaded when
     * the transport is built: a child JVM (a JVM loads its default trust
     * store once) whose trust store is a temporary one holding the test
     * server's certificate, made by keytool for this run, deletes that file
     * once its client is built and still gets the server's verdict on its
     * first check, within the deadline. A transport that took the TLS context
     * at its first call would find no such file there, fall back to the
     * JDK's own trust store, which does not hold the certificate, and fail
     * open.
     */
    @Test
    void aCheckOverHttpsUsesTheJvmsTrustStore(@TempDir Path dir) throws Exception {
        String pass = java.util.UUID.randomUUID().toString();
        Path server = dir.resolve("server.p12");
        Path cert = dir.resolve("server.cer");
        Path trust = dir.resolve("trust.p12");
        keytool("-genkeypair", "-alias", "sg", "-keyalg", "EC", "-groupname", "secp256r1", "-dname", "CN=localhost",
                "-ext", "SAN=ip:127.0.0.1,dns:localhost", "-validity", "2", "-storetype", "PKCS12", "-keystore", server.toString(),
                "-storepass", pass, "-keypass", pass);
        keytool("-exportcert", "-alias", "sg", "-keystore", server.toString(), "-storepass", pass, "-file", cert.toString());
        keytool("-importcert", "-noprompt", "-alias", "sg", "-file", cert.toString(), "-storetype", "PKCS12",
                "-keystore", trust.toString(), "-storepass", pass);
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(server)) {
            ks.load(in, pass.toCharArray());
        }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, pass.toCharArray());
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(kmf.getKeyManagers(), null, null);
        HttpsServer https = HttpsServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        https.setHttpsConfigurator(new HttpsConfigurator(ctx));
        List<String> paths = new CopyOnWriteArrayList<>();
        https.createContext("/", ex -> {
            paths.add(ex.getRequestURI().getPath());
            ex.getRequestBody().readAllBytes();
            byte[] body = ("{\"ok\":true,\"data\":{\"check_id\":\"" + Fixtures.TEST_CHECK_ID + "\",\"action\":\"block\"}}")
                    .getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().set("Content-Type", "application/json");
            String id = ex.getRequestHeaders().getFirst("X-Request-Id");
            if (id != null) {
                ex.getResponseHeaders().set("X-Request-Id", id);
            }
            ex.sendResponseHeaders(200, body.length);
            try (OutputStream out = ex.getResponseBody()) {
                out.write(body);
            }
        });
        https.start();
        try {
            ProcessBuilder pb = new ProcessBuilder(ConfigTest.javaBin(), "-Djavax.net.ssl.trustStore=" + trust,
                    "-Djavax.net.ssl.trustStorePassword=" + pass, "-Djavax.net.ssl.trustStoreType=PKCS12",
                    "-cp", System.getProperty("java.class.path"), HttpsChildMain.class.getName(),
                    "https://127.0.0.1:" + https.getAddress().getPort(), trust.toString());
            pb.environment().keySet().removeIf(k -> k.toLowerCase(Locale.ROOT).endsWith("_proxy"));
            ConfigTest.JVM_OPTION_VARIABLES.forEach(pb.environment()::remove);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8).strip();
            assertTrue(p.waitFor(30, TimeUnit.SECONDS), "the child did not end");
            assertEquals(0, p.exitValue(), out);
            java.util.regex.Matcher m = Pattern.compile("check action=block failedOpen=false ms=([0-9]+)").matcher(out);
            assertTrue(m.matches(), out);
            assertTrue(Long.parseLong(m.group(1)) < HTTPS_CHECK_TIMEOUT_MS, out);
            assertFalse(Files.exists(trust), "the child did not delete its trust store");
            assertEquals(List.of("/v1/check"), paths);
        } finally {
            https.stop(0);
        }
    }

    /** The https child's check timeout: a cold JVM's first handshake fits it with room. */
    private static final int HTTPS_CHECK_TIMEOUT_MS = 5000;

    private static void keytool(String... args) throws Exception {
        List<String> cmd = new ArrayList<>();
        cmd.add(Path.of(System.getProperty("java.home"), "bin", "keytool").toString());
        cmd.addAll(List.of(args));
        ProcessBuilder pb = new ProcessBuilder(cmd);
        ConfigTest.JVM_OPTION_VARIABLES.forEach(pb.environment()::remove);
        pb.redirectErrorStream(true);
        Process p = pb.start();
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(p.waitFor(60, TimeUnit.SECONDS), "keytool did not end");
        assertEquals(0, p.exitValue(), "keytool " + args[0] + ": " + out);
    }

    /**
     * The child of the test above: it builds a client of its https argument,
     * deletes the trust store file its second argument names, checks once,
     * failing open, and prints the outcome.
     */
    static final class HttpsChildMain {
        public static void main(String[] args) throws IOException {
            try (Client c = Client.builder(args[0], Fixtures.TEST_API_KEY).logger(DiscardLogger.INSTANCE)
                    .checkTimeoutMs(HTTPS_CHECK_TIMEOUT_MS).build()) {
                Files.delete(Path.of(args[1]));
                long start = System.nanoTime();
                CheckResult r = c.check(Fixtures.sampleEvent());
                System.out.println("check action=" + r.action() + " failedOpen=" + r.failedOpen() + " ms=" + ms(start));
            }
        }
    }

    /**
     * Reading the proxy variables never throws, whatever they hold: each value
     * is an address or a refusal, a URL either goes direct, through an address
     * or is refused, and no refusal repeats the value. Seeded, so a failure
     * names an environment that fails again.
     */
    @Test
    void noProxyValueMakesTheReaderThrow() {
        String[] schemes = {"", "", "http://", "HTTP://", "https://", "socks5://", "ftp://", "http:", "://"};
        String[] hosts = {"proxy.example", "192.0.2.1", "[2001:db8::1]", "[::ffff:192.0.2.1]", "[::1", "::1", "", "proxy_example",
            "proxy.example.", "[fe80::1%25en0]", "*", "alice@proxy.example", "-proxy.example", "\u00e9.example"};
        String[] ports = {"", "", ":", ":0", ":80", ":3128", ":65535", ":65536", ":70000", ":99999", ":99999999999",
            ":2147483648", ":00080", ":-1", ":+80", ":8o", ":\u0663\u0661"};
        String[] tails = {"", "", "", "/", "/path", "?q=1", "#f", " ", "%", "%zz", ",", ":1", "]"};
        String[] noProxy = {"", "*", "proxy.example", ".test", "*.test", "signalgate.test:8080", "192.0.2.0/24", "192.0.2.0/99",
            "[2001:db8::1]:8443", "2001:db8::/32", "::1/200", "[", "[]:1", ":8080", "a:b:c", ",, ,", "192.0.2.1/x"};
        java.net.URI[] urls = {java.net.URI.create("https://signalgate.test/v1/check"),
            java.net.URI.create("http://signalgate.test:8080/sg/v1/log"), java.net.URI.create("http://127.0.0.1:1/v1/check"),
            java.net.URI.create("https://[2001:db8::1]:8443/v1/check"), java.net.URI.create("http://192.0.2.7/v1/check"),
            java.net.URI.create("https://localhost/v1/check")};
        java.util.Random r = new java.util.Random(20261127L);
        int refused = 0;
        for (int i = 0; i < 20000; i++) {
            Map<String, String> env = new HashMap<>();
            for (String name : List.of("HTTP_PROXY", "https_proxy")) {
                if (r.nextInt(5) > 0) {
                    env.put(name, schemes[r.nextInt(schemes.length)] + hosts[r.nextInt(hosts.length)]
                            + ports[r.nextInt(ports.length)] + tails[r.nextInt(tails.length)]);
                }
            }
            if (r.nextBoolean()) {
                env.put("NO_PROXY", noProxy[r.nextInt(noProxy.length)] + "," + noProxy[r.nextInt(noProxy.length)]);
            }
            EnvProxy p = EnvProxy.fromEnvironment(env);
            if (p == null) {
                continue;
            }
            for (java.net.URI u : urls) {
                String why = p.refusal(u);
                if (why != null) {
                    refused++;
                    assertTrue(why.contains("NO_PROXY"), env + ": " + why);
                    assertNoProxyValue(why);
                } else {
                    assertEquals(1, p.select(u).size(), env + " for " + u);
                }
            }
        }
        assertTrue(refused > 1000, "the generator reaches the refusals: " + refused);
    }

    @Test
    void noProxyIsReadAsGoReadsIt() {
        Map<String, String> env = new HashMap<>();
        env.put("HTTPS_PROXY", "proxy.example:3128");
        env.put("HTTP_PROXY", "http://proxy.example");
        env.put("NO_PROXY", " example.com, .sub.example.org ,*.wild.example, 192.0.2.0/24, 198.51.100.7, [2001:db8::1]:8443, "
                + "203.0.113.9:8080, 2001:db8:1::/48, host.example:9000,,");
        EnvProxy p = EnvProxy.fromEnvironment(env);
        Object[][] cases = {
            {"example.com", 443, false}, {"api.example.com", 443, false}, {"notexample.com", 443, true},
            {"sub.example.org", 443, true}, {"a.sub.example.org", 443, false}, {"wild.example", 443, true},
            {"x.wild.example", 443, false}, {"192.0.2.77", 443, false}, {"198.51.100.1", 443, true}, {"198.51.100.7", 80, false},
            {"198.51.100.8", 80, true}, {"[2001:db8::1]", 8443, false}, {"[2001:db8::1]", 443, true}, {"203.0.113.9", 8080, false},
            {"203.0.113.9", 80, true}, {"[2001:db8:1::5]", 443, false}, {"[2001:db8:2::5]", 443, true},
            {"host.example", 9000, false}, {"host.example", 9001, true}, {"localhost", 443, false}, {"127.0.0.1", 443, false},
            {"127.9.9.9", 443, false}, {"[::1]", 443, false}, {"[::ffff:127.0.0.1]", 80, false}, {"[::ffff:192.0.2.5]", 80, false},
            {"EXAMPLE.COM", 443, false}, {"signalgate.test", 443, true},
        };
        for (Object[] c : cases) {
            assertEquals(c[2], p.useProxy((String) c[0], (Integer) c[1]), c[0] + ":" + c[1]);
        }
        assertEquals(java.net.Proxy.Type.HTTP, p.select(java.net.URI.create("https://signalgate.test/v1/check")).get(0).type());
        assertEquals(java.net.Proxy.NO_PROXY, p.select(java.net.URI.create("https://api.example.com/v1/check")).get(0));
        assertEquals(java.net.Proxy.NO_PROXY, EnvProxy.fromEnvironment(Map.of("HTTPS_PROXY", "p.example", "NO_PROXY", "*"))
                .select(java.net.URI.create("https://signalgate.test/")).get(0));
        // HTTPS_PROXY is for https alone: an http URL goes direct without HTTP_PROXY.
        assertEquals(java.net.Proxy.NO_PROXY, EnvProxy.fromEnvironment(Map.of("HTTPS_PROXY", "p.example"))
                .select(java.net.URI.create("http://signalgate.test/")).get(0));
        assertNull(EnvProxy.fromEnvironment(Map.of("NO_PROXY", "example.com")), "no proxy variable: the JVM's own selector");
        // The upper-case name wins over the lower-case one when both are set.
        java.net.InetSocketAddress a = (java.net.InetSocketAddress) EnvProxy.fromEnvironment(
                Map.of("HTTPS_PROXY", "upper.example:1", "https_proxy", "lower.example:2")).select(
                        java.net.URI.create("https://signalgate.test/")).get(0).address();
        assertEquals("upper.example", a.getHostString());
        assertEquals(1, a.getPort());
    }
}
