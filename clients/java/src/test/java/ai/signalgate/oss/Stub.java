package ai.signalgate.oss;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * A stub server on loopback (the JDK's own HTTP server), so every test drives
 * the client's real HTTP transport. It records every request and answers
 * through the handler. Close it at the test's end.
 */
final class Stub implements AutoCloseable {
    /** One recorded request. */
    record Request(String method, String path, Map<String, List<String>> headers, byte[] body) {
        String header(String name) {
            List<String> v = headers.get(name);
            return v == null || v.isEmpty() ? null : v.get(0);
        }

        String text() {
            return new String(body, StandardCharsets.UTF_8);
        }
    }

    /** Answers request number n (from 1). */
    interface Handler {
        void handle(HttpExchange ex, Request r, int n) throws IOException;
    }

    /** The server's bound on a data-plane request body (64 KiB). */
    static final int SERVER_BODY_CAP = 64 * 1024;

    private final HttpServer server;
    private final ExecutorService pool = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "test-stub");
        t.setDaemon(true);
        return t;
    });
    private final List<Request> requests = new ArrayList<>();
    /** Released when the stub closes, so a handler that holds an answer ends. */
    final CountDownLatch quit = new CountDownLatch(1);

    Stub(Handler handler) {
        try {
            server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        server.setExecutor(pool);
        server.createContext("/", ex -> {
            try {
                byte[] body = ex.getRequestBody().readAllBytes();
                Map<String, List<String>> h = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
                ex.getRequestHeaders().forEach((k, v) -> h.put(k, List.copyOf(v)));
                Request r = new Request(ex.getRequestMethod(), ex.getRequestURI().getRawPath(), h, body);
                int n;
                synchronized (requests) {
                    requests.add(r);
                    n = requests.size();
                }
                handler.handle(ex, r, n);
            } catch (IOException | RuntimeException e) {
                // The client went away; nothing to answer.
            } finally {
                ex.close();
            }
        });
        server.start();
    }

    String url() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    int count() {
        synchronized (requests) {
            return requests.size();
        }
    }

    List<Request> requests() {
        synchronized (requests) {
            return List.copyOf(requests);
        }
    }

    @Override
    public void close() {
        quit.countDown();
        server.stop(0);
        pool.shutdownNow();
    }

    /** Waits until the stub closes. */
    void hold() {
        try {
            quit.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /** Answers status with these headers and body. */
    static void answer(HttpExchange ex, int status, Map<String, String> headers, String body) throws IOException {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        headers.forEach((k, v) -> ex.getResponseHeaders().set(k, v));
        ex.sendResponseHeaders(status, b.length == 0 ? -1 : b.length);
        if (b.length > 0) {
            try (OutputStream os = ex.getResponseBody()) {
                os.write(b);
            }
        }
    }

    static Map<String, String> jsonHeaders(Request r) {
        Map<String, String> h = new TreeMap<>();
        h.put("Content-Type", "application/json; charset=utf-8");
        String id = r.header("X-Request-Id");
        if (id != null) {
            h.put("X-Request-Id", id);
        }
        return h;
    }

    /** Answers a check with action (and envelopeError when not null), echoing the X-Request-Id. */
    static void verdict(HttpExchange ex, Request r, String action, String envelopeError) throws IOException {
        String data = "\"check_id\":\"" + Fixtures.TEST_CHECK_ID + "\",\"action\":\"" + action + "\",\"processing_time_us\":812";
        if (envelopeError != null) {
            data += ",\"envelope_error\":\"" + envelopeError + "\"";
        }
        answer(ex, 200, jsonHeaders(r), "{\"ok\":true,\"data\":{" + data + "}}");
    }

    /** Answers a log with 202. */
    static void accepted(HttpExchange ex, Request r) throws IOException {
        answer(ex, 202, jsonHeaders(r), "{\"ok\":true}");
    }

    /** Answers status with a SignalGate Open Source error body. */
    static void error(HttpExchange ex, Request r, int status, String code, String message) throws IOException {
        answer(ex, status, jsonHeaders(r), "{\"ok\":false,\"error\":{\"code\":\"" + code + "\",\"message\":\"" + message
                + "\",\"request_id\":\"" + r.header("X-Request-Id") + "\"}}");
    }

    /** Answers a body over the server's cap with its 413, and hands any other request on. */
    static Handler withBodyCap(Handler next) {
        return (ex, r, n) -> {
            if (r.body().length > SERVER_BODY_CAP) {
                error(ex, r, 413, "PAYLOAD_TOO_LARGE", "the request body is larger than 64 KiB");
                return;
            }
            next.handle(ex, r, n);
        };
    }

    /** Answers a check with block and a log with 202. */
    static void checkOrLog(HttpExchange ex, Request r, int n) throws IOException {
        if (r.path().endsWith("/check")) {
            verdict(ex, r, "block", null);
        } else {
            accepted(ex, r);
        }
    }

    /** An http URL on loopback where nothing listens. */
    static String closedPortUrl() {
        try (java.net.ServerSocket s = new java.net.ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            return "http://127.0.0.1:" + s.getLocalPort();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }
}
