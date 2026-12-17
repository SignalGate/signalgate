package ai.signalgate.oss;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.function.Function;

/**
 * An injected transport for the tests of the client's own logic (the contract
 * and the network edges go through {@link HttpTransport} against a stub). Each
 * attempt is answered by the function, which may return a completed future, a
 * failed one, one that never completes (until cancelled), or throw.
 */
final class FakeTransport implements Transport {
    record Call(String url, byte[] body, PostOptions options, CompletableFuture<HttpResponse> future) {}

    private final Function<Call, CompletableFuture<HttpResponse>> answer;
    private final List<Call> calls = new ArrayList<>();
    volatile boolean closed;

    FakeTransport(Function<Call, CompletableFuture<HttpResponse>> answer) {
        this.answer = answer;
    }

    @Override
    public CompletableFuture<HttpResponse> post(String url, byte[] body, PostOptions options) {
        Call c = new Call(url, body.clone(), options, null);
        CompletableFuture<HttpResponse> f = answer.apply(c);
        synchronized (calls) {
            calls.add(new Call(url, c.body(), options, f));
        }
        return f;
    }

    @Override
    public void close() {
        closed = true;
    }

    List<Call> calls() {
        synchronized (calls) {
            return List.copyOf(calls);
        }
    }

    int count() {
        return calls().size();
    }

    static CompletableFuture<HttpResponse> status(int status, String body) {
        return CompletableFuture.completedFuture(new HttpResponse(status,
                Map.of("Content-Type", List.of("application/json"), "X-Request-Id", List.of("answer-rid")),
                body.getBytes(StandardCharsets.UTF_8), false, null));
    }

    static CompletableFuture<HttpResponse> verdict(String action) {
        return status(200, "{\"ok\":true,\"data\":{\"check_id\":\"" + Fixtures.TEST_CHECK_ID + "\",\"action\":\"" + action + "\"}}");
    }

    static CompletableFuture<HttpResponse> failed(Throwable t) {
        CompletableFuture<HttpResponse> f = new CompletableFuture<>();
        f.completeExceptionally(t);
        return f;
    }

    /** A future that completes only when cancelled. */
    static CompletableFuture<HttpResponse> never() {
        return new CompletableFuture<>();
    }

    static Client client(FakeTransport t, CaptureLogger logs, java.util.function.UnaryOperator<Client.Builder> opts) {
        return opts.apply(Client.builder("http://fake.test:8080", Fixtures.TEST_API_KEY).transport(t).logger(logs)).build();
    }
}
