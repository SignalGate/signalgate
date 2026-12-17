package ai.signalgate.oss;

import java.lang.reflect.Method;
import java.net.ConnectException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpTimeoutException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Flow;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * The production transport: one {@link java.net.http.HttpClient} on HTTP/1.1
 * that follows no redirect (a 3xx is returned as the answer, so the API key
 * never reaches another host), keeps no cookie, inflates nothing (it asks for
 * {@code Accept-Encoding: identity}), honours {@code HTTP_PROXY},
 * {@code HTTPS_PROXY} and {@code NO_PROXY}, and reads at most
 * {@link Constants#MAX_ANSWER_BYTES} of an answer. It never logs.
 *
 * <p>A proxy variable this client cannot use (a URL with user info, of a
 * scheme other than {@code http://}, with a port above 65535, or not a URL)
 * is refused only for the URLs it applies to: an attempt to such a URL fails
 * with a {@link NetworkException} and no request, and a {@link Client} built
 * on this transport refuses it with a {@link ConfigException} when its own
 * server would go through it. A variable that applies to no URL called is never
 * held against the transport.
 *
 * <p>Each attempt has one deadline, {@link PostOptions#timeout()}, over the
 * whole call: asking the proxy selector, resolving the name, connecting (TLS
 * and a proxy tunnel included), the headers and the body. The JDK's client
 * asks the selector on the thread that sends, so an attempt is sent from one
 * of the HTTP client's threads: a slow selector (the JVM's own, asking the
 * system) holds that thread, never the caller. When the deadline passes
 * before the headers, the attempt fails with a {@link CheckTimeoutException};
 * when it passes while the body is read, the answer is returned with that
 * exception as its {@link HttpResponse#bodyError()}. Either way the exchange
 * is aborted and its connection closed. Error messages name the server by
 * {@code scheme://host:port} only.
 */
public final class HttpTransport implements Transport {
    private static final AtomicInteger TIMER_THREADS = new AtomicInteger();
    private static final AtomicInteger HTTP_THREADS = new AtomicInteger();

    private final String authorization;
    private final String userAgent;
    private final EnvProxy proxy;
    private final ExecutorService workers;
    private final HttpClient http;
    private final ScheduledThreadPoolExecutor timers;
    private final AtomicBoolean closed = new AtomicBoolean();

    /**
     * The production transport for {@code apiKey}, sending {@code userAgent} on
     * every request. It reads the proxy variables of the environment now.
     *
     * @param apiKey the bearer key, non-empty visible ASCII
     * @param userAgent the User-Agent, for example {@link Constants#userAgent()}
     * @throws ConfigException for a key or User-Agent that cannot be sent
     */
    public HttpTransport(String apiKey, String userAgent) {
        this(apiKey, userAgent, System.getenv(), null);
    }

    HttpTransport(String apiKey, String userAgent, Map<String, String> env) {
        this(apiKey, userAgent, env, null);
    }

    /**
     * The transport of a client whose server is {@code endpoint} (null for
     * none): a proxy variable this client cannot use that applies to it is
     * refused before anything is built.
     */
    HttpTransport(String apiKey, String userAgent, Map<String, String> env, String endpoint) {
        Client.checkApiKey(apiKey);
        if (userAgent == null || userAgent.isEmpty() || !visibleOrSpace(userAgent)) {
            throw new ConfigException("the User-Agent must be non-empty visible ASCII");
        }
        this.authorization = "Bearer " + apiKey;
        this.userAgent = userAgent;
        this.proxy = EnvProxy.fromEnvironment(env);
        if (endpoint != null) {
            refuseUnusableProxy(proxy, endpoint);
        }
        // The HTTP client's threads, as the JDK makes them when it is given
        // none; an attempt is also sent from one of them.
        this.workers = Executors.newCachedThreadPool(r -> {
            Thread t = new Thread(r, Constants.HTTP_THREAD_PREFIX + HTTP_THREADS.incrementAndGet());
            t.setDaemon(true);
            return t;
        });
        HttpClient.Builder b = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .followRedirects(HttpClient.Redirect.NEVER)
                .executor(workers);
        if (proxy != null) {
            b.proxy(proxy);
        }
        // Built now, so the TLS context the first https call needs is loaded
        // here and not inside that call's deadline.
        this.http = b.build();
        this.timers = new ScheduledThreadPoolExecutor(1, r -> {
            Thread t = new Thread(r, Constants.DEADLINE_THREAD_PREFIX + TIMER_THREADS.incrementAndGet());
            t.setDaemon(true);
            return t;
        });
        timers.setRemoveOnCancelPolicy(true);
        timers.setKeepAliveTime(1, TimeUnit.SECONDS);
        timers.allowCoreThreadTimeOut(true);
    }

    /**
     * Throws a {@link ConfigException} when a request to {@code url} would go
     * through a proxy this client cannot use: the check a {@link Client} makes
     * on its own server when it is built.
     */
    void refuseUnusableProxy(String url) {
        refuseUnusableProxy(proxy, url);
    }

    private static void refuseUnusableProxy(EnvProxy proxy, String url) {
        String why = refusal(proxy, url);
        if (why != null) {
            throw new ConfigException(why);
        }
    }

    /** {@link EnvProxy#refusal(URI)} of {@code url}, or null when there is no selector or the text is no URI. */
    private static String refusal(EnvProxy proxy, String url) {
        if (proxy == null || url == null) {
            return null;
        }
        try {
            return proxy.refusal(new URI(url));
        } catch (URISyntaxException e) {
            return null;
        }
    }

    private static boolean visibleOrSpace(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < ' ' || c > '~') {
                return false;
            }
        }
        return true;
    }

    @Override
    public CompletableFuture<HttpResponse> post(String url, byte[] body, PostOptions options) {
        String server = BaseUrl.originOf(url);
        CompletableFuture<HttpResponse> out = new CompletableFuture<>();
        if (closed.get()) {
            out.completeExceptionally(new NetworkException("the transport is closed; no request to " + server));
            return out;
        }
        Duration timeout = options.timeout();
        if (timeout == null || timeout.isZero() || timeout.isNegative()) {
            out.completeExceptionally(new NetworkException("an attempt needs a positive timeout; no request to " + server));
            return out;
        }
        String refused = refusal(proxy, url);
        if (refused != null) {
            out.completeExceptionally(new NetworkException(refused + " No request to " + server));
            return out;
        }
        HttpRequest req;
        try {
            req = HttpRequest.newBuilder(new URI(url))
                    .timeout(timeout.plus(JDK_TIMEOUT_MARGIN))
                    .header("Authorization", authorization)
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json")
                    .header("Accept-Encoding", "identity")
                    .header("User-Agent", userAgent)
                    .header("X-Request-Id", options.requestId())
                    .POST(HttpRequest.BodyPublishers.ofByteArray(body))
                    .build();
        } catch (URISyntaxException | IllegalArgumentException | NullPointerException e) {
            out.completeExceptionally(new NetworkException("cannot build the request to " + server));
            return out;
        }
        Exchange ex = new Exchange(server, out);
        // The deadline runs from here, before the JDK's client asks the
        // proxy selector.
        ScheduledFuture<?> timer;
        try {
            timer = timers.schedule(ex::expire, timeout.toNanos(), TimeUnit.NANOSECONDS);
        } catch (RuntimeException e) {
            out.completeExceptionally(new NetworkException("the transport is closed; no request to " + server));
            return out;
        }
        out.whenComplete((r, e) -> {
            timer.cancel(false);
            if (out.isCancelled()) {
                // The client ended the attempt (close()'s deadline, or the
                // check's caller interrupted): abort the exchange.
                ex.abort();
            }
        });
        try {
            workers.execute(() -> send(ex, req));
        } catch (RuntimeException e) {
            out.completeExceptionally(new NetworkException("the transport is closed; no request to " + server));
        }
        return out;
    }

    /**
     * Sends the attempt, on one of the HTTP client's threads: the JDK's client
     * asks the proxy selector before it returns. An attempt the deadline or a
     * cancel ended first sends nothing, and one they end while it is sent is
     * aborted.
     */
    private void send(Exchange ex, HttpRequest req) {
        CompletableFuture<HttpResponse> out = ex.out;
        if (out.isDone()) {
            return;
        }
        if (closed.get()) {
            out.completeExceptionally(new NetworkException("the transport is closed; no request to " + ex.server));
            return;
        }
        CompletableFuture<java.net.http.HttpResponse<HttpResponse>> src;
        try {
            src = http.sendAsync(req, ex);
        } catch (RuntimeException e) {
            out.completeExceptionally(new NetworkException("network error calling " + ex.server + ": " + names(e)));
            return;
        }
        ex.src = src;
        src.whenComplete((r, e) -> {
            if (e == null) {
                out.complete(r.body());
            } else {
                out.completeExceptionally(classify(e, "calling " + ex.server));
            }
        });
        if (out.isDone()) {
            src.cancel(true);
        }
    }

    /**
     * How much later than the attempt's own deadline the JDK's request
     * timeout falls. The transport's own timer ends the attempt at its
     * deadline (an answer whose headers arrived is kept, with a timed-out
     * body); from Java 26 the JDK's timeout also covers the body, and set to
     * the same moment it could end the exchange first and lose the answer.
     * It stays a backstop, within the client's own (100 ms).
     */
    private static final Duration JDK_TIMEOUT_MARGIN = Duration.ofMillis(50);

    /** A failure with no answer as the client's exception; the JDK's text is never passed on. */
    static ClientException classify(Throwable e, String what) {
        Throwable t = e;
        while ((t instanceof CompletionException || t instanceof ExecutionException) && t.getCause() != null) {
            t = t.getCause();
        }
        if (t instanceof ClientException) {
            return (ClientException) t;
        }
        // The JDK's timeout can reach us wrapped in IOExceptions (a body read
        // the request timeout ended, on Java 26 and later): any timeout among
        // the causes is a timeout.
        for (Throwable c = t; c != null; c = c.getCause()) {
            if (c instanceof HttpTimeoutException) {
                return new CheckTimeoutException("timed out " + what);
            }
            if (c.getCause() == c) {
                break;
            }
        }
        if (t instanceof CancellationException) {
            return new NetworkException("cancelled " + what);
        }
        if (t instanceof ConnectException && t.getCause() == null) {
            return new NetworkException("network error " + what + ": the connection was refused or failed");
        }
        return new NetworkException("network error " + what + ": " + names(t));
    }

    /** The class names of an exception and its causes, the only part of the JDK's error that is shown. */
    static String names(Throwable t) {
        StringBuilder b = new StringBuilder();
        int n = 0;
        for (Throwable c = t; c != null && n < 4; c = c.getCause(), n++) {
            if (n > 0) {
                b.append(" caused by ");
            }
            b.append(c.getClass().getSimpleName());
            if (c.getCause() == c) {
                break;
            }
        }
        return b.toString();
    }

    /**
     * Closes the transport: a later post fails at once, the deadline thread
     * stops, the HTTP client's threads end once idle, and on Java 21 and later
     * the HTTP client is shut down (attempts still open are aborted). On Java
     * 17 to 20 the HTTP client's own selector thread ends when it is collected,
     * or sooner if it hands a task to the shut-down thread pool, whose refusal
     * aborts it.
     */
    @Override
    public void close() {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        timers.shutdownNow();
        try {
            Method m = HttpClient.class.getMethod("shutdownNow");
            m.invoke(http);
        } catch (ReflectiveOperationException | RuntimeException e) {
            // Java 17 to 20: there is nothing to shut down.
        }
        workers.shutdown();
    }

    @Override
    public String toString() {
        return "HttpTransport[userAgent=" + userAgent + ", closed=" + closed.get() + "]";
    }

    /** One attempt: its body handler, and the deadline's end of it. */
    private static final class Exchange implements java.net.http.HttpResponse.BodyHandler<HttpResponse> {
        private final String server;
        private final CompletableFuture<HttpResponse> out;
        private volatile CappedBody body;
        volatile CompletableFuture<java.net.http.HttpResponse<HttpResponse>> src;

        Exchange(String server, CompletableFuture<HttpResponse> out) {
            this.server = server;
            this.out = out;
        }

        @Override
        public java.net.http.HttpResponse.BodySubscriber<HttpResponse> apply(java.net.http.HttpResponse.ResponseInfo info) {
            CappedBody b = new CappedBody(info.statusCode(), info.headers().map(), server);
            body = b;
            if (out.isDone()) {
                b.abort();
            }
            return b;
        }

        /** The deadline passed: an answer whose headers arrived ends with a timed-out body, any other attempt fails. */
        void expire() {
            CappedBody b = body;
            if (b != null) {
                HttpResponse r = b.fail(new CheckTimeoutException("timed out reading the answer of " + server));
                out.complete(r);
            } else {
                out.completeExceptionally(new CheckTimeoutException("timed out calling " + server));
            }
            CompletableFuture<?> s = src;
            if (s != null) {
                s.cancel(true);
            }
        }

        void abort() {
            CompletableFuture<?> s = src;
            if (s != null) {
                s.cancel(true);
            }
            CappedBody b = body;
            if (b != null) {
                b.abort();
            }
        }
    }

    /**
     * Reads at most {@link Constants#MAX_ANSWER_BYTES} + 1 bytes of a body; one
     * byte more than the cap marks the answer truncated and ends the read. A
     * read that fails after the headers gives the answer with its body error.
     */
    private static final class CappedBody implements java.net.http.HttpResponse.BodySubscriber<HttpResponse> {
        private final int status;
        private final Map<String, List<String>> headers;
        private final String server;
        private final CompletableFuture<HttpResponse> result = new CompletableFuture<>();
        /** Grows as the body arrives, to at most the cap plus one byte. */
        private byte[] buf = new byte[4096];
        private int len;
        private Flow.Subscription subscription;
        private boolean done;

        CappedBody(int status, Map<String, List<String>> headers, String server) {
            this.status = status;
            this.headers = headers;
            this.server = server;
        }

        @Override
        public CompletionStage<HttpResponse> getBody() {
            return result;
        }

        @Override
        public synchronized void onSubscribe(Flow.Subscription s) {
            subscription = s;
            if (done) {
                s.cancel();
                return;
            }
            s.request(1);
        }

        @Override
        public void onNext(List<ByteBuffer> items) {
            Flow.Subscription s;
            synchronized (this) {
                if (done) {
                    return;
                }
                for (ByteBuffer bb : items) {
                    int n = Math.min(bb.remaining(), Constants.MAX_ANSWER_BYTES + 1 - len);
                    if (len + n > buf.length) {
                        buf = java.util.Arrays.copyOf(buf, Math.min(Constants.MAX_ANSWER_BYTES + 1,
                                Math.max(len + n, buf.length * 2)));
                    }
                    bb.get(buf, len, n);
                    len += n;
                    if (len > Constants.MAX_ANSWER_BYTES) {
                        done = true;
                        result.complete(new HttpResponse(status, headers, null, true, null));
                        subscription.cancel();
                        return;
                    }
                }
                s = subscription;
            }
            s.request(1);
        }

        @Override
        public void onError(Throwable t) {
            synchronized (this) {
                if (done) {
                    return;
                }
            }
            finish(answer(null, classify(t, "reading the answer of " + server)));
        }

        @Override
        public void onComplete() {
            byte[] b;
            synchronized (this) {
                if (done) {
                    return;
                }
                b = java.util.Arrays.copyOf(buf, len);
            }
            finish(answer(b, null));
        }

        /** The answer with {@code body} or {@code error}; one with the error alone should the answer not be made. */
        private HttpResponse answer(byte[] body, ClientException error) {
            try {
                return new HttpResponse(status, headers, body, false, error);
            } catch (RuntimeException e) {
                return new HttpResponse(status, Map.of(), null, false,
                        error != null ? error : new NetworkException("cannot read the answer of " + server));
            }
        }

        /**
         * Ends the read with {@code r}, unless it has ended: the answer is made
         * before the read is marked done, so a {@link #fail} that sees it done
         * finds the result completed (or completed at once after).
         */
        private void finish(HttpResponse r) {
            synchronized (this) {
                if (done) {
                    return;
                }
                done = true;
            }
            result.complete(r);
        }

        /** Ends the read with {@code e} as the body error, and returns the answer. */
        HttpResponse fail(ClientException e) {
            HttpResponse r = answer(null, e);
            Flow.Subscription s;
            synchronized (this) {
                if (!done) {
                    done = true;
                    result.complete(r);
                }
                s = subscription;
            }
            if (s != null) {
                s.cancel();
            }
            return result.join();
        }

        void abort() {
            fail(new NetworkException("cancelled reading the answer of " + server));
        }
    }
}
