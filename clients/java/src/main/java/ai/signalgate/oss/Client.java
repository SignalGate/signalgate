package ai.signalgate.oss;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * The Java client of a SignalGate Open Source server. It forwards the browser
 * collector's envelope from your backend to the server you run, on the data
 * plane's two calls: {@code POST /v1/check} and {@code POST /v1/log}.
 *
 * <p>There are two calls, made at two points in your funnel. {@link #check(Event)}
 * is synchronous and returns a verdict you can gate on, so you call it before
 * the action you are protecting. {@link #log(Event)} is fire-and-forget
 * telemetry, so you call it after the action completes.
 *
 * <p>The base URL is required: the client has no default host and reads no
 * SignalGate environment variable, so it only ever calls the server you name.
 * It follows no redirect, so the API key never reaches another host, and it
 * honours the standard {@code HTTP_PROXY}, {@code HTTPS_PROXY} and
 * {@code NO_PROXY} variables.
 *
 * <p>By default the client fails open: if a check times out, cannot reach the
 * server, gets a 5xx or a malformed answer, {@code check} returns an allow with
 * {@link CheckResult#failedOpen()} set, so an outage cannot block your traffic.
 *
 * <p>A client is thread-safe: build one, share it, and {@link #close()} it at
 * shutdown to drain the queued log events (no shutdown hook does it for you).
 * It performs no cryptography and has no third-party dependency.
 */
public final class Client implements AutoCloseable {
    private final String checkUrl;
    private final String origin;
    private final Duration checkTimeout;
    private final int logTimeoutMs;
    private final boolean failOpen;
    private final Log log;
    private final Metrics metrics = new Metrics();
    private final Transport transport;
    private final boolean ownsTransport;
    private final LogQueue queue;
    private final Log.OnceSet envelopeWarned = new Log.OnceSet();
    private final Log.OnceSet actionWarned = new Log.OnceSet();
    private final AtomicBoolean replaceWarned = new AtomicBoolean();
    private final AtomicBoolean closed = new AtomicBoolean();

    private Client(Builder b, BaseUrl ep) {
        this.checkUrl = ep.check;
        this.origin = ep.origin;
        this.checkTimeout = Duration.ofMillis(b.checkTimeoutMs);
        this.logTimeoutMs = b.logTimeoutMs;
        this.failOpen = b.failOpen;
        this.log = new Log(b.logger != null ? b.logger : System.getLogger(Constants.LOGGER_NAME));
        // A proxy variable this client cannot use is refused only when this
        // server's calls would go through it: one for the other scheme, a
        // loopback server or a NO_PROXY match never stops the build.
        if (b.transport != null) {
            if (b.transport instanceof HttpTransport) {
                ((HttpTransport) b.transport).refuseUnusableProxy(ep.check);
            }
            this.transport = b.transport;
            this.ownsTransport = false;
        } else {
            this.transport = new HttpTransport(b.apiKey, Constants.userAgent(), System.getenv(), ep.check);
            this.ownsTransport = true;
        }
        this.queue = new LogQueue(transport, ep.log, ep.origin, metrics, b.logQueueCapacity, b.logMaxRetries,
                b.logRetryBaseMs, Duration.ofMillis(b.logTimeoutMs), log);
        log.info("client ready", "server", origin, "version", Constants.SDK_VERSION);
    }

    /**
     * A builder of a client for the SignalGate Open Source server at
     * {@code baseUrl}, for example {@code http://localhost:8080}.
     *
     * @param baseUrl an absolute http or https URL without user info, query or
     *     fragment (a path prefix is kept); an {@code @} anywhere is refused, so
     *     write an {@code @} of a path as {@code %40}. The client calls only
     *     {@code baseUrl + "/v1/check"} and {@code baseUrl + "/v1/log"}.
     * @param apiKey an API key the server issued, sent as
     *     {@code Authorization: Bearer}; non-empty visible ASCII
     * @return the builder; {@link Builder#build()} checks both
     */
    public static Builder builder(String baseUrl, String apiKey) {
        return new Builder(baseUrl, apiKey);
    }

    /**
     * A client with the default options: {@code builder(baseUrl, apiKey).build()}.
     *
     * @param baseUrl the server's base URL
     * @param apiKey the API key
     * @return the client
     * @throws ConfigException for an invalid base URL or key, or a proxy
     *     variable this client cannot use that applies to this server
     */
    public static Client create(String baseUrl, String apiKey) {
        return builder(baseUrl, apiKey).build();
    }

    static void checkApiKey(String apiKey) {
        if (apiKey == null || apiKey.isEmpty()) {
            throw new ConfigException("api_key must be a non-empty string");
        }
        for (int i = 0; i < apiKey.length(); i++) {
            char c = apiKey.charAt(i);
            if (c <= ' ' || c > '~') {
                throw new ConfigException("api_key must be visible ASCII, with no space or control character");
            }
        }
    }

    /**
     * The synchronous gate: call it before the action you are gating and act on
     * the verdict (only {@link CheckResult#isBlock()} blocks). It makes one
     * attempt, never retried, within the check timeout (reading the answer
     * included). The event is encoded on this thread, so its custom map may be
     * changed once the call returns.
     *
     * <p>With fail-open on (the default), a timeout, no connection, a 5xx or a
     * malformed 2xx returns an allow with {@link CheckResult#failedOpen()} set,
     * so an outage cannot block your traffic. A 3xx (never followed) or a 4xx
     * throws a {@link ServerException}: the request is wrong (a bad API key, a
     * base URL that is not this server, a bad event); do not treat it as an
     * allow. An event that cannot be sent throws a {@link ConfigException}
     * without a request.
     *
     * <p>When the calling thread is interrupted, the attempt is cancelled and a
     * {@link NetworkException} is thrown with the thread's interrupt status
     * kept, never a failed-open allow: the caller stopped waiting, the server did
     * not fail.
     *
     * @param event the event
     * @return the verdict
     * @throws ConfigException for an event that cannot be sent, or a closed client
     * @throws ServerException for a 3xx or 4xx answer (and, with fail-open off, a
     *     5xx or a malformed answer)
     * @throws CheckTimeoutException with fail-open off, when the deadline passed
     * @throws NetworkException with fail-open off, when no answer came; and when
     *     the calling thread was interrupted
     */
    public CheckResult check(Event event) {
        if (closed.get()) {
            throw new ConfigException("client is closed");
        }
        Wire.Encoded encoded = Wire.encode(event, Instant.now());
        warnReplaced(encoded.envelopeReplaced());
        if (Thread.currentThread().isInterrupted()) {
            throw callerInterrupted(null);
        }
        CompletableFuture<HttpResponse> f;
        try {
            f = transport.post(checkUrl, encoded.body(), new PostOptions(UUID.randomUUID().toString(), checkTimeout));
        } catch (VirtualMachineError e) {
            throw e;
        } catch (Throwable e) {
            return unexpected(e);
        }
        HttpResponse resp;
        try {
            resp = f.get(checkTimeout.toMillis() + LogQueue.BACKSTOP_MS, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw callerInterrupted(f);
        } catch (ExecutionException e) {
            Throwable c = e.getCause();
            if (c instanceof CheckTimeoutException || c instanceof NetworkException) {
                ClientException ce = (ClientException) c;
                return failOpenOn(ce.errorType(), ce, null);
            }
            return unexpected(c);
        } catch (TimeoutException e) {
            f.cancel(true);
            return failOpenOn("TimeoutError", new CheckTimeoutException("timed out calling " + origin
                    + ": the transport did not end the attempt at its deadline"), null);
        } catch (CancellationException e) {
            return unexpected(e);
        }
        String answerId = resp.header("X-Request-Id");
        int status = resp.statusCode();
        if (status >= 500) {
            return failOpenOn("ServerError", Wire.serverError(resp), answerId);
        }
        if (status >= 300) {
            // A 3xx (never followed) or a 4xx.
            throw Wire.serverError(resp);
        }
        if (resp.bodyError() != null) {
            return failOpenOn(resp.bodyError().errorType(), resp.bodyError(), answerId);
        }
        CheckResult result = Wire.parseVerdict(resp);
        if (result == null) {
            return failOpenOn("MalformedResponse", new MalformedResponseException(status, answerId), answerId);
        }
        String code = result.envelopeError();
        if (code != null && envelopeWarned.first(code)) {
            log.warn("check answered with an envelope_error; the verdict is the tenant's invalid_envelope_action "
                    + "or a stricter one from a rule on request fields (warned once per code)",
                    "server", origin, "envelope_error", code, "request_id", answerId);
        }
        String action = result.action();
        if (!isKnownAction(action) && actionWarned.first(action)) {
            log.warn("check answered with an unknown action; it is passed through and does not block (warned once per action)",
                    "server", origin, "action", action, "request_id", answerId);
        }
        return result;
    }

    private static boolean isKnownAction(String a) {
        return Constants.ACTION_ALLOW.equals(a) || Constants.ACTION_DRY_RUN_BLOCK.equals(a) || Constants.ACTION_BLOCK.equals(a);
    }

    private NetworkException callerInterrupted(CompletableFuture<HttpResponse> f) {
        if (f != null) {
            f.cancel(true);
        }
        return new NetworkException("the calling thread was interrupted before the check finished");
    }

    /** An injected transport failed in a way no transport should: one ERROR line, then a network error. */
    private CheckResult unexpected(Throwable e) {
        log.error("the check transport failed unexpectedly", "server", origin, "error", e.getClass().getName());
        return failOpenOn("NetworkError", new NetworkException("the transport failed unexpectedly: "
                + e.getClass().getName()), null);
    }

    /** Throws {@code err}, or counts and makes up the failed-open allow (keeping the answer's request id). */
    private CheckResult failOpenOn(String type, ClientException err, String answerId) {
        if (!failOpen) {
            throw err;
        }
        metrics.inc("check_failed_open_total");
        log.debug("check failed open", "server", origin, "error_type", type, "error", err.getMessage());
        return CheckResult.failedOpen(answerId);
    }

    /**
     * Fire-and-forget telemetry: call it after the action completes. It encodes
     * the event on this thread, enqueues it and returns at once; it never blocks
     * and never throws. A dropped event is counted in {@link #metrics()} as
     * {@code log_dropped_total{reason}} ({@code queue_full}, {@code closed},
     * {@code retry_exhausted}, {@code rejected}, {@code invalid_event}); a
     * refused or unencodable event is also logged at WARN.
     *
     * @param event the event
     */
    public void log(Event event) {
        try {
            if (closed.get()) {
                queue.drop("closed");
                return;
            }
            Wire.Encoded encoded;
            try {
                encoded = Wire.encode(event, Instant.now());
            } catch (ConfigException e) {
                metrics.inc("log_dropped_total", "reason", "invalid_event");
                log.warn("log dropped: the event cannot be sent", "server", origin, "error", e.getMessage());
                return;
            }
            warnReplaced(encoded.envelopeReplaced());
            queue.enqueue(encoded.body());
        } catch (VirtualMachineError e) {
            throw e;
        } catch (Throwable e) {
            metrics.inc("log_dropped_total", "reason", "invalid_event");
            log.warn("log dropped: the event cannot be sent", "server", origin, "error", e.getClass().getName());
        }
    }

    /** Warns the first time an envelope was replaced for its length; the line carries no part of it. */
    private void warnReplaced(boolean replaced) {
        if (replaced && replaceWarned.compareAndSet(false, true)) {
            log.warn("an envelope longer than the server accepts was replaced by a fixed oversized one, which the server "
                    + "answers as an invalid envelope (warned once)",
                    "server", origin, "max_bytes", Constants.MAX_ENVELOPE_BYTES);
        }
    }

    /** {@link #close(Duration)} with the default deadline, five times the log timeout. */
    @Override
    public void close() {
        close(null);
    }

    /**
     * Shuts the client down: {@code log} stops accepting events, the queued ones
     * are delivered (retries included) until the queue is empty or
     * {@code deadline} has passed, and then the attempt or backoff in flight is
     * halted and every event left is counted as
     * {@code log_dropped_total{reason="closed"}}. It returns within the deadline
     * plus 100 ms. A null, zero or negative deadline means five times the log
     * timeout. It is idempotent, and closes the transport only when the client
     * built it. After close, {@code check} throws a {@link ConfigException}.
     *
     * @param deadline how long the queue may take to drain
     */
    public void close(Duration deadline) {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        Duration d = deadline == null || deadline.isZero() || deadline.isNegative()
                ? Duration.ofMillis(5L * logTimeoutMs) : deadline;
        try {
            queue.stop(d);
        } finally {
            if (ownsTransport) {
                transport.close();
            }
        }
    }

    /**
     * The client's counters.
     *
     * @return the counters, read with {@link Metrics#get(String, java.util.Map)} and {@link Metrics#snapshot()}
     */
    public Metrics metrics() {
        return metrics;
    }

    /** Names the server only; never the API key. */
    @Override
    public String toString() {
        return "Client[server=" + origin + ", closed=" + closed.get() + "]";
    }

    /**
     * The options of a {@link Client}; {@link #build()} checks them. Its
     * {@code toString} never shows the API key.
     */
    public static final class Builder {
        private final String baseUrl;
        private final String apiKey;
        private int checkTimeoutMs = Constants.DEFAULT_CHECK_TIMEOUT_MS;
        private int logTimeoutMs = Constants.DEFAULT_LOG_TIMEOUT_MS;
        private int logQueueCapacity = Constants.DEFAULT_LOG_QUEUE_CAPACITY;
        private int logMaxRetries = Constants.DEFAULT_LOG_MAX_RETRIES;
        private int logRetryBaseMs = Constants.DEFAULT_LOG_RETRY_BASE_MS;
        private boolean failOpen = Constants.DEFAULT_FAIL_OPEN;
        private Transport transport;
        private System.Logger logger;
        private boolean transportSet;
        private boolean loggerSet;

        private Builder(String baseUrl, String apiKey) {
            this.baseUrl = baseUrl;
            this.apiKey = apiKey;
        }

        /**
         * The deadline of one check, the answer's body included (default 3000; at least 1).
         *
         * @param ms milliseconds
         * @return this builder
         */
        public Builder checkTimeoutMs(int ms) {
            this.checkTimeoutMs = ms;
            return this;
        }

        /**
         * The deadline of each log attempt, the answer's body included (default 1000; at least 1).
         *
         * @param ms milliseconds
         * @return this builder
         */
        public Builder logTimeoutMs(int ms) {
            this.logTimeoutMs = ms;
            return this;
        }

        /**
         * The size of the bounded log queue (default 10000; at least 1).
         *
         * @param n events
         * @return this builder
         */
        public Builder logQueueCapacity(int n) {
            this.logQueueCapacity = n;
            return this;
        }

        /**
         * The retries after the first log attempt (default 3, so 4 attempts; at least 0).
         *
         * @param n retries
         * @return this builder
         */
        public Builder logMaxRetries(int n) {
            this.logMaxRetries = n;
            return this;
        }

        /**
         * The base of the exponential backoff between log attempts (default 200,
         * then 400 and 800; at least 0).
         *
         * @param ms milliseconds
         * @return this builder
         */
        public Builder logRetryBaseMs(int ms) {
            this.logRetryBaseMs = ms;
            return this;
        }

        /**
         * Whether {@code check} fails open (default true). With false, {@code check}
         * throws the error instead of returning an allow.
         *
         * @param failOpen whether to fail open
         * @return this builder
         */
        public Builder failOpen(boolean failOpen) {
            this.failOpen = failOpen;
            return this;
        }

        /**
         * A {@link Transport} in place of the network, chiefly for tests. The client
         * does not own it and never closes it.
         *
         * @param transport the transport
         * @return this builder
         */
        public Builder transport(Transport transport) {
            this.transport = transport;
            this.transportSet = true;
            return this;
        }

        /**
         * The logger (default {@code System.getLogger("ai.signalgate.oss")});
         * {@link DiscardLogger#INSTANCE} silences the client.
         *
         * @param logger the logger
         * @return this builder
         */
        public Builder logger(System.Logger logger) {
            this.logger = logger;
            this.loggerSet = true;
            return this;
        }

        /**
         * The client. It logs the server's {@code scheme://host:port} once at INFO.
         *
         * @return the client
         * @throws ConfigException for an invalid option, or a proxy variable this
         *     client cannot use (user info, a scheme other than {@code http://},
         *     a port above 65535, not a URL) that applies to this server; the
         *     message never repeats the base URL, the key or the proxy URL
         */
        public Client build() {
            BaseUrl ep = BaseUrl.parse(baseUrl);
            checkApiKey(apiKey);
            atLeast("check_timeout_ms", checkTimeoutMs, 1);
            atLeast("log_timeout_ms", logTimeoutMs, 1);
            atLeast("log_queue_capacity", logQueueCapacity, 1);
            atLeast("log_max_retries", logMaxRetries, 0);
            atLeast("log_retry_base_ms", logRetryBaseMs, 0);
            if (transportSet && transport == null) {
                throw new ConfigException("transport must not be null; leave it unset for the HTTP transport");
            }
            if (loggerSet && logger == null) {
                throw new ConfigException("logger must not be null; pass DiscardLogger.INSTANCE to silence the client");
            }
            return new Client(this, ep);
        }

        private static void atLeast(String name, int value, int min) {
            if (value < min) {
                throw new ConfigException(name + " must be at least " + min + ", got " + value);
            }
        }

        /** Never shows the API key or the base URL. */
        @Override
        public String toString() {
            return "Client.Builder[checkTimeoutMs=" + checkTimeoutMs + ", logTimeoutMs=" + logTimeoutMs + ", failOpen=" + failOpen
                    + "]";
        }
    }
}
