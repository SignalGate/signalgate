package ai.signalgate.oss;

import java.time.Duration;
import java.util.ArrayDeque;
import java.util.UUID;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;

/**
 * The bounded log queue and the one daemon thread that delivers it with
 * retries, started by the first event accepted. Each queued body was encoded by
 * {@code log} on the caller's thread and is sent unchanged on every attempt.
 *
 * <p>Every accepted event ends exactly once by the time {@link #stop(Duration)}
 * has returned: sent, or dropped as {@code retry_exhausted}, {@code rejected}
 * or {@code closed}.
 */
final class LogQueue {
    /**
     * How long past an attempt's deadline the thread waits for a transport that
     * does not end the attempt itself (only an injected one can fail to).
     */
    static final long BACKSTOP_MS = 100;

    private final Transport transport;
    private final String url;
    private final String origin;
    private final Metrics metrics;
    private final int capacity;
    private final int maxRetries;
    private final long retryBaseMs;
    private final Duration timeout;
    private final Log log;
    private final AtomicBoolean queueFullWarned = new AtomicBoolean();

    private final ReentrantLock lock = new ReentrantLock();
    /** Signalled when an event is queued, and at stop, halt and the thread's end. */
    private final Condition changed = lock.newCondition();
    private final ArrayDeque<byte[]> queue = new ArrayDeque<>();
    private boolean stopped;
    private boolean halted;
    private boolean done;
    private Thread thread;
    private CompletableFuture<HttpResponse> inflight;

    LogQueue(Transport transport, String url, String origin, Metrics metrics, int capacity, int maxRetries, long retryBaseMs,
            Duration timeout, Log log) {
        this.transport = transport;
        this.url = url;
        this.origin = origin;
        this.metrics = metrics;
        this.capacity = capacity;
        this.maxRetries = maxRetries;
        this.retryBaseMs = retryBaseMs;
        this.timeout = timeout;
        this.log = log;
    }

    /** The non-blocking enqueue behind {@code log}: a full queue or a stopped one drops at once. */
    void enqueue(byte[] body) {
        boolean full = false;
        lock.lock();
        try {
            if (stopped) {
                metrics.inc("log_dropped_total", "reason", "closed");
            } else if (queue.size() >= capacity) {
                full = true;
                metrics.inc("log_dropped_total", "reason", "queue_full");
            } else {
                if (thread == null) {
                    Thread t = new Thread(this::run, Constants.LOG_THREAD_NAME);
                    t.setDaemon(true);
                    t.start();
                    thread = t;
                }
                queue.add(body);
                changed.signalAll();
                return;
            }
        } finally {
            lock.unlock();
        }
        if (full) {
            if (queueFullWarned.compareAndSet(false, true)) {
                log.warn("log dropped: the queue is full (warned once; every drop is counted in log_dropped_total)",
                        "server", origin, "capacity", capacity);
            }
        } else {
            log.debug("log dropped", "server", origin, "reason", "closed");
        }
    }

    /** Counts a drop for {@code reason} and logs it at DEBUG. */
    void drop(String reason) {
        metrics.inc("log_dropped_total", "reason", reason);
        log.debug("log dropped", "server", origin, "reason", reason);
    }

    private void run() {
        try {
            while (true) {
                byte[] body;
                lock.lock();
                try {
                    while (queue.isEmpty() && !stopped && !halted) {
                        changed.await();
                    }
                    if (halted) {
                        return; // stop() counts every event left
                    }
                    body = queue.poll();
                    if (body == null) {
                        return; // stopped, and nothing is left
                    }
                } catch (InterruptedException e) {
                    return; // only this class's thread; the sweep of stop() counts what is left
                } finally {
                    lock.unlock();
                }
                deliverSafe(body);
            }
        } finally {
            lock.lock();
            try {
                done = true;
                changed.signalAll();
            } finally {
                lock.unlock();
            }
        }
    }

    /**
     * Keeps one failing event from taking the thread down: a failure that no
     * transport should give (only an injected one can) is dropped as
     * retry_exhausted, not retried, and logged at ERROR.
     */
    private void deliverSafe(byte[] body) {
        try {
            deliver(body);
        } catch (VirtualMachineError e) {
            throw e;
        } catch (Throwable e) {
            unexpected(e);
        }
    }

    private void unexpected(Throwable e) {
        metrics.inc("log_dropped_total", "reason", "retry_exhausted");
        log.error("the log transport failed unexpectedly", "server", origin, "error", e.getClass().getName());
    }

    private boolean isHalted() {
        lock.lock();
        try {
            return halted;
        } finally {
            lock.unlock();
        }
    }

    /**
     * The attempts for one event: up to maxRetries + 1, each with a fresh
     * X-Request-Id and its own deadline, with an exponential backoff between
     * them. Only network errors and 5xx answers are retried; a 3xx or 4xx is
     * dropped at once as rejected, with a WARN.
     */
    private void deliver(byte[] body) {
        for (int attempt = 0; ; attempt++) {
            if (isHalted()) {
                drop("closed");
                return;
            }
            String requestId = UUID.randomUUID().toString();
            CompletableFuture<HttpResponse> f = transport.post(url, body, new PostOptions(requestId, timeout));
            lock.lock();
            try {
                if (halted) {
                    f.cancel(true);
                } else {
                    inflight = f;
                }
            } finally {
                lock.unlock();
            }
            HttpResponse resp = null;
            try {
                resp = f.get(timeout.toMillis() + BACKSTOP_MS, TimeUnit.MILLISECONDS);
            } catch (CancellationException e) {
                if (isHalted()) {
                    drop("closed");
                    return;
                }
                unexpected(e);
                return;
            } catch (ExecutionException e) {
                Throwable c = e.getCause();
                if (!(c instanceof CheckTimeoutException) && !(c instanceof NetworkException)) {
                    unexpected(c);
                    return;
                }
            } catch (TimeoutException e) {
                f.cancel(true);
            } catch (InterruptedException e) {
                f.cancel(true);
                Thread.currentThread().interrupt();
                drop("closed");
                return;
            } finally {
                lock.lock();
                try {
                    inflight = null;
                } finally {
                    lock.unlock();
                }
            }
            if (resp != null) {
                int status = resp.statusCode();
                if (status / 100 == 2) {
                    return; // sent
                }
                if (status < 500) {
                    metrics.inc("log_dropped_total", "reason", "rejected");
                    ServerException se = Wire.serverError(resp);
                    log.warn("log dropped: the server refused it", "server", origin, "status", status, "code", se.code(),
                            "error", se.getMessage(), "request_id", se.requestId());
                    return;
                }
            } else if (isHalted()) {
                drop("closed");
                return;
            }
            if (attempt >= maxRetries) {
                drop("retry_exhausted");
                return;
            }
            log.debug("log attempt failed; retrying", "server", origin, "attempt", attempt + 1, "request_id", requestId);
            if (!backoff(backoffMs(retryBaseMs, attempt))) {
                drop("closed");
                return;
            }
        }
    }

    /** {@code base × 2^attempt}, capped at {@link Constants#MAX_BACKOFF_MS}. */
    static long backoffMs(long base, int attempt) {
        long d = base;
        for (int i = 0; i < attempt && d < Constants.MAX_BACKOFF_MS; i++) {
            d *= 2;
        }
        return Math.min(d, Constants.MAX_BACKOFF_MS);
    }

    /** Waits {@code ms} unless halted first; false when the halt came. */
    private boolean backoff(long ms) {
        lock.lock();
        try {
            long nanos = TimeUnit.MILLISECONDS.toNanos(ms);
            while (!halted && nanos > 0) {
                nanos = changed.awaitNanos(nanos);
            }
            return !halted;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        } finally {
            lock.unlock();
        }
    }

    /**
     * The idempotent shutdown behind close: no new event is accepted; the
     * thread keeps delivering (retries and backoff included) until the queue is
     * empty or {@code deadline} has passed; then the attempt or backoff in
     * flight is halted and every event left is counted as closed. It returns
     * within the deadline plus {@link Constants#CLOSE_GRACE_MS}.
     */
    void stop(Duration deadline) {
        long end = System.nanoTime() + deadline.toNanos();
        boolean interrupted = false;
        CompletableFuture<HttpResponse> f;
        int left;
        lock.lock();
        try {
            if (stopped) {
                return;
            }
            stopped = true;
            changed.signalAll();
            if (thread == null) {
                return; // never started: nothing was queued
            }
            long nanos;
            while (!done && (nanos = end - System.nanoTime()) > 0) {
                try {
                    changed.awaitNanos(nanos);
                } catch (InterruptedException e) {
                    interrupted = true;
                    break;
                }
            }
            if (done) {
                return;
            }
            halted = true;
            f = inflight;
            left = queue.size();
            queue.clear();
            for (int i = 0; i < left; i++) {
                metrics.inc("log_dropped_total", "reason", "closed");
            }
            changed.signalAll();
        } finally {
            lock.unlock();
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
        if (f != null) {
            f.cancel(true);
        }
        for (int i = 0; i < left; i++) {
            log.debug("log dropped", "server", origin, "reason", "closed");
        }
        long graceEnd = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(Constants.CLOSE_GRACE_MS);
        lock.lock();
        try {
            long nanos;
            while (!done && (nanos = graceEnd - System.nanoTime()) > 0) {
                changed.awaitNanos(nanos);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            lock.unlock();
        }
    }
}
