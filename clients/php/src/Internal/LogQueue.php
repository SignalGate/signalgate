<?php

declare(strict_types=1);

namespace SignalGate\Oss\Internal;

use SignalGate\Oss\CheckTimeoutException;
use SignalGate\Oss\Constants;
use SignalGate\Oss\HttpResponse;
use SignalGate\Oss\HttpTransport;
use SignalGate\Oss\Metrics;
use SignalGate\Oss\NetworkException;
use SignalGate\Oss\PostOptions;
use SignalGate\Oss\Transport;

/**
 * The bounded log queue and its delivery. PHP runs no background work, so
 * the queue is delivered only by close() or flush() (the destructor's and the
 * shutdown function's among them), within that call's deadline, with the
 * events logged during the delivery. The client's own transport sends side
 * by side over curl_multi, once an attempt alone has opened a connection and
 * looked the name up; an injected transport is called one attempt at a time.
 *
 * An event leaves the queue only at its outcome, so what a fatal error or
 * exit() cuts off stays queued, attempts counted, for the shutdown function,
 * and each event ends once, except in the two cases the README names.
 * A close() or flush() called during a delivery leaves the queue to it.
 *
 * @internal
 */
final class LogQueue
{
    /**
     * The events not yet at their outcome, oldest first, under keys that
     * only grow: each one's body and the attempts made (an attempt counts
     * from its start). A delivery removes an event only at its outcome.
     *
     * @var array<int, array{0: string, 1: int}>
     */
    private array $items = [];
    private int $nextKey = 0;
    private bool $fullWarned = false;
    /** Whether a delivery of this queue is running (see drain()). */
    private bool $draining = false;
    /** Whether a close() was called during the running delivery, which then ends as a close. */
    private bool $closing = false;

    public function __construct(
        private readonly Transport $transport,
        private readonly Metrics $metrics,
        private readonly Log $log,
        private readonly string $url,
        private readonly string $origin,
        private readonly int $capacity,
        private readonly int $maxRetries,
        private readonly int $retryBaseMs,
        private readonly int $timeoutMs,
    ) {
    }

    /** The non-blocking put behind log(): a full queue drops the new event as queue_full, and false is returned. */
    public function enqueue(string $body): bool
    {
        if (count($this->items) >= $this->capacity) {
            $this->metrics->inc('log_dropped_total', ['reason' => 'queue_full']);
            if (!$this->fullWarned) {
                $this->fullWarned = true;
                $this->log->warning('log dropped: the queue is full (warned once; every drop is counted in '
                    . 'log_dropped_total)', ['server' => $this->origin, 'capacity' => $this->capacity]);
            }
            return false;
        }
        $this->items[$this->nextKey++] = [$body, 0];
        return true;
    }

    /** Count a drop for $reason and log it at DEBUG. */
    public function drop(string $reason): void
    {
        $this->metrics->inc('log_dropped_total', ['reason' => $reason]);
        $this->log->debug('log dropped', ['server' => $this->origin, 'reason' => $reason]);
    }

    public function count(): int
    {
        return count($this->items);
    }

    /**
     * In a child of pcntl_fork: the events queued before the fork are the
     * parent's to deliver and count, so the child's queue starts empty, with
     * no delivery running.
     */
    public function resetAfterFork(): void
    {
        $this->items = [];
        $this->fullWarned = false;
        $this->draining = false;
    }

    /**
     * Deliver the queue until it is empty or hrtime(true) reaches $deadline,
     * the events queued during the delivery included: no attempt begins once
     * it has, nor in the curl_multi loop once an attempt it cut off has
     * ended, and an attempt it cuts off ends at about it. With $final
     * (close), every event left, queued or cut off in flight or in its
     * backoff, is counted as closed; otherwise (flush) it stays queued, in
     * its place, with the attempts it already made. False, with nothing
     * done, when a delivery of this queue is running (this is a close() or
     * flush() called during it): a $final one makes that delivery end as a
     * close.
     */
    public function drain(int $deadline, bool $final): bool
    {
        if ($this->draining) {
            $this->closing = $this->closing || $final;
            return false;
        }
        $this->draining = true;
        try {
            if ($this->transport instanceof HttpTransport) {
                $this->drainMulti($this->transport, $deadline);
            } else {
                $this->drainOneByOne($this->transport, $deadline);
            }
            if ($final || $this->closing) {
                // Each event leaves the queue, then is counted: a fatal error
                // from here on never counts one twice, and leaves the rest
                // queued.
                foreach (array_keys($this->items) as $key) {
                    unset($this->items[$key]);
                    $this->drop('closed');
                }
            }
        } finally {
            $this->draining = false;
        }
        return true;
    }

    /**
     * The shutdown function's, before it delivers: a delivery that a fatal
     * error or exit() cut off never returned, so the next one may run.
     */
    public function resetDelivery(): void
    {
        $this->draining = false;
    }

    /**
     * The delivery through an injected transport, one attempt at a time,
     * oldest first: the events queued when it began, then those queued
     * during it.
     */
    private function drainOneByOne(Transport $transport, int $deadline): void
    {
        $last = -1;
        while (($keys = $this->keysAfter($last)) !== []) {
            foreach ($keys as $key) {
                $last = $key;
                if (!$this->deliver($transport, $key, $deadline)) {
                    return;
                }
            }
        }
    }

    /**
     * The keys of the queued events above $key, oldest first: a delivery
     * takes those queued when it began, then those queued during it (by the
     * logger, an injected transport, a signal handler or another Fiber),
     * whose keys are higher, until its deadline.
     *
     * @return list<int>
     */
    private function keysAfter(int $key): array
    {
        $keys = [];
        if ((array_key_last($this->items) ?? $key) > $key) {
            foreach ($this->items as $k => $_) {
                if ($k > $key) {
                    $keys[] = $k;
                }
            }
        }
        return $keys;
    }

    /**
     * The attempts of the event $key; true once it reached its outcome (it
     * is then out of the queue), false when the deadline cut it off (it
     * stays, with the attempts made: an attempt cut off in flight counts, so
     * an event flush() kept is never sent more than logMaxRetries + 1
     * times).
     */
    private function deliver(Transport $transport, int $key, int $deadline): bool
    {
        while (true) {
            // No attempt begins, and none is counted, once the deadline has
            // come (a backoff's sleep can end past it).
            if (hrtime(true) >= $deadline) {
                return false;
            }
            $requestId = Uuid::v4();
            // Read, and the attempt counted, only while queued.
            if (isset($this->items[$key])) {
                [$body, $made] = $this->items[$key];
                $this->items[$key][1] = $made + 1;
            } else {
                return true;
            }
            if ($made > $this->maxRetries) {
                // A flush cut its last attempt off.
                unset($this->items[$key]);
                $this->drop('retry_exhausted');
                return true;
            }
            try {
                $resp = $transport->post($this->url, $body, new PostOptions($requestId, $this->timeoutMs, $deadline));
            } catch (CheckTimeoutException|NetworkException) {
                if (hrtime(true) >= $deadline) {
                    return false;
                }
                $resp = null;
            } catch (\Throwable $e) {
                $this->unexpected($key, $e);
                return true;
            }
            $wait = $this->settle($key, $resp, $requestId);
            if ($wait === null) {
                return true;
            }
            $until = hrtime(true) + $wait;
            if ($until >= $deadline) {
                return false;
            }
            // usleep can end a little early (on Windows its timer and
            // hrtime are different clocks): the backoff lasts until hrtime
            // has passed it, never less than its base.
            while (($left = $until - hrtime(true)) > 0) {
                usleep(intdiv($left + 999, 1000));
            }
        }
    }

    /**
     * Whether an attempt that ended with $errno, having opened $connects
     * connections, its name lookup having taken $lookupUs microseconds (0:
     * it never ended), left the server's addresses in the share handle's
     * cache. One that opened no connection counts as none: an attempt that
     * reused a kept-alive connection looked no name up, and the addresses
     * can have left the cache (libcurl keeps them 60 s from the lookup,
     * however long the connection lives), so the next connection looks the
     * name up again. A lookup that failed (the name or the proxy's could not
     * be resolved) leaves them out as one the attempt's timeout cut off
     * does: libcurl caches no failure, so the next attempt looks the name up
     * again, and in a curl_multi loop a lookup that then stalls would hold
     * the loop's release, and so close() or the script's end, until the
     * system resolver gave up.
     *
     * @internal
     */
    public static function nameLookedUp(int $errno, int $lookupUs, int $connects): bool
    {
        if ($connects <= 0) {
            return false;
        }
        if ($errno === CURLE_COULDNT_RESOLVE_HOST || $errno === CURLE_COULDNT_RESOLVE_PROXY) {
            return false;
        }
        return $errno !== CURLE_OPERATION_TIMEDOUT || $lookupUs > 0;
    }

    /**
     * The delivery through the client's own transport: up to LOG_CONCURRENCY
     * events in flight at once in one curl_multi loop, each with its own
     * attempts and backoff.
     *
     * Attempts run one at a time, each on its own handle (curl_exec), until
     * one of them has opened a connection and looked the server's name up
     * ({@see nameLookedUp()}): the transport's share handle then caches the
     * addresses, so the attempts in the curl_multi loop start no lookup. An
     * attempt that reused a kept-alive connection looked nothing up, so the
     * attempts after it stay on their own handles too. A lookup that a
     * curl_multi loop started and the deadline cut off would hold the loop's
     * release until the system resolver gave up (libcurl joins the loop's
     * resolver threads, and PHP cannot set CURLMOPT_QUICK_EXIT), whereas an
     * attempt's own handle leaves it to end on its own thread
     * (CURLOPT_QUICK_EXIT).
     *
     * A delivery on a kept connection sends up to LOG_CONCURRENCY events one
     * after another on it. When an attempt that opened no connection began
     * with more than LOG_CONCURRENCY events left, its own included, the next
     * sets CURLOPT_FRESH_CONNECT: it opens a connection and looks the name up
     * on its own handle, as a delivery's first attempt does when no
     * connection is kept, and the rest go side by side. A delivery makes one
     * such attempt; when it opens no connection either (its lookup failed or
     * stalled), the rest go one after another on the kept connection.
     */
    private function drainMulti(HttpTransport $transport, int $deadline): void
    {
        $mh = curl_multi_init();
        // The connection pool keeps up to LOG_CONCURRENCY connections.
        // libcurl's default limit is four for each transfer still running,
        // so when the last attempt in flight ended, the pool closed the
        // connection of an earlier one, and the next attempts opened a ninth.
        curl_multi_setopt($mh, CURLMOPT_MAXCONNECTS, Constants::LOG_CONCURRENCY);
        $lookedUp = false;
        // Whether the next attempt alone opens a connection of its own, and
        // whether one has been made (see above).
        $fresh = false;
        $freshMade = false;
        // Whether an attempt ended at the halt: no attempt begins after it,
        // though one can end up to about 1 ms before the deadline.
        $halted = false;
        /** @var array<int, array{0: Exchange, 1: int, 2: string}> $flight by handle id: exchange, event key, request id */
        $flight = [];
        /** @var array<int, int> $waiting by event key: the hrtime(true) of its next attempt */
        $waiting = [];
        // The events queued when the delivery began, oldest first; then
        // those queued during it, above $last, the highest key taken.
        $keys = array_keys($this->items);
        $next = 0;
        $last = -1;
        try {
            while (true) {
                $now = hrtime(true);
                if ($now >= $deadline) {
                    break;
                }
                // As in deliver(): no attempt begins once the deadline has
                // come (a logger's line below can take the time).
                while (!$halted && count($flight) < Constants::LOG_CONCURRENCY && hrtime(true) < $deadline) {
                    $key = null;
                    foreach ($waiting as $k => $at) {
                        if ($at <= $now) {
                            $key = $k;
                            unset($waiting[$k]);
                            break;
                        }
                    }
                    if ($key === null && $next === count($keys)) {
                        $keys = $this->keysAfter($last);
                        $next = 0;
                    }
                    if ($key === null && $next < count($keys)) {
                        $key = $keys[$next++];
                        $last = $key;
                    }
                    if ($key === null) {
                        break;
                    }
                    $requestId = Uuid::v4();
                    // As in deliver().
                    if (isset($this->items[$key])) {
                        [$body, $made] = $this->items[$key];
                        $this->items[$key][1] = $made + 1;
                    } else {
                        continue;
                    }
                    if ($made > $this->maxRetries) {
                        // A flush cut its last attempt off.
                        unset($this->items[$key]);
                        $this->drop('retry_exhausted');
                        continue;
                    }
                    try {
                        $x = $transport->exchange($this->url, $body, new PostOptions($requestId, $this->timeoutMs, $deadline),
                            true);
                    } catch (\Throwable $e) {
                        $this->unexpected($key, $e);
                        continue;
                    }
                    if (!$lookedUp) {
                        $left = count($this->items);
                        if ($fresh) {
                            curl_setopt($x->handle, CURLOPT_FRESH_CONNECT, true);
                            $freshMade = true;
                        }
                        curl_exec($x->handle);
                        $errno = curl_errno($x->handle);
                        $connects = (int) curl_getinfo($x->handle, CURLINFO_NUM_CONNECTS);
                        $lookedUp = self::nameLookedUp($errno, (int) curl_getinfo($x->handle, CURLINFO_NAMELOOKUP_TIME_T),
                            $connects);
                        $halted = $this->land($x, $errno, $key, $requestId, $deadline, $waiting);
                        // An attempt that opened no connection reused a kept
                        // one, or found none and failed to open one (a fresh
                        // connection then changes nothing).
                        $fresh = !$freshMade && $connects === 0 && $left > Constants::LOG_CONCURRENCY;
                        // Release the attempt now: without CURLOPT_QUICK_EXIT
                        // (PHP 8.1 and 8.2) a lookup its timeout cut off is
                        // waited for (inside curl_exec with libcurl 8.14.1; a
                        // libcurl could leave it to the release), and the
                        // deadline is read after both, so no next attempt is
                        // built or sent past it.
                        unset($x);
                        continue 2;
                    }
                    curl_multi_add_handle($mh, $x->handle);
                    $flight[spl_object_id($x->handle)] = [$x, $key, $requestId];
                }
                if ($flight === []) {
                    if ($halted || $waiting === []) {
                        break;
                    }
                    $wake = min($waiting);
                    if ($wake >= $deadline) {
                        break;
                    }
                    usleep(max(0, intdiv($wake - hrtime(true), 1000)));
                    continue;
                }
                do {
                    $status = curl_multi_exec($mh, $running);
                } while ($status === CURLM_CALL_MULTI_PERFORM);
                while (($info = curl_multi_info_read($mh)) !== false) {
                    $h = $info['handle'];
                    $id = spl_object_id($h);
                    if (!isset($flight[$id])) {
                        continue;
                    }
                    [$x, $key, $requestId] = $flight[$id];
                    unset($flight[$id]);
                    curl_multi_remove_handle($mh, $h);
                    if ($this->land($x, (int) $info['result'], $key, $requestId, $deadline, $waiting)) {
                        // The others in flight go on until the deadline.
                        $halted = true;
                    }
                }
                if ($flight !== []) {
                    $now = hrtime(true);
                    $until = $waiting === [] ? $deadline : min($deadline, min($waiting));
                    $timeout = max(0.0, min(1.0, ($until - $now) / 1e9));
                    if (curl_multi_select($mh, $timeout) <= 0) {
                        // Nothing to wait on yet (a lookup in progress): a
                        // short sleep keeps the loop from spinning.
                        usleep(1000);
                    }
                }
            }
        } finally {
            // The attempts still in flight at the deadline.
            foreach ($flight as [$x, $key, $requestId]) {
                curl_multi_remove_handle($mh, $x->handle);
                $this->land($x, null, $key, $requestId, $deadline, $waiting);
            }
            unset($mh);
        }
    }

    /**
     * The end of one attempt of the event $key (alone or in the curl_multi
     * loop): its curl result $errno, or null for an attempt still in flight
     * in the loop at the deadline. An answer whose final status and headers
     * arrived has its outcome whatever cut its body off (any 2xx is sent);
     * an attempt the deadline cut off before any answer has none, and its
     * event stays queued with the attempt counted; a failed attempt with
     * attempts left joins $waiting for its backoff. True when the halt cut
     * the attempt off, its answer's body included: the deadline has come.
     *
     * @param array<int, int> $waiting
     */
    private function land(Exchange $x, ?int $errno, int $key, string $requestId, int $deadline, array &$waiting): bool
    {
        $resp = $x->answer($errno);
        $halted = $errno === null || $x->haltedBy($errno);
        if ($resp === null && $halted) {
            $waiting[$key] = $deadline;
            return true;
        }
        $wait = $this->settle($key, $resp, $requestId);
        if ($wait !== null) {
            $waiting[$key] = $errno === null ? $deadline : hrtime(true) + $wait;
        }
        return $halted;
    }

    /**
     * The attempt of the event $key got $resp (null: no answer): give the
     * backoff in nanoseconds before the event's next attempt, or null when
     * the event has its outcome (sent, rejected, or retry_exhausted when no
     * attempt is left). The outcome takes the event out of the queue before
     * a drop is counted, so a fatal error from here on (in the logger, say)
     * never sends it or counts it again.
     */
    private function settle(int $key, ?HttpResponse $resp, string $requestId): ?int
    {
        $made = $this->items[$key][1] ?? null;
        if ($made === null) {
            // Not queued: its outcome is not this delivery's to give.
            return null;
        }
        $exhausted = $made > $this->maxRetries;
        if ($exhausted || ($resp !== null && $resp->statusCode < 500)) {
            unset($this->items[$key]);
        }
        if (!$this->retryable($resp)) {
            return null;
        }
        if ($exhausted) {
            $this->drop('retry_exhausted');
            return null;
        }
        $this->log->debug('log attempt failed; retrying', ['server' => $this->origin, 'attempt' => $made,
            'request_id' => $requestId]);
        return self::backoffMs($this->retryBaseMs, $made - 1) * 1_000_000;
    }

    /**
     * Whether the event may be tried again after one attempt's outcome
     * ($resp null: no answer): a network error or a 5xx. A 3xx or a 4xx is
     * counted as rejected.
     */
    private function retryable(?HttpResponse $resp): bool
    {
        if ($resp === null) {
            return true;
        }
        $status = $resp->statusCode;
        if ($status >= 200 && $status < 300) {
            return false;
        }
        if ($status < 500) {
            $this->metrics->inc('log_dropped_total', ['reason' => 'rejected']);
            $se = Wire::serverError($resp);
            $attrs = ['server' => $this->origin, 'status' => $se->statusCode, 'code' => $se->errorCode,
                'error' => $se->getMessage()];
            if ($se->requestId !== null && $se->requestId !== '') {
                $attrs['request_id'] = $se->requestId;
            }
            $this->log->warning('log dropped: the server refused it', $attrs);
            return false;
        }
        return true;
    }

    /** base × 2^attempt in milliseconds, capped at Constants::MAX_BACKOFF_MS. */
    public static function backoffMs(int $baseMs, int $attempt): int
    {
        $ms = $baseMs * (2 ** min($attempt, 32));
        return (int) min($ms, Constants::MAX_BACKOFF_MS);
    }

    /**
     * An injected transport's unexpected failure of an attempt of the event
     * $key: counted, never retried, and the delivery goes on.
     */
    private function unexpected(int $key, \Throwable $e): void
    {
        unset($this->items[$key]);
        $this->metrics->inc('log_dropped_total', ['reason' => 'retry_exhausted']);
        $this->log->error('the log transport threw an unexpected error', ['server' => $this->origin,
            'error_type' => get_class($e)]);
    }
}
