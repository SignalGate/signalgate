<?php

declare(strict_types=1);

namespace SignalGate\Oss;

use SignalGate\Oss\Internal\BaseUrl;
use SignalGate\Oss\Internal\Log;
use SignalGate\Oss\Internal\LogQueue;
use SignalGate\Oss\Internal\OnceSet;
use SignalGate\Oss\Internal\Shutdown;
use SignalGate\Oss\Internal\Uuid;
use SignalGate\Oss\Internal\Wire;

/**
 * Client for one SignalGate Open Source server: check() before the action
 * you gate, log() after it. The README's Configuration section gives the
 * rules for the base URL, the API key and the options; one that breaks them
 * throws a {@see ConfigException}, whose message never repeats the URL or
 * the key.
 *
 * PHP runs no background work, so log() only queues, and the queue is
 * delivered by close() or flush(), by the client's destructor or, when the
 * script ends first, by a shutdown function, which also delivers after a
 * fatal error or an exit() inside flush() or close(): an event leaves the
 * queue only at its outcome. The README's "How PHP delivers the log" gives
 * php-fpm's fastcgi_finish_request() and the limits.
 */
final class Client
{
    private const MAX_MS = 2147483647;

    private readonly string $checkUrl;
    private readonly string $origin;
    private readonly int $checkTimeoutMs;
    private readonly int $logTimeoutMs;
    private readonly bool $failOpen;
    private readonly Transport $transport;
    private readonly bool $ownsTransport;
    private readonly Log $log;
    private readonly Metrics $metrics;
    private readonly LogQueue $queue;
    private OnceSet $envelopeWarned;
    private OnceSet $actionWarned;
    private bool $replacedWarned = false;
    private bool $closed = false;
    /** Whether close() has delivered the queue: a close a fatal error cut off is finished by the next one. */
    private bool $closeDone = false;
    private bool $registered = false;
    private int $pid;

    /**
     * @param mixed $baseUrl          string: the server's base URL
     * @param mixed $apiKey           string: an API key of the server (sgk_…)
     * @param mixed $checkTimeoutMs   int: the deadline of one check, the answer's body included
     * @param mixed $logTimeoutMs     int: the deadline of each log attempt
     * @param mixed $logQueueCapacity int: the most events queued; past it a new event is dropped
     * @param mixed $logMaxRetries    int: the retries after a log's first attempt
     * @param mixed $logRetryBaseMs   int: the backoff's base (base × 2^n, capped at 60 s)
     * @param mixed $failOpen         bool: whether check() turns an outage into an allow
     * @param mixed $transport        ?Transport: an HTTP seam of your own (it sets its own headers)
     * @param mixed $logger           Logger|\Psr\Log\LoggerInterface|null: default an {@see ErrorLogLogger}
     *
     * @throws ConfigException
     */
    public function __construct(
        #[\SensitiveParameter] mixed $baseUrl,
        #[\SensitiveParameter] mixed $apiKey,
        mixed $checkTimeoutMs = Constants::DEFAULT_CHECK_TIMEOUT_MS,
        mixed $logTimeoutMs = Constants::DEFAULT_LOG_TIMEOUT_MS,
        mixed $logQueueCapacity = Constants::DEFAULT_LOG_QUEUE_CAPACITY,
        mixed $logMaxRetries = Constants::DEFAULT_LOG_MAX_RETRIES,
        mixed $logRetryBaseMs = Constants::DEFAULT_LOG_RETRY_BASE_MS,
        mixed $failOpen = Constants::DEFAULT_FAIL_OPEN,
        mixed $transport = null,
        mixed $logger = null,
    ) {
        $endpoints = BaseUrl::parse($baseUrl);
        if (!is_string($apiKey) || $apiKey === '') {
            throw new ConfigException('apiKey must be a non-empty string');
        }
        if (preg_match('/^[\x21-\x7e]+\z/', $apiKey) !== 1) {
            throw new ConfigException('apiKey must be visible ASCII, with no space or control character');
        }
        $this->checkTimeoutMs = self::intOption('checkTimeoutMs', $checkTimeoutMs, 1, self::MAX_MS);
        $this->logTimeoutMs = self::intOption('logTimeoutMs', $logTimeoutMs, 1, self::MAX_MS);
        $capacity = self::intOption('logQueueCapacity', $logQueueCapacity, 1, PHP_INT_MAX);
        $retries = self::intOption('logMaxRetries', $logMaxRetries, 0, PHP_INT_MAX - 1);
        $retryBase = self::intOption('logRetryBaseMs', $logRetryBaseMs, 0, self::MAX_MS);
        if (!is_bool($failOpen)) {
            throw new ConfigException('failOpen must be a bool, got ' . get_debug_type($failOpen));
        }
        if ($transport !== null && !$transport instanceof Transport) {
            throw new ConfigException('transport must be a SignalGate\Oss\Transport, got ' . get_debug_type($transport));
        }
        if ($logger === null) {
            $logger = new ErrorLogLogger();
        } elseif (!$logger instanceof Logger && !self::isPsrLogger($logger)) {
            throw new ConfigException('logger must be a SignalGate\Oss\Logger or a Psr\Log\LoggerInterface, got '
                . get_debug_type($logger));
        }
        /** @var object $logger */
        $this->checkUrl = $endpoints->check;
        $this->origin = $endpoints->origin;
        $this->failOpen = $failOpen;
        $this->log = new Log($logger);
        $this->metrics = new Metrics();
        $this->transport = $transport ?? new HttpTransport($apiKey, Constants::userAgent());
        $this->ownsTransport = $transport === null;
        $this->envelopeWarned = new OnceSet();
        $this->actionWarned = new OnceSet();
        $this->queue = new LogQueue($this->transport, $this->metrics, $this->log, $endpoints->log, $endpoints->origin,
            $capacity, $retries, $retryBase, $this->logTimeoutMs);
        $this->pid = (int) getmypid();
        $this->log->info('client ready', ['server' => $endpoints->origin, 'version' => Constants::SDK_VERSION]);
    }

    /** The client's counters, read with get(), snapshot() and snapshotFlat(). */
    public function metrics(): Metrics
    {
        $this->afterFork();
        return $this->metrics;
    }

    /**
     * The synchronous gate: call it before the action you are gating and act
     * on the verdict (only isBlock() blocks).
     *
     * One attempt, never retried, within checkTimeoutMs (the deadline covers
     * connecting, waiting and reading the answer). With fail-open on (the
     * default), a timeout, no connection, a 5xx or a malformed 2xx returns an
     * allow with failedOpen true, so an outage cannot block your traffic. A
     * 3xx (never followed) or a 4xx throws a {@see ServerException}: the
     * request is wrong (a bad API key, a base URL that is not this server, a
     * bad event), and the error says so; do not treat it as an allow. An
     * event that cannot be sent throws a {@see ConfigException} without a
     * request. An envelope longer than the server accepts (48 KiB as the
     * body carries it) is replaced by a fixed oversized one, so the server
     * still answers a verdict, with an envelope_error.
     *
     * check() never logs on your behalf: call log() once the action has
     * completed.
     *
     * @param mixed $event an {@see Event}
     *
     * @throws ConfigException|ServerException|CheckTimeoutException|NetworkException
     */
    public function check(mixed $event): CheckResult
    {
        $this->afterFork();
        if ($this->closed) {
            throw new ConfigException('client is closed');
        }
        $body = $this->encode($event);
        try {
            $resp = $this->transport->post($this->checkUrl, $body, new PostOptions(Uuid::v4(), $this->checkTimeoutMs));
        } catch (CheckTimeoutException $e) {
            return $this->failedOpen('TimeoutError', $e, null);
        } catch (NetworkException $e) {
            return $this->failedOpen('NetworkError', $e, null);
        } catch (\Throwable $e) {
            // Only an injected transport throws anything else.
            $this->log->error('the check transport threw an unexpected error', ['server' => $this->origin,
                'error_type' => get_class($e)]);
            return $this->failedOpen('NetworkError', new NetworkException('network error calling ' . $this->origin
                . ': the transport threw an unexpected ' . get_class($e), 0, $e), null);
        }
        return $this->verdict($resp);
    }

    /**
     * Fire-and-forget telemetry: call it after the action completes.
     *
     * It encodes the event at once, queues it and returns; it never blocks
     * and never throws. The queue is delivered by close(), flush(), the
     * client's destructor or the shutdown function, to which the client's
     * first queued event adds the client. Drops are counted in metrics()
     * (log_dropped_total{reason}: queue_full, closed, retry_exhausted,
     * rejected, invalid_event); a refused or unencodable event is also
     * logged at WARNING.
     *
     * @param mixed $event an {@see Event}
     */
    public function log(mixed $event): void
    {
        try {
            $this->afterFork();
            if ($this->closed) {
                $this->queue->drop('closed');
                return;
            }
            try {
                $body = $this->encode($event);
            } catch (ConfigException $e) {
                $this->metrics->inc('log_dropped_total', ['reason' => 'invalid_event']);
                $this->log->warning('log dropped: the event cannot be sent', ['server' => $this->origin,
                    'error' => $e->getMessage()]);
                return;
            }
            if ($this->queue->enqueue($body) && !$this->registered) {
                $this->registered = true;
                Shutdown::add($this, $this->queue);
            }
        } catch (\Throwable $e) {
            // log() never throws: this takes, say, a signal handler's close() that fails while PHP loads a class.
            $this->metrics->inc('log_dropped_total', ['reason' => 'invalid_event']);
            $this->log->warning('log dropped: the event cannot be sent', ['server' => $this->origin,
                'error_type' => get_class($e)]);
        }
    }

    /**
     * Deliver the queued events now, retries included, until the queue is
     * empty or $timeoutS has passed (default: five times logTimeoutMs), those
     * logged during the delivery included; the client stays open, and an
     * event not delivered by then stays queued. An attempt the deadline cuts
     * off ends at about the deadline, and none begins after it.
     * For a long-running process (a queue worker, a CLI loop, an application
     * server that keeps PHP running between requests), call it after each
     * unit of work. Called during a delivery of this client (by its logger,
     * or by a signal handler under pcntl_async_signals), it does nothing. It
     * throws nothing of its own; an exception your code throws during the
     * delivery (a signal handler, a destructor) passes through, and the
     * client keeps working.
     *
     * @param mixed $timeoutS float|int seconds, or null for the default
     */
    public function flush(mixed $timeoutS = null): void
    {
        $this->afterFork();
        if ($this->closed) {
            return;
        }
        $this->queue->drain($this->deadline($timeoutS), false);
        if ($this->closed) {
            // A close() called during this delivery left the queue to it,
            // which ended as that close: the close is finished now.
            $this->close();
        }
    }

    /**
     * Shut the client down.
     *
     * log() stops accepting events; the queued ones are delivered (retries
     * included) until the queue is empty or $timeoutS has passed (default:
     * five times logTimeoutMs); then the attempt or backoff in flight is cut
     * off and every event left is counted as log_dropped_total{reason=
     * "closed"} (an attempt the deadline cuts off ends at about the
     * deadline, and none begins after it). It returns within the timeout
     * plus a few milliseconds (on PHP 8.1 and 8.2, which cannot set
     * CURLOPT_QUICK_EXIT, a name lookup that the system resolver does not
     * answer holds it until the system gives up on the name).
     * Idempotent (a close() that a fatal error cut off is finished by the
     * next, the shutdown function's); it closes the transport only if the
     * client owns it (an injected transport is left open). Called during a
     * delivery of this client (by its logger, or by a signal handler under
     * pcntl_async_signals, such as a worker's SIGTERM handler), it returns at
     * once: that delivery goes on until its own deadline and ends as this
     * close, counting what it has not delivered as closed, and the client is
     * closed when it returns. After close(), check() throws a
     * {@see ConfigException}. It throws nothing of its own; an exception
     * your code throws during the delivery (a signal handler, a destructor)
     * passes through, and the client keeps working: the next close(), or the
     * shutdown function's, finishes the close.
     *
     * @param mixed $timeoutS float|int seconds, or null for the default
     */
    public function close(mixed $timeoutS = null): void
    {
        $this->afterFork();
        if ($this->closeDone) {
            return;
        }
        $this->closed = true;
        if (!$this->queue->drain($this->deadline($timeoutS), true)) {
            // Called during a delivery of this client: that delivery ends as
            // this close, and the close is finished when it returns.
            return;
        }
        if ($this->ownsTransport) {
            $this->transport->close();
        }
        $this->closeDone = true;
        // Only now: the shutdown function finishes a close that a fatal error
        // cut off.
        if ($this->registered) {
            Shutdown::remove($this);
        }
    }

    /**
     * A client that goes out of scope still delivers its queue (within its
     * close deadline), one in a reference cycle (with its logger or its
     * transport, say) when PHP's cycle collector frees it.
     */
    public function __destruct()
    {
        if (!$this->closeDone && $this->pid === (int) getmypid()) {
            $this->close();
        }
    }

    /** @return array<string, mixed> */
    public function __debugInfo(): array
    {
        return ['server' => $this->origin, 'closed' => $this->closed, 'queued' => $this->queue->count(),
            'apiKey' => '[redacted]'];
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new \LogicException('a Client cannot be serialised: it holds the API key and a live queue');
    }

    /** @param array<mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \LogicException('a Client cannot be unserialised');
    }

    public function __toString(): string
    {
        return 'SignalGate\Oss\Client(' . $this->origin . ')';
    }

    private function __clone()
    {
    }

    /** The body of $event (a ConfigException when it cannot be sent), warning once when its envelope was replaced. */
    private function encode(mixed $event): string
    {
        [$body, $replaced] = Wire::encode($event, new \DateTimeImmutable('now', new \DateTimeZone('UTC')));
        if ($replaced && !$this->replacedWarned) {
            $this->replacedWarned = true;
            $this->log->warning('an envelope longer than the server accepts was replaced by a fixed oversized one, '
                . 'which the server answers as an invalid envelope (warned once)', ['server' => $this->origin,
                'max_bytes' => Constants::MAX_ENVELOPE_BYTES]);
        }
        return $body;
    }

    private function verdict(HttpResponse $resp): CheckResult
    {
        $answerId = $resp->header('X-Request-Id');
        $status = $resp->statusCode;
        if ($status >= 500) {
            return $this->failedOpen('ServerError', Wire::serverError($resp), $answerId);
        }
        if ($status >= 300) {
            // A 3xx (never followed) or a 4xx.
            throw Wire::serverError($resp);
        }
        if ($resp->bodyError !== null) {
            $type = $resp->bodyError instanceof CheckTimeoutException ? 'TimeoutError' : 'NetworkError';
            return $this->failedOpen($type, $resp->bodyError, $answerId);
        }
        $result = Wire::parseVerdict($resp);
        if ($result === null) {
            return $this->failedOpen('MalformedResponse', new MalformedResponseException($status, 'MALFORMED_RESPONSE',
                'the answer has no string action and check_id, or is longer than 64 KiB', $answerId), $answerId);
        }
        $code = $result->envelopeError;
        if ($code !== null && $this->envelopeWarned->first($code)) {
            $this->log->warning("check answered with an envelope_error; the verdict is the tenant's "
                . 'invalid_envelope_action or a stricter one from a rule on request fields '
                . '(warned once per code)', ['server' => $this->origin,
                'envelope_error' => $code, 'request_id' => $answerId]);
        }
        $known = [Constants::ACTION_ALLOW, Constants::ACTION_DRY_RUN_BLOCK, Constants::ACTION_BLOCK];
        if (!in_array($result->action, $known, true) && $this->actionWarned->first($result->action)) {
            $this->log->warning('check answered with an unknown action; it is passed through and does not block '
                . '(warned once per action)', ['server' => $this->origin, 'action' => $result->action,
                'request_id' => $answerId]);
        }
        return $result;
    }

    /** With fail-open off, throw $e; else count the failed-open allow and make it up, keeping the answer's request id. */
    private function failedOpen(string $type, ClientException $e, ?string $answerId): CheckResult
    {
        if (!$this->failOpen) {
            throw $e;
        }
        $this->metrics->inc('check_failed_open_total');
        $this->log->debug('check failed open', ['server' => $this->origin, 'error_type' => $type,
            'error' => $e->getMessage()]);
        return new CheckResult(null, Constants::ACTION_ALLOW, null, null, $answerId, true);
    }

    /** close()'s and flush()'s timeout when none is given: five log timeouts, in milliseconds. */
    private function defaultTimeoutMs(): int
    {
        return min(5 * $this->logTimeoutMs, self::MAX_MS);
    }

    /** close()'s or flush()'s deadline as an hrtime(true) value. */
    private function deadline(mixed $timeoutS): int
    {
        $ms = $this->defaultTimeoutMs();
        if ((is_int($timeoutS) || is_float($timeoutS)) && is_finite((float) $timeoutS) && $timeoutS > 0) {
            $ms = (int) ceil(min((float) $timeoutS * 1000, (float) self::MAX_MS));
        }
        return hrtime(true) + $ms * 1_000_000;
    }

    /**
     * In a child of pcntl_fork (PHP has no fork hook, so every call checks):
     * the child's client is a client of its own, with an empty queue, zeroed
     * counters and the once-only warnings not yet given. A client closed
     * before the fork stays closed.
     */
    private function afterFork(): void
    {
        $pid = (int) getmypid();
        if ($pid === $this->pid) {
            return;
        }
        $this->pid = $pid;
        $this->queue->resetAfterFork();
        $this->metrics->reset();
        $this->envelopeWarned = new OnceSet();
        $this->actionWarned = new OnceSet();
        $this->replacedWarned = false;
        $this->registered = false;
    }

    private static function intOption(string $name, mixed $value, int $min, int $max): int
    {
        if (!is_int($value)) {
            throw new ConfigException($name . ' must be an int, got ' . get_debug_type($value));
        }
        if ($value < $min) {
            throw new ConfigException($name . ' must be at least ' . $min . ', got ' . $value);
        }
        if ($value > $max) {
            throw new ConfigException($name . ' must be at most ' . $max . ', got ' . $value);
        }
        return $value;
    }

    private static function isPsrLogger(mixed $logger): bool
    {
        $psr = 'Psr\Log\LoggerInterface';
        return interface_exists($psr) && $logger instanceof $psr;
    }
}
