using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;

namespace SignalGate.Oss.Internal;

/// <summary>
/// The bounded log queue and the one background thread that delivers it with
/// retries, started by the first event accepted. Each queued body was encoded
/// by <see cref="Client.Log"/> on the caller's thread and is sent unchanged on
/// every attempt.
/// </summary>
/// <remarks>
/// Every accepted event ends exactly once, by the time <see cref="StopAsync"/>
/// has ended: sent, or dropped and counted in
/// <c>log_dropped_total{reason=retry_exhausted|rejected|closed}</c>.
/// </remarks>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Reliability", "CA1001", Justification = "The halt's token source has no timer, so it holds nothing to release; the log thread may read its token until it ends.")]
internal sealed class LogQueue
{
    private readonly ITransport _transport;
    private readonly string _url;
    private readonly string _origin;
    private readonly Metrics _metrics;
    private readonly int _capacity;
    private readonly int _maxRetries;
    private readonly long _retryBaseMs;
    private readonly TimeSpan _timeout;
    private readonly Log _log;
    private int _queueFullWarned;

    private readonly object _lock = new();
    private readonly Queue<byte[]> _queue = new();
    /// <summary>Cancelled at the halt: it ends the attempt or the backoff in flight.</summary>
    private readonly CancellationTokenSource _halt = new();
    /// <summary>Completed when the thread has ended.</summary>
    private readonly TaskCompletionSource _done = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private bool _stopped;
    private bool _halted;
    /// <summary>
    /// Whether the thread holds an event that has not ended yet. Whoever
    /// claims it first ends it (<see cref="Claim"/>): the thread, with the
    /// delivery's outcome, or a close whose grace ran out first, as closed.
    /// </summary>
    private bool _inFlight;
    private Thread? _thread;
    private Task? _stop;

    internal LogQueue(ITransport transport, string url, string origin, Metrics metrics, int capacity, int maxRetries,
        long retryBaseMs, TimeSpan timeout, Log log)
    {
        _transport = transport;
        _url = url;
        _origin = origin;
        _metrics = metrics;
        _capacity = capacity;
        _maxRetries = maxRetries;
        _retryBaseMs = retryBaseMs;
        _timeout = timeout;
        _log = log;
    }

    /// <summary>The non-blocking enqueue behind <see cref="Client.Log"/>: a full queue or a stopped one drops at once.</summary>
    internal void Enqueue(byte[] body)
    {
        bool full;
        lock (_lock)
        {
            if (_stopped)
            {
                full = false;
                _metrics.Inc("log_dropped_total", "reason", "closed");
            }
            else if (_queue.Count >= _capacity)
            {
                full = true;
                _metrics.Inc("log_dropped_total", "reason", "queue_full");
            }
            else
            {
                if (_thread is null)
                {
                    // No caller's execution context (its AsyncLocals, its
                    // activity) reaches the log thread.
                    using (ExecutionContext.SuppressFlow())
                    {
                        Thread t = new(Run) { IsBackground = true, Name = Constants.LogThreadName };
                        t.Start();
                        _thread = t;
                    }
                }
                _queue.Enqueue(body);
                Monitor.PulseAll(_lock);
                return;
            }
        }
        if (full)
        {
            if (Interlocked.Exchange(ref _queueFullWarned, 1) == 0)
            {
                _log.Warn("log dropped: the queue is full (warned once; every drop is counted in log_dropped_total)",
                    ("server", _origin), ("capacity", _capacity));
            }
        }
        else
        {
            _log.Debug("log dropped", ("server", _origin), ("reason", "closed"));
        }
    }

    /// <summary>Counts a drop for <paramref name="reason"/> and logs it at DEBUG.</summary>
    internal void Drop(string reason)
    {
        _metrics.Inc("log_dropped_total", "reason", reason);
        _log.Debug("log dropped", ("server", _origin), ("reason", reason));
    }

    /// <summary>Claims the outcome of the event in flight: false when it has ended already (a close counted it closed).</summary>
    private bool Claim()
    {
        lock (_lock)
        {
            bool held = _inFlight;
            _inFlight = false;
            return held;
        }
    }

    /// <summary>Counts the event in flight dropped for <paramref name="reason"/>, unless it has ended already.</summary>
    private void End(string reason)
    {
        if (Claim())
        {
            Drop(reason);
        }
    }

    private void Run()
    {
        try
        {
            while (true)
            {
                byte[] body;
                lock (_lock)
                {
                    while (_queue.Count == 0 && !_stopped && !_halted)
                    {
                        _ = Monitor.Wait(_lock);
                    }
                    if (_halted || _queue.Count == 0)
                    {
                        return; // halted (StopAsync counts every event left), or stopped with nothing left
                    }
                    body = _queue.Dequeue();
                    _inFlight = true;
                }
                DeliverSafe(body);
                lock (_lock)
                {
                    _inFlight = false;
                }
            }
        }
        finally
        {
            _ = _done.TrySetResult();
        }
    }

    /// <summary>
    /// Keeps one failing event from taking the thread down: a failure that no
    /// transport should give (only an injected one can) is dropped as
    /// retry_exhausted, not retried, and logged at ERROR.
    /// </summary>
    private void DeliverSafe(byte[] body)
    {
        try
        {
            Deliver(body);
        }
#pragma warning disable CA1031 // One event's failure must never end the log thread.
        catch (Exception e)
#pragma warning restore CA1031
        {
            Unexpected(e);
        }
    }

    private void Unexpected(Exception? e)
    {
        if (Claim())
        {
            _metrics.Inc("log_dropped_total", "reason", "retry_exhausted");
        }
        _log.Error("the log transport failed unexpectedly", ("server", _origin), ("error", e?.GetType().FullName));
    }

    private bool IsHalted()
    {
        lock (_lock)
        {
            return _halted;
        }
    }

    /// <summary>
    /// The attempts for one event: up to maxRetries + 1, each with a fresh
    /// X-Request-Id and its own deadline, with an exponential backoff between
    /// them. Only network errors and 5xx answers are retried; a 3xx or 4xx is
    /// dropped at once as rejected, with a WARN.
    /// </summary>
    private void Deliver(byte[] body)
    {
        for (int attempt = 0; ; attempt++)
        {
            if (IsHalted())
            {
                End("closed");
                return;
            }
            string requestId = Guid.NewGuid().ToString();
            HttpResponse? resp = null;
            bool failed = false;
            using (CancellationTokenSource cut = CancellationTokenSource.CreateLinkedTokenSource(_halt.Token))
            {
                Task<HttpResponse> task;
                try
                {
                    task = _transport.PostAsync(_url, body, new PostOptions(requestId, _timeout), cut.Token);
                }
                catch (Exception e) when (e is CheckTimeoutException or NetworkException or OperationCanceledException)
                {
                    task = Task.FromException<HttpResponse>(e);
                }
                bool ended = WaitFor(task, Backstopped(_timeout));
                if (!ended)
                {
                    // A transport that does not end the attempt at its
                    // deadline (only an injected one can fail to).
                    cut.Cancel();
                    Observe(task);
                    failed = true;
                }
                else if (task.IsCompletedSuccessfully)
                {
                    resp = task.Result;
                }
                else
                {
                    Exception? e = task.Exception?.InnerException;
                    if (task.IsCanceled || e is OperationCanceledException || e is CheckTimeoutException or NetworkException)
                    {
                        if (IsHalted())
                        {
                            End("closed");
                            return;
                        }
                        if (task.IsCanceled || e is OperationCanceledException)
                        {
                            Unexpected(e ?? new OperationCanceledException());
                            return;
                        }
                        failed = true;
                    }
                    else
                    {
                        Unexpected(e);
                        return;
                    }
                }
            }
            if (resp is not null)
            {
                int status = resp.StatusCode;
                if (status / 100 == 2)
                {
                    // Sent: claiming it ends it, so a close no longer
                    // counts it closed.
                    _ = Claim();
                    return;
                }
                if (status < 500)
                {
                    if (Claim())
                    {
                        _metrics.Inc("log_dropped_total", "reason", "rejected");
                        ServerException se = Wire.ServerError(resp);
                        _log.Warn("log dropped: the server refused it", ("server", _origin), ("status", status), ("code", se.Code),
                            ("error", se.Message), ("request_id", se.RequestId));
                    }
                    return;
                }
            }
            else if (failed && IsHalted())
            {
                End("closed");
                return;
            }
            if (attempt >= _maxRetries)
            {
                End("retry_exhausted");
                return;
            }
            _log.Debug("log attempt failed; retrying", ("server", _origin), ("attempt", attempt + 1), ("request_id", requestId));
            if (!Backoff(BackoffMs(_retryBaseMs, attempt)))
            {
                End("closed");
                return;
            }
        }
    }

    /// <summary>An attempt's timeout plus <see cref="Constants.BackstopMs"/>, at most <see cref="int.MaxValue"/> ms (what a wait takes).</summary>
    internal static TimeSpan Backstopped(TimeSpan timeout) =>
        TimeSpan.FromMilliseconds(Math.Min(timeout.TotalMilliseconds + Constants.BackstopMs, int.MaxValue));

    /// <summary>Waits for <paramref name="task"/> up to <paramref name="timeout"/>; whether it ended.</summary>
    private static bool WaitFor(Task task, TimeSpan timeout)
    {
        try
        {
            return task.Wait(timeout);
        }
        catch (AggregateException)
        {
            return true;
        }
    }

    /// <summary>Observes an abandoned attempt's failure, so it is no unobserved task exception.</summary>
    private static void Observe(Task task) =>
        _ = task.ContinueWith(static t => _ = t.Exception, CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);

    /// <summary><c>base × 2^attempt</c>, capped at <see cref="Constants.MaxBackoffMs"/>.</summary>
    internal static long BackoffMs(long baseMs, int attempt)
    {
        long d = baseMs;
        for (int i = 0; i < attempt && d < Constants.MaxBackoffMs; i++)
        {
            d *= 2;
        }
        return Math.Min(d, Constants.MaxBackoffMs);
    }

    /// <summary>Waits <paramref name="ms"/> unless halted first; false when the halt came.</summary>
    private bool Backoff(long ms)
    {
        long end = Stopwatch.GetTimestamp() + (ms * Stopwatch.Frequency / 1000);
        lock (_lock)
        {
            while (!_halted)
            {
                long left = (end - Stopwatch.GetTimestamp()) * 1000 / Stopwatch.Frequency;
                if (left <= 0)
                {
                    break;
                }
                _ = Monitor.Wait(_lock, (int)Math.Min(left, int.MaxValue));
            }
            return !_halted;
        }
    }

    /// <summary>
    /// The idempotent shutdown behind a close: no new event is accepted; the
    /// thread keeps delivering (retries and backoff included) until the queue
    /// is empty or <paramref name="deadline"/> has passed; then the attempt or
    /// backoff in flight is halted and every event left is counted as closed.
    /// It ends within the deadline plus <see cref="Constants.CloseGraceMs"/>.
    /// Cancelling <paramref name="cancellationToken"/> ends the drain at
    /// once, as the deadline would (the grace then runs without the token).
    /// Every call returns the first call's task.
    /// </summary>
    internal Task StopAsync(TimeSpan deadline, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            if (_stop is not null)
            {
                return _stop;
            }
            _stopped = true;
            Monitor.PulseAll(_lock);
            _stop = _thread is null ? Task.CompletedTask : StopCoreAsync(deadline, cancellationToken);
            return _stop;
        }
    }

    private async Task StopCoreAsync(TimeSpan deadline, CancellationToken cancellationToken)
    {
        if (await Ended(deadline, cancellationToken).ConfigureAwait(false))
        {
            return;
        }
        int left;
        lock (_lock)
        {
            _halted = true;
            left = _queue.Count;
            _queue.Clear();
            if (left > 0)
            {
                _metrics.Inc("log_dropped_total", "reason", "closed", left);
            }
            Monitor.PulseAll(_lock);
        }
        _halt.Cancel();
        for (int i = 0; i < left; i++)
        {
            _log.Debug("log dropped", ("server", _origin), ("reason", "closed"));
        }
        if (!await Ended(TimeSpan.FromMilliseconds(Constants.CloseGraceMs), CancellationToken.None).ConfigureAwait(false) && Claim())
        {
            // The thread still holds an event whose cancelled attempt has
            // not ended (a real one can take longer than the grace to abort
            // its connection): it is counted closed now, before the close
            // returns, and the thread counts nothing for it when it ends,
            // whatever the attempt's outcome.
            Drop("closed");
        }
    }

    /// <summary>
    /// Whether the thread ends within <paramref name="wait"/>, before
    /// <paramref name="cancellationToken"/> is cancelled.
    /// </summary>
    private async Task<bool> Ended(TimeSpan wait, CancellationToken cancellationToken)
    {
        try
        {
            await _done.Task.WaitAsync(wait, cancellationToken).ConfigureAwait(false);
            return true;
        }
        catch (TimeoutException)
        {
            return false;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return false;
        }
    }
}
