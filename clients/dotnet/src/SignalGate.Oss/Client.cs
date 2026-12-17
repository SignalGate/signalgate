using System;
using System.Threading;
using System.Threading.Tasks;
using SignalGate.Oss.Internal;

namespace SignalGate.Oss;

/// <summary>
/// The .NET client of a SignalGate Open Source server. It forwards the
/// browser collector's envelope from your backend to the server you run, on
/// the data plane's two calls: <c>POST /v1/check</c> and <c>POST /v1/log</c>.
/// </summary>
/// <remarks>
/// <para>There are two calls, made at two points in your funnel.
/// <see cref="CheckAsync"/> returns a verdict you can gate on, so you await it
/// before the action you are protecting. <see cref="Log"/> is fire-and-forget
/// telemetry, so you call it after the action completes.</para>
/// <para>The base URL is required: the client has no default host and reads
/// no SignalGate environment variable, so it only ever calls the server you
/// name. It follows no redirect, so the API key never reaches another
/// host.</para>
/// <para>By default the client fails open: if a check times out, cannot
/// reach the server, gets a 5xx or a malformed answer, the check returns an
/// allow with <see cref="CheckResult.FailedOpen"/> set, so an outage cannot
/// block your traffic.</para>
/// <para>A client is thread-safe: build one, share it (a singleton), and
/// close it at shutdown (<see cref="CloseAsync"/>, or dispose it) to drain the
/// queued log events; no exit hook does it for you. It performs no
/// cryptography and has no dependency beyond the .NET runtime.</para>
/// </remarks>
public sealed class Client : IDisposable, IAsyncDisposable
{
    private readonly string _checkUrl;
    private readonly string _origin;
    private readonly TimeSpan _checkTimeout;
    private readonly int _logTimeoutMs;
    private readonly bool _failOpen;
    private readonly Log _log;
    private readonly Metrics _metrics = new();
    private readonly ITransport _transport;
    private readonly bool _ownsTransport;
    private readonly LogQueue _queue;
    private readonly Log.OnceSet _envelopeWarned = new();
    private readonly Log.OnceSet _actionWarned = new();
    private readonly object _closeLock = new();
    private int _replaceWarned;
    private volatile bool _closed;
    private Task? _closing;

    /// <summary>A client with the default options for the SignalGate Open Source server at <paramref name="baseUrl"/>.</summary>
    /// <param name="baseUrl">The server's base URL, for example <c>http://localhost:8080</c>.</param>
    /// <param name="apiKey">An API key the server issued.</param>
    /// <exception cref="ConfigException">For an invalid base URL or key.</exception>
    public Client(string baseUrl, string apiKey)
        : this(baseUrl, apiKey, null)
    {
    }

    /// <summary>A client for the SignalGate Open Source server at <paramref name="baseUrl"/>.</summary>
    /// <param name="baseUrl">
    /// An absolute http or https URL without user info, query or fragment (a
    /// path prefix is kept); an <c>@</c> anywhere is refused, so write an
    /// <c>@</c> of a path as <c>%40</c>. The client calls only
    /// <c>baseUrl + "/v1/check"</c> and <c>baseUrl + "/v1/log"</c>.
    /// </param>
    /// <param name="apiKey">An API key the server issued, sent as <c>Authorization: Bearer</c>; non-empty visible ASCII.</param>
    /// <param name="options">The options; null for the defaults.</param>
    /// <exception cref="ConfigException">
    /// For an invalid base URL, key or option; the message never repeats the
    /// base URL or the key.
    /// </exception>
    /// <remarks>The client logs the server's <c>scheme://host:port</c> once at INFO.</remarks>
    public Client(string baseUrl, string apiKey, ClientOptions? options)
    {
        ClientOptions o = options ?? new ClientOptions();
        BaseUrl ep = BaseUrl.Parse(baseUrl);
        CheckApiKey(apiKey);
        AtLeast("check_timeout_ms", o.CheckTimeoutMs, 1);
        AtLeast("log_timeout_ms", o.LogTimeoutMs, 1);
        AtLeast("log_queue_capacity", o.LogQueueCapacity, 1);
        AtLeast("log_max_retries", o.LogMaxRetries, 0);
        AtLeast("log_retry_base_ms", o.LogRetryBaseMs, 0);
        _checkUrl = ep.Check;
        _origin = ep.Origin;
        _checkTimeout = TimeSpan.FromMilliseconds(o.CheckTimeoutMs);
        _logTimeoutMs = o.LogTimeoutMs;
        _failOpen = o.FailOpen;
        _log = new Log(o.Logger ?? new ConsoleLogger());
        if (o.Transport is not null)
        {
            _transport = o.Transport;
            _ownsTransport = false;
        }
        else
        {
            _transport = new HttpTransport(apiKey, Constants.UserAgent(), Math.Max(o.CheckTimeoutMs, o.LogTimeoutMs));
            _ownsTransport = true;
        }
        _queue = new LogQueue(_transport, ep.Log, ep.Origin, _metrics, o.LogQueueCapacity, o.LogMaxRetries, o.LogRetryBaseMs,
            TimeSpan.FromMilliseconds(o.LogTimeoutMs), _log);
        _log.Info("client ready", ("server", _origin), ("version", Constants.SdkVersion));
    }

    internal static void CheckApiKey(string? apiKey)
    {
        if (string.IsNullOrEmpty(apiKey))
        {
            throw new ConfigException("api_key must be a non-empty string");
        }
        foreach (char c in apiKey)
        {
            if (c is <= ' ' or > '~')
            {
                throw new ConfigException("api_key must be visible ASCII, with no space or control character");
            }
        }
    }

    private static void AtLeast(string name, int value, int min)
    {
        if (value < min)
        {
            throw new ConfigException(name + " must be at least " + min + ", got " + value);
        }
    }

    /// <summary>
    /// The gate: await it before the action you are gating and act on the
    /// verdict (only <see cref="CheckResult.IsBlock"/> blocks). It makes at most
    /// one attempt, never retried, within the check timeout, which runs from the
    /// call (encoding the event and reading the answer included). The event
    /// is encoded before the call returns its task, so its custom object may
    /// be changed at once.
    /// </summary>
    /// <param name="ev">The event.</param>
    /// <param name="cancellationToken">
    /// Your own end of the wait (a request that was aborted, a shutdown): its
    /// cancellation ends the attempt and throws an
    /// <see cref="OperationCanceledException"/>, never a failed-open allow
    /// (the caller stopped waiting; the server did not fail).
    /// </param>
    /// <returns>The verdict.</returns>
    /// <remarks>
    /// With fail-open on (the default), a timeout, no connection, a 5xx or a
    /// malformed 2xx returns an allow with <see cref="CheckResult.FailedOpen"/>
    /// set, so an outage cannot block your traffic. A 3xx (never followed) or a
    /// 4xx throws a <see cref="ServerException"/>: the request is wrong (a bad
    /// API key, a base URL that is not this server, a bad event); do not treat
    /// it as an allow. An event that cannot be sent throws a
    /// <see cref="ConfigException"/> without a request.
    /// </remarks>
    /// <exception cref="ConfigException">For an event that cannot be sent, or a closed client.</exception>
    /// <exception cref="ServerException">For a 3xx or 4xx answer (and, with fail-open off, a 5xx or a malformed answer).</exception>
    /// <exception cref="CheckTimeoutException">With fail-open off, when the deadline passed.</exception>
    /// <exception cref="NetworkException">With fail-open off, when no answer came.</exception>
    /// <exception cref="OperationCanceledException">When <paramref name="cancellationToken"/> was cancelled.</exception>
    public Task<CheckResult> CheckAsync(Event ev, CancellationToken cancellationToken = default)
    {
        long deadline = Dialer.DeadlineAfter(_checkTimeout);
        if (_closed)
        {
            return Task.FromException<CheckResult>(new ConfigException("client is closed"));
        }
        Wire.Encoded encoded;
        try
        {
            encoded = Wire.Encode(ev, DateTimeOffset.UtcNow);
        }
        catch (ConfigException e)
        {
            return Task.FromException<CheckResult>(e);
        }
        WarnReplaced(encoded.EnvelopeReplaced);
        return SendAsync(encoded.Body, deadline, cancellationToken);
    }

    private async Task<CheckResult> SendAsync(byte[] body, long deadline, CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            throw CallerCancelled(cancellationToken);
        }
        using CancellationTokenSource attempt = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        CancellationToken token = attempt.Token;
        // On a pool thread, so the backstop's wait starts at once: whatever
        // the transport does before it returns its task (the runtime's proxy
        // lookup, which it makes synchronously and with no token, on every
        // request) runs there, not on the caller's thread. An exception the
        // transport throws becomes the task's.
        Task<HttpResponse> task = Task.Run(() => Attempt(body, deadline, token), CancellationToken.None);
        HttpResponse resp;
        try
        {
            resp = await task.WaitAsync(LogQueue.Backstopped(Dialer.Remaining(deadline)), cancellationToken).ConfigureAwait(false);
        }
        catch (TimeoutException) when (!task.IsCompleted)
        {
            attempt.Cancel();
            Observe(task);
            return FailOpenOn("TimeoutError", new CheckTimeoutException("timed out calling " + _origin
                + ": the transport did not end the attempt at its deadline"), null);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            attempt.Cancel();
            Observe(task);
            throw CallerCancelled(cancellationToken);
        }
        catch (ClientException e) when (e is CheckTimeoutException or NetworkException)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                throw CallerCancelled(cancellationToken);
            }
            return FailOpenOn(e.ErrorType, e, null);
        }
#pragma warning disable CA1031 // An injected transport's unexpected failure fails open as a network error.
        catch (Exception e)
#pragma warning restore CA1031
        {
            return Unexpected(e);
        }
        if (resp.BodyError is not null && cancellationToken.IsCancellationRequested)
        {
            throw CallerCancelled(cancellationToken);
        }
        string? answerId = resp.Header("X-Request-Id");
        int status = resp.StatusCode;
        if (status >= 500)
        {
            return FailOpenOn("ServerError", Wire.ServerError(resp), answerId);
        }
        if (status >= 300)
        {
            // A 3xx (never followed) or a 4xx.
            throw Wire.ServerError(resp);
        }
        if (resp.BodyError is not null)
        {
            return FailOpenOn(resp.BodyError.ErrorType, resp.BodyError, answerId);
        }
        CheckResult? result = Wire.ParseVerdict(resp);
        if (result is null)
        {
            return FailOpenOn("MalformedResponse", new MalformedResponseException(status, answerId), answerId);
        }
        string? code = result.EnvelopeError;
        if (code is not null && _envelopeWarned.First(code))
        {
            _log.Warn("check answered with an envelope_error; the verdict is the tenant's invalid_envelope_action "
                + "or a stricter one from a rule on request fields (warned once per code)",
                ("server", _origin), ("envelope_error", code), ("request_id", answerId));
        }
        string action = result.Action;
        if (!IsKnownAction(action) && _actionWarned.First(action))
        {
            _log.Warn("check answered with an unknown action; it is passed through and does not block (warned once per action)",
                ("server", _origin), ("action", action), ("request_id", answerId));
        }
        return result;
    }

    /// <summary>
    /// The check's attempt, given the time left until the check's deadline,
    /// so the transport's own deadline ends it before the backstop. With no
    /// time left (the pool started it late) it is a timeout, and nothing is
    /// sent.
    /// </summary>
    private Task<HttpResponse> Attempt(byte[] body, long deadline, CancellationToken token)
    {
        TimeSpan left = Dialer.Remaining(deadline);
        if (left == TimeSpan.Zero)
        {
            return Task.FromException<HttpResponse>(new CheckTimeoutException("timed out calling " + _origin));
        }
        return _transport.PostAsync(_checkUrl, body, new PostOptions(Guid.NewGuid().ToString(), left), token);
    }

    private static bool IsKnownAction(string a) =>
        a is Constants.ActionAllow or Constants.ActionDryRunBlock or Constants.ActionBlock;

    private static OperationCanceledException CallerCancelled(CancellationToken cancellationToken) =>
        new("the caller cancelled the check before it finished", cancellationToken);

    /// <summary>Observes an abandoned attempt's failure, so it is no unobserved task exception.</summary>
    private static void Observe(Task task) =>
        _ = task.ContinueWith(static t => _ = t.Exception, CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);

    /// <summary>An injected transport failed in a way no transport should: one ERROR line, then a network error.</summary>
    private CheckResult Unexpected(Exception e)
    {
        _log.Error("the check transport failed unexpectedly", ("server", _origin), ("error", e.GetType().FullName));
        return FailOpenOn("NetworkError", new NetworkException("the transport failed unexpectedly: "
            + e.GetType().FullName), null);
    }

    /// <summary>Either throws <paramref name="err"/> or counts and makes up the failed-open allow (keeping the answer's request id).</summary>
    private CheckResult FailOpenOn(string type, ClientException err, string? answerId)
    {
        if (!_failOpen)
        {
            throw err;
        }
        _metrics.Inc("check_failed_open_total");
        _log.Debug("check failed open", ("server", _origin), ("error_type", type), ("error", err.Message));
        return CheckResult.FailedOpenAllow(answerId);
    }

    /// <summary>
    /// Fire-and-forget telemetry: call it after the action completes. It
    /// encodes the event on this thread, enqueues it and returns at once; it
    /// never blocks and never throws. Each drop is counted in
    /// <see cref="Metrics()"/> as <c>log_dropped_total{reason}</c>
    /// (<c>queue_full</c>, <c>closed</c>, <c>retry_exhausted</c>,
    /// <c>rejected</c>, <c>invalid_event</c>); a refused or unencodable
    /// event is also logged at WARN.
    /// </summary>
    /// <param name="ev">The event.</param>
    public void Log(Event ev)
    {
        try
        {
            if (_closed)
            {
                _queue.Drop("closed");
                return;
            }
            Wire.Encoded encoded;
            try
            {
                encoded = Wire.Encode(ev, DateTimeOffset.UtcNow);
            }
            catch (ConfigException e)
            {
                _metrics.Inc("log_dropped_total", "reason", "invalid_event");
                _log.Warn("log dropped: the event cannot be sent", ("server", _origin), ("error", e.Message));
                return;
            }
            WarnReplaced(encoded.EnvelopeReplaced);
            _queue.Enqueue(encoded.Body);
        }
#pragma warning disable CA1031 // Log never throws.
        catch (Exception e)
#pragma warning restore CA1031
        {
            _metrics.Inc("log_dropped_total", "reason", "invalid_event");
            _log.Warn("log dropped: the event cannot be sent", ("server", _origin), ("error", e.GetType().FullName));
        }
    }

    /// <summary>Warns the first time an envelope was replaced for its length; the line carries no part of it.</summary>
    private void WarnReplaced(bool replaced)
    {
        if (replaced && Interlocked.Exchange(ref _replaceWarned, 1) == 0)
        {
            _log.Warn("an envelope longer than the server accepts was replaced by a fixed oversized one, which the server "
                + "answers as an invalid envelope (warned once)",
                ("server", _origin), ("max_bytes", Constants.MaxEnvelopeBytes));
        }
    }

    /// <summary>
    /// Shuts the client down: <see cref="Log"/> stops accepting events, the
    /// queued ones are delivered (retries included) until the queue is empty
    /// or <paramref name="deadline"/> has passed, and then the attempt or
    /// backoff in flight is halted and every event left is counted as
    /// <c>log_dropped_total{reason="closed"}</c>. It ends within the deadline
    /// plus 100 ms. A null, zero or negative deadline means five times the log
    /// timeout, and a deadline over int.MaxValue ms (about 24.8 days), given
    /// or so made, is cut to it. Cancelling
    /// <paramref name="cancellationToken"/> ends the drain at once, as the
    /// deadline would: the halt and the count of what is left follow, and
    /// the task completes (it does not throw for the cancellation). It is
    /// idempotent (every call returns the first call's task, whose deadline
    /// and token are the first call's), and disposes the transport only when
    /// the client built it. After it, a check throws a
    /// <see cref="ConfigException"/>.
    /// </summary>
    /// <param name="deadline">How long the queue may take to drain.</param>
    /// <param name="cancellationToken">Ends the drain before the deadline.</param>
    /// <returns>The shutdown.</returns>
    public Task CloseAsync(TimeSpan? deadline = null, CancellationToken cancellationToken = default)
    {
        lock (_closeLock)
        {
            if (_closing is not null)
            {
                return _closing;
            }
            _closed = true;
            TimeSpan d = deadline is TimeSpan t && t > TimeSpan.Zero
                ? TimeSpan.FromMilliseconds(Math.Min(t.TotalMilliseconds, Constants.MaxCloseDeadlineMs))
                : TimeSpan.FromMilliseconds(Math.Min(5L * _logTimeoutMs, Constants.MaxCloseDeadlineMs));
            _closing = CloseCoreAsync(d, cancellationToken);
            return _closing;
        }
    }

    private async Task CloseCoreAsync(TimeSpan deadline, CancellationToken cancellationToken)
    {
        try
        {
            await _queue.StopAsync(deadline, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            if (_ownsTransport)
            {
                _transport.Dispose();
            }
        }
    }

    /// <summary><see cref="CloseAsync"/>, waited for on this thread.</summary>
    /// <param name="deadline">How long the queue may take to drain; null for five times the log timeout.</param>
    public void Close(TimeSpan? deadline = null) => CloseAsync(deadline).GetAwaiter().GetResult();

    /// <summary><see cref="Close"/> with the default deadline, five times the log timeout.</summary>
    public void Dispose() => Close();

    /// <summary><see cref="CloseAsync"/> with the default deadline, five times the log timeout.</summary>
    /// <returns>The shutdown.</returns>
    public ValueTask DisposeAsync() => new(CloseAsync());

    /// <summary>The client's counters.</summary>
    /// <returns>The counters, read with <see cref="Metrics.Get(string, System.Collections.Generic.IReadOnlyDictionary{string, string}?)"/> and <see cref="Metrics.Snapshot"/>.</returns>
    public Metrics Metrics() => _metrics;

    /// <summary>Names the server only; never the API key.</summary>
    /// <returns>The text.</returns>
    public override string ToString() => "Client[server=" + _origin + ", closed=" + _closed + "]";
}
