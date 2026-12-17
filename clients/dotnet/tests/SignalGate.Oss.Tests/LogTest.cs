using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using SignalGate.Oss.Internal;
using Xunit;

namespace SignalGate.Oss.Tests;

/// <summary>A log: the queue, the one thread, the retries and backoff, and close.</summary>
public sealed class LogTest
{
    private static Client WithTransport(ITransport t, IClientLogger logs, int logTimeoutMs = 1000, int capacity = 10000, int retries = 3,
        int retryBaseMs = 200) =>
        new("http://fake.test:8080", Fixtures.TestApiKey, new ClientOptions
        {
            Transport = t,
            Logger = logs,
            LogTimeoutMs = logTimeoutMs,
            LogQueueCapacity = capacity,
            LogMaxRetries = retries,
            LogRetryBaseMs = retryBaseMs,
        });

    private static Dictionary<string, string> Reason(string r) => new() { ["reason"] = r };

    private static Task<HttpResponse> Status(int status, string body = "") => Task.FromResult(FakeTransport.Answer(status, body));

    [Fact]
    public async Task ALogGoesToTheLogUrlWithItsTimeout()
    {
        FakeTransport t = new((n, c) => Status(202, "{}"));
        await using Client c = WithTransport(t, new CaptureLogger());
        c.Log(Fixtures.SampleEvent());
        Assert.True(Fixtures.WaitFor(TimeSpan.FromSeconds(5), () => t.Count == 1));
        await c.CloseAsync(TimeSpan.FromSeconds(5));
        Assert.Equal("http://fake.test:8080/v1/log", t.Calls()[0].Url);
        Assert.Equal(TimeSpan.FromMilliseconds(Constants.DefaultLogTimeoutMs), t.Calls()[0].Options.Timeout);
        Assert.Equal(1, t.Count);
        Assert.Equal(0, Fixtures.Dropped(c.Metrics()));
    }

    /// <summary>Log returns at once and never throws, whatever the event or the transport.</summary>
    [Fact]
    public async Task LogNeverThrowsAndReturnsAtOnce()
    {
        CaptureLogger logs = new();
        FakeTransport t = new((n, c) => FakeTransport.Held(c));
        Client c = WithTransport(t, logs, logTimeoutMs: 60_000);
        Stopwatch sw = Stopwatch.StartNew();
        for (int i = 0; i < 1000; i++)
        {
            c.Log(Fixtures.SampleEvent());
        }
        Assert.True(sw.ElapsedMilliseconds < 2000, sw.ElapsedMilliseconds + " ms for 1000 logs");
        c.Log(null!);
        c.Log(new Event(null!, null!, null!));
        c.Log(new Event("u", "ip", "m") { Custom = new Dictionary<string, object?> { ["v"] = double.NaN } });
        Assert.Equal(3, c.Metrics().Get("log_dropped_total", Reason("invalid_event")));
        Assert.Equal(3, logs.Count("WARN"));
        Assert.StartsWith("signalgate-oss: log dropped: the event cannot be sent server=http://fake.test:8080 error=", logs.Lines().First(l => l.Level == "WARN").Text,
            StringComparison.Ordinal);
        await c.CloseAsync(TimeSpan.FromMilliseconds(50));
        Assert.Equal(1000, c.Metrics().Get("log_dropped_total", Reason("closed")));
        Assert.Equal(1003, Fixtures.Dropped(c.Metrics()));
    }

    /// <summary>A full queue drops the new event (never the oldest) and warns the first time only.</summary>
    [Fact]
    public async Task AFullQueueDropsTheNewEventAndWarnsOnce()
    {
        CaptureLogger logs = new();
        FakeTransport t = new((n, c) => FakeTransport.Held(c));
        await using Client c = WithTransport(t, logs, logTimeoutMs: 60_000, capacity: 2);
        c.Log(new Event("first", "ip", "m"));
        Assert.True(Fixtures.WaitFor(TimeSpan.FromSeconds(5), () => t.Count == 1), "the thread holds the first event");
        for (int i = 0; i < 5; i++)
        {
            c.Log(new Event("u" + i, "ip", "m"));
        }
        Assert.Equal(3, c.Metrics().Get("log_dropped_total", Reason("queue_full")));
        Assert.Equal(1, logs.Count("WARN"));
        Assert.Contains("capacity=2", logs.Dump(), StringComparison.Ordinal);
        await c.CloseAsync(TimeSpan.FromMilliseconds(100));
        Assert.Equal(3, c.Metrics().Get("log_dropped_total", Reason("closed")));
        Assert.Equal(6, Fixtures.Dropped(c.Metrics()));
        Assert.Contains("\"first\"", System.Text.Encoding.UTF8.GetString(t.Calls()[0].Body), StringComparison.Ordinal);
    }

    /// <summary>A full queue keeps the events it holds: the oldest are sent, in order, and the new ones are the ones dropped.</summary>
    [Fact]
    public async Task AFullQueueKeepsTheOldestEvents()
    {
        TaskCompletionSource<HttpResponse> release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        FakeTransport t = new((n, c) => n == 1 ? release.Task : Status(202, "{}"));
        await using Client c = WithTransport(t, new CaptureLogger(), logTimeoutMs: 60_000, capacity: 2);
        c.Log(new Event("first", "ip", "m"));
        Assert.True(Fixtures.WaitFor(TimeSpan.FromSeconds(5), () => t.Count == 1), "the thread holds the first event");
        for (int i = 0; i < 5; i++)
        {
            c.Log(new Event("u" + i.ToString(System.Globalization.CultureInfo.InvariantCulture), "ip", "m"));
        }
        Assert.Equal(3, c.Metrics().Get("log_dropped_total", Reason("queue_full")));
        release.SetResult(FakeTransport.Answer(202, "{}"));
        await c.CloseAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(3, Fixtures.Dropped(c.Metrics()));
        string[] sent = [.. t.Calls().Select(call => System.Text.Encoding.UTF8.GetString(call.Body))];
        Assert.Equal(3, sent.Length);
        string[] users = ["first", "u0", "u1"];
        for (int i = 0; i < users.Length; i++)
        {
            Assert.Contains("\"" + users[i] + "\"", sent[i], StringComparison.Ordinal);
        }
        foreach (string dropped in new[] { "u2", "u3", "u4" })
        {
            Assert.DoesNotContain(sent, b => b.Contains("\"" + dropped + "\"", StringComparison.Ordinal));
        }
    }

    /// <summary>
    /// A cancelled token ends a close's drain at once, as its deadline would:
    /// the attempt in flight is halted and the queued events are counted
    /// closed, long before the deadline, and the close does not throw.
    /// </summary>
    [Fact]
    public async Task CloseEndsWhenItsTokenIsCancelled()
    {
        FakeTransport t = new((n, c) => FakeTransport.Held(c));
        Client c = WithTransport(t, new CaptureLogger(), logTimeoutMs: 60_000);
        for (int i = 0; i < 3; i++)
        {
            c.Log(Fixtures.SampleEvent());
        }
        Assert.True(Fixtures.WaitFor(TimeSpan.FromSeconds(5), () => t.Count == 1));
        using CancellationTokenSource cts = new();
        cts.CancelAfter(100);
        Stopwatch sw = Stopwatch.StartNew();
        Task close = c.CloseAsync(TimeSpan.FromMinutes(1), cts.Token);
        await close;
        Assert.True(sw.ElapsedMilliseconds >= 90 && sw.ElapsedMilliseconds < 100 + 100 + 400, sw.ElapsedMilliseconds + " ms");
        Assert.True(t.Calls()[0].Token.IsCancellationRequested);
        Assert.Equal(3, c.Metrics().Get("log_dropped_total", Reason("closed")));
        Assert.Same(close, c.CloseAsync(TimeSpan.FromMinutes(1)));
        Assert.Equal(3, Fixtures.Dropped(c.Metrics()));
    }

    /// <summary>
    /// A transport that ignores its token holds a close at most 100 ms past
    /// the halt: the close ends after its deadline and within the grace,
    /// although the attempt is still in flight.
    /// </summary>
    [Fact]
    public async Task CloseWaitsAtMostTheGraceForATransportThatIgnoresItsToken()
    {
        FakeTransport t = new((n, c) => new TaskCompletionSource<HttpResponse>().Task);
        Client c = WithTransport(t, new CaptureLogger(), logTimeoutMs: 10_000);
        c.Log(Fixtures.SampleEvent());
        Assert.True(Fixtures.WaitFor(TimeSpan.FromSeconds(5), () => t.Count == 1));
        Stopwatch sw = Stopwatch.StartNew();
        await c.CloseAsync(TimeSpan.FromMilliseconds(100));
        Assert.True(sw.ElapsedMilliseconds >= 100 + 100 - 10 && sw.ElapsedMilliseconds < 100 + 100 + 400, sw.ElapsedMilliseconds + " ms");
        Assert.True(t.Calls()[0].Token.IsCancellationRequested);
    }

    /// <summary>A 3xx or 4xx is dropped at once as rejected, never retried, with a WARN of the server's error.</summary>
    [Fact]
    public async Task ARefusedLogIsRejectedWithAWarning()
    {
        CaptureLogger logs = new();
        FakeTransport t = new((n, c) => Status(422, "{\"ok\":false,\"error\":{\"code\":\"TIMESTAMP_OUT_OF_WINDOW\",\"message\":\"skewed\",\"request_id\":\"r1\"}}"));
        await using Client c = WithTransport(t, logs);
        c.Log(Fixtures.SampleEvent());
        Assert.True(Fixtures.WaitFor(TimeSpan.FromSeconds(5), () => logs.Count("WARN") == 1));
        Assert.Equal(1, t.Count);
        Assert.Equal(1, c.Metrics().Get("log_dropped_total", Reason("rejected")));
        Assert.Equal("signalgate-oss: log dropped: the server refused it server=http://fake.test:8080 status=422 code=TIMESTAMP_OUT_OF_WINDOW "
            + "error=\"[422] TIMESTAMP_OUT_OF_WINDOW: skewed\" request_id=r1", logs.Lines().Single(l => l.Level == "WARN").Text);
    }

    /// <summary>Network errors and 5xx are retried with a fresh request id and the same bytes, then retry_exhausted.</summary>
    [Fact]
    public async Task AFailingLogIsRetriedAndExhausted()
    {
        FakeTransport t = new((n, c) => n % 2 == 0 ? Status(502) : Task.FromException<HttpResponse>(new NetworkException("refused")));
        CaptureLogger logs = new();
        await using Client c = WithTransport(t, logs, retryBaseMs: 1, retries: 3);
        c.Log(Fixtures.SampleEvent());
        Assert.True(Fixtures.WaitFor(TimeSpan.FromSeconds(5), () => Fixtures.Dropped(c.Metrics()) == 1));
        List<FakeTransport.Call> calls = t.Calls();
        Assert.Equal(4, calls.Count);
        Assert.All(calls, call => Assert.Equal(calls[0].Body, call.Body));
        Assert.Equal(4, calls.Select(x => x.Options.RequestId).Distinct().Count());
        Assert.Equal(1, c.Metrics().Get("log_dropped_total", Reason("retry_exhausted")));
        Assert.Equal(0, logs.Count("WARN"));
        Assert.Equal(3, logs.Lines().Count(l => l.Text.Contains("log attempt failed; retrying", StringComparison.Ordinal)));
        Assert.Equal(4, logs.Lines().Count(l => l.Level == "DEBUG"));
    }

    [Fact]
    public void TheBackoffDoublesAndIsCapped()
    {
        Assert.Equal(200, LogQueue.BackoffMs(200, 0));
        Assert.Equal(400, LogQueue.BackoffMs(200, 1));
        Assert.Equal(800, LogQueue.BackoffMs(200, 2));
        Assert.Equal(60_000, LogQueue.BackoffMs(200, 40));
        Assert.Equal(60_000, LogQueue.BackoffMs(int.MaxValue, 0));
        Assert.Equal(60_000, LogQueue.BackoffMs(int.MaxValue, int.MaxValue));
        Assert.Equal(0, LogQueue.BackoffMs(0, 5));
    }

    /// <summary>A backoff is measured: 4 attempts at base 50 take 50 + 100 + 200 ms of waits.</summary>
    [Fact]
    public async Task TheRetriesWaitTheBackoff()
    {
        ConcurrentQueue<long> at = new();
        Stopwatch sw = Stopwatch.StartNew();
        FakeTransport t = new((n, c) =>
        {
            at.Enqueue(sw.ElapsedMilliseconds);
            return Status(503);
        });
        await using Client c = WithTransport(t, new CaptureLogger(), retryBaseMs: 50);
        c.Log(Fixtures.SampleEvent());
        Assert.True(Fixtures.WaitFor(TimeSpan.FromSeconds(5), () => Fixtures.Dropped(c.Metrics()) == 1));
        long[] times = [.. at];
        Assert.Equal(4, times.Length);
        long[] gaps = [times[1] - times[0], times[2] - times[1], times[3] - times[2]];
        Assert.True(gaps[0] >= 45 && gaps[1] >= 95 && gaps[2] >= 195 && gaps[2] < 1000, string.Join(", ", gaps));
    }

    /// <summary>A close halts a backoff: the event in its wait is counted closed, within the deadline plus 100 ms.</summary>
    [Fact]
    public async Task CloseInterruptsTheBackoff()
    {
        FakeTransport t = new((n, c) => Status(503));
        Client c = WithTransport(t, new CaptureLogger(), retryBaseMs: 30_000);
        c.Log(Fixtures.SampleEvent());
        Assert.True(Fixtures.WaitFor(TimeSpan.FromSeconds(5), () => t.Count == 1));
        Stopwatch sw = Stopwatch.StartNew();
        await c.CloseAsync(TimeSpan.FromMilliseconds(200));
        Assert.True(sw.ElapsedMilliseconds < 200 + 100 + 50, sw.ElapsedMilliseconds + " ms");
        Assert.Equal(1, c.Metrics().Get("log_dropped_total", Reason("closed")));
        Assert.Equal(1, t.Count);
        Assert.Equal(1, Fixtures.Dropped(c.Metrics()));
    }

    /// <summary>A close cancels the attempt in flight at its deadline, and counts the rest closed.</summary>
    [Fact]
    public async Task CloseCancelsTheAttemptInFlight()
    {
        FakeTransport t = new((n, c) => FakeTransport.Held(c));
        Client c = WithTransport(t, new CaptureLogger(), logTimeoutMs: 60_000);
        for (int i = 0; i < 5; i++)
        {
            c.Log(Fixtures.SampleEvent());
        }
        Assert.True(Fixtures.WaitFor(TimeSpan.FromSeconds(5), () => t.Count == 1));
        Stopwatch sw = Stopwatch.StartNew();
        c.Close(TimeSpan.FromMilliseconds(150));
        Assert.True(sw.ElapsedMilliseconds < 150 + 100 + 50, sw.ElapsedMilliseconds + " ms");
        Assert.True(t.Calls()[0].Token.IsCancellationRequested);
        Assert.Equal(5, c.Metrics().Get("log_dropped_total", Reason("closed")));
        Assert.Equal(1, t.Count);
        Assert.Equal(5, Fixtures.Dropped(c.Metrics()));
    }

    /// <summary>An answer that arrives as the halt comes is its own outcome: a 2xx is sent, so no drop is counted.</summary>
    [Fact]
    public async Task AnAnswerAtTheHaltKeepsItsOutcome()
    {
        FakeTransport t = new((n, c) => AcceptedWhenCancelled(c));
        Client c = WithTransport(t, new CaptureLogger(), logTimeoutMs: 60_000);
        c.Log(Fixtures.SampleEvent());
        Assert.True(Fixtures.WaitFor(TimeSpan.FromSeconds(5), () => t.Count == 1));
        await c.CloseAsync(TimeSpan.FromMilliseconds(50));
        Assert.Equal(1, t.Count);
        Assert.Equal(0, Fixtures.Dropped(c.Metrics()));
    }

    private static async Task<HttpResponse> AcceptedWhenCancelled(FakeTransport.Call c)
    {
        TaskCompletionSource done = new();
        using (c.Token.Register(() => done.SetResult()))
        {
            await done.Task;
        }
        return new HttpResponse(202, null, null, false, new NetworkException("cancelled reading the answer"));
    }

    /// <summary>A close keeps delivering, retries included, until the queue is empty.</summary>
    [Fact]
    public async Task CloseDrainsTheQueue()
    {
        FakeTransport t = new((n, c) => n == 1 ? Status(500) : Status(202, "{}"));
        Client c = WithTransport(t, new CaptureLogger(), retryBaseMs: 50);
        for (int i = 0; i < 20; i++)
        {
            c.Log(Fixtures.SampleEvent());
        }
        await c.CloseAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(21, t.Count);
        Assert.Equal(0, Fixtures.Dropped(c.Metrics()));
    }

    [Fact]
    public async Task CloseIsIdempotentAndQuickWhenIdle()
    {
        FakeTransport t = new((n, c) => Status(202, "{}"));
        Client c = WithTransport(t, new CaptureLogger());
        Stopwatch sw = Stopwatch.StartNew();
        Task first = c.CloseAsync();
        Assert.Same(first, c.CloseAsync(TimeSpan.FromSeconds(1)));
        await first;
        c.Close(TimeSpan.Zero);
        c.Dispose();
        await c.DisposeAsync();
        Assert.True(sw.ElapsedMilliseconds < 100, sw.ElapsedMilliseconds + " ms");
        Assert.False(t.Disposed, "an injected transport is never disposed by the client");
        c.Log(Fixtures.SampleEvent());
        Assert.Equal(1, c.Metrics().Get("log_dropped_total", Reason("closed")));
        Assert.Equal(0, t.Count);
    }

    /// <summary>Every close of a busy client waits for the same shutdown.</summary>
    [Fact]
    public async Task ConcurrentClosesShareOneShutdown()
    {
        FakeTransport t = new((n, c) => FakeTransport.Held(c));
        Client c = WithTransport(t, new CaptureLogger(), logTimeoutMs: 60_000);
        c.Log(Fixtures.SampleEvent());
        Assert.True(Fixtures.WaitFor(TimeSpan.FromSeconds(5), () => t.Count == 1));
        Task a = c.CloseAsync(TimeSpan.FromMilliseconds(200));
        Task b = c.CloseAsync(TimeSpan.FromSeconds(30));
        Assert.Same(a, b);
        Assert.False(b.IsCompleted);
        await b;
        Assert.Equal(1, c.Metrics().Get("log_dropped_total", Reason("closed")));
    }

    /// <summary>The default deadline is five times the log timeout.</summary>
    [Theory]
    [InlineData(null)]
    [InlineData(0)]
    [InlineData(-5)]
    public async Task TheDefaultCloseDeadlineIsFiveLogTimeouts(int? ms)
    {
        FakeTransport t = new((n, c) => FakeTransport.Held(c));
        Client c = WithTransport(t, new CaptureLogger(), logTimeoutMs: 60);
        c.Log(Fixtures.SampleEvent());
        c.Log(Fixtures.SampleEvent());
        Stopwatch sw = Stopwatch.StartNew();
        await c.CloseAsync(ms is null ? null : TimeSpan.FromMilliseconds(ms.Value));
        long took = sw.ElapsedMilliseconds;
        Assert.True(took >= 250 && took < 300 + 100 + 100, took + " ms");
        Assert.Equal(2, Fixtures.Dropped(c.Metrics()));
    }

    /// <summary>An unexpected transport failure is not retried, logged at ERROR, and the thread survives for the next event.</summary>
    [Fact]
    public async Task TheThreadSurvivesAnUnexpectedFailure()
    {
        CaptureLogger logs = new();
        FakeTransport t = new((n, c) => n switch
        {
            1 => throw new InvalidOperationException("boom"),
            2 => Task.FromException<HttpResponse>(new ArgumentException("boom")),
            3 => null!,
            4 => Task.FromCanceled<HttpResponse>(new CancellationToken(true)),
            _ => Status(202, "{}"),
        });
        await using Client c = WithTransport(t, logs, retryBaseMs: 1);
        for (int i = 0; i < 5; i++)
        {
            c.Log(Fixtures.SampleEvent());
        }
        Assert.True(Fixtures.WaitFor(TimeSpan.FromSeconds(5), () => t.Count == 5));
        await c.CloseAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(4, c.Metrics().Get("log_dropped_total", Reason("retry_exhausted")));
        Assert.Equal(4, Fixtures.Dropped(c.Metrics()));
        Assert.Equal(4, logs.Count("ERROR"));
        Assert.DoesNotContain("boom", logs.Dump(), StringComparison.Ordinal);
        Assert.Equal(5, t.Count);
    }

    /// <summary>
    /// Close at its deadline counts the event in flight as closed before it
    /// returns, even when the transport takes longer than close's grace to
    /// end the cancelled attempt (as a real one aborting its connection can
    /// on a busy machine), and the attempt's later end counts nothing more.
    /// </summary>
    [Fact]
    public async Task CloseCountsTheEventInFlightAtItsDeadline()
    {
        FakeTransport t = new((n, c) => SlowToCancel(c.Token));
        Client c = WithTransport(t, new CaptureLogger(), logTimeoutMs: 60_000);
        c.Log(Fixtures.SampleEvent());
        Assert.True(Fixtures.WaitFor(TimeSpan.FromSeconds(5), () => t.Count == 1));
        Stopwatch sw = Stopwatch.StartNew();
        await c.CloseAsync(TimeSpan.FromMilliseconds(150));
        Assert.True(sw.ElapsedMilliseconds < 150 + 100 + 50, sw.ElapsedMilliseconds + " ms");
        Assert.Equal(1, c.Metrics().Get("log_dropped_total", Reason("closed")));
        Assert.True(t.Calls()[0].Token.IsCancellationRequested, "the attempt was not cancelled");
        await Task.Delay(1500);
        Assert.Equal(1, c.Metrics().Get("log_dropped_total", Reason("closed")));
        Assert.Equal(1, Fixtures.Dropped(c.Metrics()));
    }

    /// <summary>An attempt that ends 1 s after its token is cancelled.</summary>
    private static async Task<HttpResponse> SlowToCancel(CancellationToken token)
    {
        try
        {
            await Task.Delay(Timeout.Infinite, token);
        }
        catch (OperationCanceledException)
        {
            await Task.Delay(1000, CancellationToken.None);
        }
        throw new OperationCanceledException(token);
    }

    /// <summary>A transport that ignores its deadline is cut off 100 ms past it and its attempt cancelled; the event is retried.</summary>
    [Fact]
    public async Task ATransportThatNeverAnswersIsCutOff()
    {
        FakeTransport t = new((n, c) => n == 1 ? new TaskCompletionSource<HttpResponse>().Task : Status(202, "{}"));
        await using Client c = WithTransport(t, new CaptureLogger(), logTimeoutMs: 100, retryBaseMs: 1);
        Stopwatch sw = Stopwatch.StartNew();
        c.Log(Fixtures.SampleEvent());
        Assert.True(Fixtures.WaitFor(TimeSpan.FromSeconds(5), () => t.Count == 2));
        Assert.True(sw.ElapsedMilliseconds >= 190, sw.ElapsedMilliseconds + " ms");
        Assert.True(t.Calls()[0].Token.IsCancellationRequested);
        await c.CloseAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(2, t.Count);
        Assert.Equal(0, Fixtures.Dropped(c.Metrics()));
    }

    /// <summary>One background thread named signalgate-oss-log, started by the first event accepted, never by building the client.</summary>
    [Fact]
    public async Task OneBackgroundThreadDeliversTheQueue()
    {
        Thread? seen = null;
        FakeTransport t = new((n, c) =>
        {
            seen = Thread.CurrentThread;
            return Status(202, "{}");
        });
        await using Client c = WithTransport(t, new CaptureLogger());
        Assert.Null(seen);
        c.Log(Fixtures.SampleEvent());
        c.Log(Fixtures.SampleEvent());
        Assert.True(Fixtures.WaitFor(TimeSpan.FromSeconds(5), () => t.Count == 2));
        Assert.NotNull(seen);
        Assert.Equal(Constants.LogThreadName, seen.Name);
        Assert.True(seen.IsBackground);
        Assert.False(seen.IsThreadPoolThread);
    }

    private sealed class FailingLogger : IClientLogger
    {
        public void Debug(string message, IReadOnlyList<KeyValuePair<string, object?>> fields) => throw new InvalidOperationException("logger down");

        public void Info(string message, IReadOnlyList<KeyValuePair<string, object?>> fields) => throw new InvalidOperationException("logger down");

        public void Warn(string message, IReadOnlyList<KeyValuePair<string, object?>> fields) => throw new InvalidOperationException("logger down");

        public void Error(string message, IReadOnlyList<KeyValuePair<string, object?>> fields) => throw new InvalidOperationException("logger down");
    }

    /// <summary>A logger that throws never reaches the caller or the thread.</summary>
    [Fact]
    public async Task AFailingLoggerNeverReachesTheCaller()
    {
        FakeTransport t = new((n, c) => n == 1 ? Status(422, "{}") : Task.FromException<HttpResponse>(new NetworkException("down")));
        Client c = WithTransport(t, new FailingLogger(), retryBaseMs: 1, retries: 1);
        c.Log(Fixtures.SampleEvent());
        c.Log(null!);
        c.Log(Fixtures.SampleEvent());
        Assert.True(Fixtures.WaitFor(TimeSpan.FromSeconds(5), () => Fixtures.Dropped(c.Metrics()) == 3));
        CheckResult r = await c.CheckAsync(Fixtures.SampleEvent());
        Assert.True(r.FailedOpen);
        await c.CloseAsync();
        Assert.Equal(1, c.Metrics().Get("log_dropped_total", Reason("rejected")));
        Assert.Equal(1, c.Metrics().Get("log_dropped_total", Reason("retry_exhausted")));
    }

    /// <summary>
    /// Events logged by many threads at once all end exactly once; a close
    /// mid-stream counts the rest closed. An event is sent when the transport
    /// answered it a 2xx (it gets no second attempt), else dropped.
    /// </summary>
    [Fact]
    public async Task ConservationHoldsUnderConcurrentLogsAndClose()
    {
        int accepted = 0;
        FakeTransport t = new((n, c) =>
        {
            if (n % 3 == 0)
            {
                return Status(503);
            }
            if (n % 5 == 0)
            {
                return Status(400, "{}");
            }
            _ = Interlocked.Increment(ref accepted);
            return Status(202, "{}");
        });
        Client c = WithTransport(t, new CaptureLogger(), retryBaseMs: 1, capacity: 300);
        Task logging = Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(() =>
        {
            for (int i = 0; i < 200; i++)
            {
                c.Log(Fixtures.SampleEvent());
            }
        })));
        await Task.Delay(5);
        await c.CloseAsync(TimeSpan.FromMilliseconds(50));
        await logging;
        // Every call of Log has one outcome, the queued ones (sent, rejected,
        // retry_exhausted or closed at the halt) and the refused ones
        // (queue_full, or closed once the close began) alike: none ends
        // twice or is left out. The fake counts a 2xx before the log thread
        // claims the event as sent, so the one event in flight when the close
        // grace runs out can be both accepted and counted closed: the sum is
        // then 1601, never more, and only with a closed drop.
        long sum = Volatile.Read(ref accepted) + Fixtures.Dropped(c.Metrics());
        Assert.InRange(sum, 1600, 1601);
        Assert.True(sum == 1600 || c.Metrics().Get("log_dropped_total", Reason("closed")) >= 1, "1601 without a closed drop: " + c.Metrics());
    }
}
