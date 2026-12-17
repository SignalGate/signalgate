using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace SignalGate.Oss.Tests;

/// <summary>A check: its failed-open count, the fail-open matrix, refusals, an injected transport's failures and the caller's cancellation.</summary>
public sealed class CheckTest
{
    private static Client WithTransport(ITransport t, CaptureLogger logs, bool failOpen = true, int checkTimeoutMs = 3000) =>
        new("http://sg.test:8080", Fixtures.TestApiKey, new ClientOptions { Transport = t, Logger = logs, FailOpen = failOpen, CheckTimeoutMs = checkTimeoutMs });

    [Fact]
    public async Task AVerdictIsReturnedAndNothingIsCounted()
    {
        CaptureLogger logs = new();
        FakeTransport t = new((n, c) => FakeTransport.Verdict("allow"));
        await using Client client = WithTransport(t, logs);
        CheckResult r = await client.CheckAsync(Fixtures.SampleEvent());
        Assert.Equal(("allow", false, false, "req-fake"), (r.Action, r.IsBlock, r.FailedOpen, r.RequestId));
        Assert.Empty(client.Metrics().Snapshot());
        Assert.Equal("http://sg.test:8080/v1/check", t.Calls()[0].Url);
        // The transport is given what is left of the check's 3 s, which run from the call.
        Assert.InRange(t.Calls()[0].Options.Timeout, TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(3) - TimeSpan.FromTicks(1));
        Assert.Equal(0, logs.Count("WARN") + logs.Count("ERROR") + logs.Count("DEBUG"));
        Assert.Equal(1, t.Count);
    }

    public static TheoryData<string, string> FailOpenCases() => new()
    {
        { "timeout", "TimeoutError" },
        { "network", "NetworkError" },
        { "500", "ServerError" },
        { "503 with a body error", "ServerError" },
        { "malformed", "MalformedResponse" },
        { "truncated 2xx", "MalformedResponse" },
        { "2xx with a body timeout", "TimeoutError" },
        { "2xx with a body network error", "NetworkError" },
    };

    private static Task<HttpResponse> Outage(string kind) => kind switch
    {
        "timeout" => Task.FromException<HttpResponse>(new CheckTimeoutException("timed out calling http://sg.test:8080")),
        "network" => Task.FromException<HttpResponse>(new NetworkException("network error calling http://sg.test:8080")),
        "500" => Task.FromResult(FakeTransport.Answer(500, "{\"ok\":false,\"error\":{\"code\":\"INTERNAL_ERROR\",\"message\":\"x\"}}", "req-500")),
        "503 with a body error" => Task.FromResult(new HttpResponse(503, [new("X-Request-Id", ["req-503"])], null, false, new NetworkException("reset"))),
        "malformed" => Task.FromResult(FakeTransport.Answer(200, "{\"data\":{}}", "req-m")),
        "truncated 2xx" => Task.FromResult(new HttpResponse(200, [new("X-Request-Id", ["req-t"])], null, true, null)),
        "2xx with a body timeout" => Task.FromResult(new HttpResponse(200, [new("X-Request-Id", ["req-bt"])], null, false, new CheckTimeoutException("t"))),
        _ => Task.FromResult(new HttpResponse(200, [new("X-Request-Id", ["req-bn"])], null, false, new NetworkException("n"))),
    };

    /// <summary>
    /// Each outage fails open with its type in the DEBUG line (the answer's
    /// request id kept) and is counted, or is thrown with fail-open off and
    /// not counted.
    /// </summary>
    [Theory]
    [MemberData(nameof(FailOpenCases))]
    public async Task TheFailOpenMatrix(string kind, string type)
    {
        CaptureLogger logs = new();
        await using (Client client = WithTransport(new FakeTransport((n, c) => Outage(kind)), logs))
        {
            CheckResult r = await client.CheckAsync(Fixtures.SampleEvent());
            Assert.Equal(("allow", true, (string?)null, (string?)null, (long?)null), (r.Action, r.FailedOpen, r.CheckId, r.EnvelopeError, r.ProcessingTimeUs));
            Assert.Equal(kind is "timeout" or "network" ? null : kind switch
            {
                "500" => "req-500",
                "503 with a body error" => "req-503",
                "malformed" => "req-m",
                "truncated 2xx" => "req-t",
                "2xx with a body timeout" => "req-bt",
                _ => "req-bn",
            }, r.RequestId);
            Assert.Equal(1, client.Metrics().Get("check_failed_open_total"));
            CaptureLogger.Line d = Assert.Single(logs.Lines(), l => l.Level == "DEBUG");
            Assert.StartsWith("signalgate-oss: check failed open server=http://sg.test:8080 error_type=" + type + " error=", d.Text, StringComparison.Ordinal);
            Assert.Equal(0, logs.Count("WARN") + logs.Count("ERROR"));
        }
        await using (Client client = WithTransport(new FakeTransport((n, c) => Outage(kind)), new CaptureLogger(), failOpen: false))
        {
            ClientException e = await Assert.ThrowsAnyAsync<ClientException>(() => client.CheckAsync(Fixtures.SampleEvent()));
            Assert.Equal(type, e.ErrorType);
            Assert.Equal(0, client.Metrics().Get("check_failed_open_total"));
        }
    }

    [Fact]
    public async Task AMalformedAnswerWithFailOpenOffIsAServerErrorOfItsOwnCode()
    {
        await using Client client = WithTransport(new FakeTransport((n, c) => Task.FromResult(FakeTransport.Answer(200, "[]", "req-x"))),
            new CaptureLogger(), failOpen: false);
        MalformedResponseException e = await Assert.ThrowsAsync<MalformedResponseException>(() => client.CheckAsync(Fixtures.SampleEvent()));
        Assert.Equal((200, "MALFORMED_RESPONSE", "req-x", (string?)null), (e.StatusCode, e.Code, e.RequestId, e.Hint));
        Assert.Equal("the answer has no string action and check_id, or is longer than 64 KiB", e.ServerMessage);
        Assert.IsAssignableFrom<ServerException>(e);
    }

    [Theory]
    [InlineData(400)]
    [InlineData(401)]
    [InlineData(404)]
    [InlineData(301)]
    [InlineData(308)]
    [InlineData(499)]
    public async Task ARefusalThrows(int status)
    {
        foreach (bool failOpen in new[] { true, false })
        {
            await using Client client = WithTransport(new FakeTransport((n, c) => Task.FromResult(FakeTransport.Answer(status,
                "{\"ok\":false,\"error\":{\"code\":\"C\",\"message\":\"m\",\"request_id\":\"req-b\"}}"))), new CaptureLogger(), failOpen);
            ServerException e = await Assert.ThrowsAsync<ServerException>(() => client.CheckAsync(Fixtures.SampleEvent()));
            Assert.Equal(status, e.StatusCode);
            Assert.Equal(status is >= 300 and < 400 ? "REDIRECT_REFUSED" : "C", e.Code);
            Assert.Equal(status is 401 or 404 or (>= 300 and < 400), e.Hint is not null);
            Assert.Equal("ServerError", e.ErrorType);
            Assert.Equal(0, client.Metrics().Get("check_failed_open_total"));
        }
    }

    [Fact]
    public async Task ABadEventIsAConfigErrorWithoutARequest()
    {
        FakeTransport t = new((n, c) => FakeTransport.Verdict("allow"));
        await using Client client = WithTransport(t, new CaptureLogger());
        ConfigException e = await Assert.ThrowsAsync<ConfigException>(() => client.CheckAsync(new Event("u", "", "m")));
        Assert.Equal("event.ip is required", e.Message);
        Assert.Equal("ConfigError", e.ErrorType);
        _ = await Assert.ThrowsAsync<ConfigException>(() => client.CheckAsync(null!));
        Assert.Equal(0, t.Count);
        Assert.Empty(client.Metrics().Snapshot());
    }

    /// <summary>
    /// An injected transport that throws something other than a timeout or a
    /// network error fails open as a network error with one ERROR line naming
    /// the type only, and is thrown as a NetworkException with fail-open off.
    /// </summary>
    [Fact]
    public async Task AnUnexpectedTransportFailureFailsOpenAsANetworkError()
    {
        List<Func<int, FakeTransport.Call, Task<HttpResponse>>> failures =
        [
            (n, c) => throw new InvalidOperationException("secret detail"),
            (n, c) => Task.FromException<HttpResponse>(new InvalidOperationException("secret detail")),
            (n, c) => Task.FromException<HttpResponse>(new ConfigException("secret detail")),
            (n, c) => Task.FromCanceled<HttpResponse>(new CancellationToken(true)),
        ];
        foreach (Func<int, FakeTransport.Call, Task<HttpResponse>> f in failures)
        {
            CaptureLogger logs = new();
            await using (Client client = WithTransport(new FakeTransport(f), logs))
            {
                CheckResult r = await client.CheckAsync(Fixtures.SampleEvent());
                Assert.True(r.FailedOpen);
                Assert.Equal(1, logs.FailedOpen("NetworkError"));
                CaptureLogger.Line e = Assert.Single(logs.Lines(), l => l.Level == "ERROR");
                Assert.StartsWith("signalgate-oss: the check transport failed unexpectedly server=http://sg.test:8080 error=", e.Text, StringComparison.Ordinal);
                Assert.DoesNotContain("secret", logs.Dump(), StringComparison.Ordinal);
            }
            await using (Client client = WithTransport(new FakeTransport(f), new CaptureLogger(), failOpen: false))
            {
                NetworkException e = await Assert.ThrowsAsync<NetworkException>(() => client.CheckAsync(Fixtures.SampleEvent()));
                Assert.StartsWith("the transport failed unexpectedly", e.Message, StringComparison.Ordinal);
                Assert.DoesNotContain("secret", e.Message, StringComparison.Ordinal);
            }
        }
    }

    /// <summary>A transport that never ends its attempt is cut off 100 ms past the deadline, as a timeout, and its attempt cancelled.</summary>
    [Fact]
    public async Task ATransportThatNeverAnswersIsCutOff()
    {
        FakeTransport t = new((n, c) => FakeTransport.Held(c));
        CaptureLogger logs = new();
        await using Client client = WithTransport(t, logs, checkTimeoutMs: 200);
        Stopwatch sw = Stopwatch.StartNew();
        CheckResult r = await client.CheckAsync(Fixtures.SampleEvent());
        sw.Stop();
        Assert.True(r.FailedOpen);
        Assert.Equal(1, logs.FailedOpen("TimeoutError"));
        Assert.InRange(sw.ElapsedMilliseconds, 290, 600);
        Assert.True(t.Calls()[0].Token.IsCancellationRequested, "the attempt was not cancelled");
    }

    /// <summary>
    /// A transport that blocks before it returns its task, as the runtime's
    /// proxy lookup does, is cut off at the backstop all the same, on every
    /// check: the client starts each attempt on a pool thread. Without that,
    /// each check here would take the transport's 3 s.
    /// </summary>
    [Fact]
    public async Task ATransportThatBlocksBeforeItsTaskIsCutOff()
    {
        FakeTransport t = new((n, c) =>
        {
            Thread.Sleep(3000);
            return FakeTransport.Held(c);
        });
        CaptureLogger logs = new();
        await using Client client = WithTransport(t, logs, checkTimeoutMs: 200);
        for (int i = 1; i <= 2; i++)
        {
            Stopwatch sw = Stopwatch.StartNew();
            CheckResult r = await client.CheckAsync(Fixtures.SampleEvent());
            sw.Stop();
            Assert.True(r.FailedOpen);
            Assert.Equal(i, logs.FailedOpen("TimeoutError"));
            Assert.True(sw.ElapsedMilliseconds < 2500, "check " + i + ": " + sw.ElapsedMilliseconds + " ms");
        }
    }

    /// <summary>
    /// The caller's cancellation ends the attempt and throws an
    /// OperationCanceledException, never a failed-open allow: before the
    /// call, while it waits, and on an answer whose body the cancellation cut
    /// off.
    /// </summary>
    [Fact]
    public async Task ACancelledCallerIsNotFailedOpen()
    {
        FakeTransport t = new((n, c) => n == 3
            ? Task.FromResult(new HttpResponse(200, null, null, false, new NetworkException("cancelled reading the answer of http://sg.test:8080")))
            : FakeTransport.Held(c));
        await using Client client = WithTransport(t, new CaptureLogger());
        using CancellationTokenSource before = new();
        before.Cancel();
        _ = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.CheckAsync(Fixtures.SampleEvent(), before.Token));
        Assert.Equal(0, t.Count);
        using CancellationTokenSource during = new(TimeSpan.FromMilliseconds(100));
        Stopwatch sw = Stopwatch.StartNew();
        OperationCanceledException e = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.CheckAsync(Fixtures.SampleEvent(), during.Token));
        Assert.True(sw.ElapsedMilliseconds < 1500, sw.Elapsed.ToString());
        Assert.Equal(during.Token, e.CancellationToken);
        Assert.True(t.Calls()[0].Token.IsCancellationRequested, "the attempt was not cancelled");
        using CancellationTokenSource cut = new();
        Task<CheckResult> pending = client.CheckAsync(Fixtures.SampleEvent(), cut.Token);
        cut.Cancel();
        _ = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
        Assert.Equal(0, client.Metrics().Get("check_failed_open_total"));
    }

    [Fact]
    public async Task AnUnknownActionIsPassedThroughAndWarnedOnce()
    {
        CaptureLogger logs = new();
        await using Client client = WithTransport(new FakeTransport((n, c) => FakeTransport.Verdict(n <= 2 ? "challenge" : "quarantine")), logs);
        for (int i = 0; i < 3; i++)
        {
            CheckResult r = await client.CheckAsync(Fixtures.SampleEvent());
            Assert.False(r.IsBlock);
            Assert.False(r.FailedOpen);
        }
        List<CaptureLogger.Line> warns = [.. logs.Lines().Where(l => l.Level == "WARN")];
        Assert.Equal(2, warns.Count);
        Assert.Equal("signalgate-oss: check answered with an unknown action; it is passed through and does not block (warned once per action) "
            + "server=http://sg.test:8080 action=challenge request_id=req-fake", warns[0].Text);
    }

    /// <summary>At most 32 distinct envelope codes and unknown actions are remembered: past that no WARN.</summary>
    [Fact]
    public async Task DistinctValuesAreBounded()
    {
        CaptureLogger logs = new();
        await using Client client = WithTransport(new FakeTransport((n, c) => FakeTransport.Verdict("act" + n, "CODE_" + n)), logs);
        for (int i = 0; i < 40; i++)
        {
            _ = await client.CheckAsync(Fixtures.SampleEvent());
        }
        Assert.Equal(64, logs.Count("WARN"));
        string[] warned = [.. logs.Lines().SelectMany(l => l.Fields).Where(f => f.Key == "envelope_error").Select(f => (string)f.Value!)];
        string[] first32 = [.. Enumerable.Range(1, 32).Select(n => "CODE_" + n)];
        Assert.Equal(first32, warned);
    }

    [Fact]
    public async Task TheEnvelopeErrorIsWarnedOncePerCode()
    {
        CaptureLogger logs = new();
        await using Client client = WithTransport(new FakeTransport((n, c) => FakeTransport.Verdict("allow", n <= 2 ? "ENVELOPE_MISSING" : "INVALID_PAYLOAD")), logs);
        for (int i = 0; i < 3; i++)
        {
            CheckResult r = await client.CheckAsync(Fixtures.SampleEvent());
            Assert.Equal(i < 2 ? "ENVELOPE_MISSING" : "INVALID_PAYLOAD", r.EnvelopeError);
        }
        Assert.Equal(2, logs.Count("WARN"));
        Assert.Equal("signalgate-oss: check answered with an envelope_error; the verdict is the tenant's invalid_envelope_action "
            + "or a stricter one from a rule on request fields (warned once per code) "
            + "server=http://sg.test:8080 envelope_error=ENVELOPE_MISSING request_id=req-fake", logs.Lines().First(l => l.Level == "WARN").Text);
    }

    [Fact]
    public async Task AClosedClientRefusesACheckAndCountsNothing()
    {
        FakeTransport t = new((n, c) => FakeTransport.Verdict("allow"));
        Client client = WithTransport(t, new CaptureLogger());
        await client.CloseAsync();
        ConfigException e = await Assert.ThrowsAsync<ConfigException>(() => client.CheckAsync(Fixtures.SampleEvent()));
        Assert.Equal("client is closed", e.Message);
        Assert.Empty(client.Metrics().Snapshot());
        Assert.False(t.Disposed, "an injected transport is never disposed");
    }

    /// <summary>A check makes one attempt, never retried, to the check URL with a fresh request id each call.</summary>
    [Fact]
    public async Task ACheckMakesOneAttemptToTheCheckUrl()
    {
        FakeTransport t = new((n, c) => Task.FromException<HttpResponse>(new NetworkException("down")));
        await using Client client = WithTransport(t, new CaptureLogger());
        _ = await client.CheckAsync(Fixtures.SampleEvent());
        _ = await client.CheckAsync(Fixtures.SampleEvent());
        List<FakeTransport.Call> calls = t.Calls();
        Assert.Equal(2, calls.Count);
        Assert.All(calls, c => Assert.Equal("http://sg.test:8080/v1/check", c.Url));
        Assert.NotEqual(calls[0].Options.RequestId, calls[1].Options.RequestId);
        Assert.All(calls, c => Assert.Matches(Fixtures.RequestIdForm, c.Options.RequestId));
        Assert.All(calls, c => Assert.True(Guid.TryParse(c.Options.RequestId, out Guid g) && g.Version == 4, c.Options.RequestId));
    }

    /// <summary>One client shared by many threads: every check gets its verdict, every log reaches the server once, and the bodies are each its own.</summary>
    [Fact]
    public async Task AClientIsThreadSafe()
    {
        using Stub s = new(Stub.CheckOrLog);
        await using Client client = new(s.Url, Fixtures.TestApiKey, new ClientOptions { Logger = new CaptureLogger() });
        await Task.WhenAll(Enumerable.Range(0, 16).Select(w => Task.Run(async () =>
        {
            for (int i = 0; i < 25; i++)
            {
                Dictionary<string, object?> custom = new() { ["w"] = w, ["i"] = i };
                CheckResult r = await client.CheckAsync(new Event("u" + w, "203.0.113.1", "m") { Custom = custom });
                Assert.True(r.IsBlock);
                client.Log(new Event("u" + w, "203.0.113.1", "m") { Custom = custom });
                custom["i"] = -1;
            }
        })));
        await client.CloseAsync(TimeSpan.FromSeconds(10));
        Assert.Empty(client.Metrics().Snapshot());
        Assert.Equal(400, s.Requests().Count(r => r.Path == "/v1/check"));
        Assert.Equal(400, s.Requests().Count(r => r.Path == "/v1/log"));
        Assert.DoesNotContain(s.Requests(), r => r.Text.Contains("\"i\":-1", StringComparison.Ordinal));
        List<string> customs = [.. s.Requests().Where(r => r.Path == "/v1/log").Select(r => r.Text[r.Text.IndexOf("\"custom\"", StringComparison.Ordinal)..])];
        Assert.Equal(400, customs.Distinct().Count());
    }
}
