using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using SignalGate.Oss.Internal;
using Xunit;

namespace SignalGate.Oss.Tests;

/// <summary>
/// The network edges through the real HTTP transport: the one deadline over
/// the whole call, the answer cap, redirects, compression, connection reuse,
/// the two address families and proxies. Raw loopback servers make the
/// answers no HTTP server library would.
/// </summary>
public sealed class HardeningTest : IClassFixture<HardeningTest.CheckPathLoaded>
{
    /// <summary>How far past its deadline a bounded call may end.</summary>
    private const int SlackMs = 100;

    private const string VerdictBody = "{\"ok\":true,\"data\":{\"check_id\":\"" + Fixtures.TestCheckId + "\",\"action\":\"block\"}}";

    private static Client NewClient(string url, int checkTimeoutMs = 3000, int logTimeoutMs = 1000, bool failOpen = true,
        CaptureLogger? logs = null, ITransport? transport = null, int retries = 3) =>
        new(url, Fixtures.TestApiKey, new ClientOptions
        {
            CheckTimeoutMs = checkTimeoutMs,
            LogTimeoutMs = logTimeoutMs,
            FailOpen = failOpen,
            Logger = logs ?? new CaptureLogger(),
            Transport = transport,
            LogRetryBaseMs = 1,
            LogMaxRetries = retries,
        });

    private static void AssertBounded(Stopwatch sw, int timeoutMs) =>
        Assert.True(sw.ElapsedMilliseconds < timeoutMs + SlackMs, sw.ElapsedMilliseconds + " ms for a " + timeoutMs + " ms deadline");

    /// <summary>
    /// The tests time a check, not the process loading the check path. The
    /// first check of a process to time out compiles the code that ends the
    /// attempt and fails open after the deadline has passed, and on a slow
    /// runner that ran past the slack. Two untimed checks, one through a
    /// server that sends the headers and never the body and one through a
    /// server that never answers, load those paths before the class's first
    /// test, whichever runs first.
    /// </summary>
    public sealed class CheckPathLoaded : IAsyncLifetime
    {
        public async ValueTask InitializeAsync()
        {
            using Raw raw = new(s =>
            {
                _ = Raw.ReadRequest(s);
                Raw.Write(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n");
                _ = s.Receive(new byte[1]);
            });
            await using Client client = NewClient(raw.Url, checkTimeoutMs: 100);
            Assert.True((await client.CheckAsync(Fixtures.SampleEvent())).FailedOpen);
            using Raw silent = new(s =>
            {
                _ = Raw.ReadRequest(s);
                _ = s.Receive(new byte[1]);
            });
            await using Client quiet = NewClient(silent.Url, checkTimeoutMs: 100);
            Assert.True((await quiet.CheckAsync(Fixtures.SampleEvent())).FailedOpen);
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    /// <summary>A 200 whose body arrives a byte at a time fails open as a timeout within the deadline, keeping the answer's request id.</summary>
    [Fact]
    public async Task TheCheckDeadlineCoversADribblingBody()
    {
        using Raw raw = new(s =>
        {
            _ = Raw.ReadRequest(s);
            Raw.Write(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Request-Id: req-dribble\r\nContent-Length: "
                + VerdictBody.Length.ToString(CultureInfo.InvariantCulture) + "\r\n\r\n");
            Raw.Dribble(s, VerdictBody, 25);
        });
        CaptureLogger logs = new();
        await using Client client = NewClient(raw.Url, checkTimeoutMs: 200, logs: logs);
        Stopwatch sw = Stopwatch.StartNew();
        CheckResult r = await client.CheckAsync(Fixtures.SampleEvent());
        AssertBounded(sw, 200);
        Assert.True(r.FailedOpen);
        Assert.Equal("req-dribble", r.RequestId);
        Assert.Equal(1, logs.FailedOpen("TimeoutError"));
    }

    [Fact]
    public async Task TheCheckDeadlineCoversDribblingHeaders()
    {
        using Raw raw = new(s =>
        {
            _ = Raw.ReadRequest(s);
            Raw.Dribble(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Padding: " + new string('p', 200) + "\r\n\r\n", 10);
        });
        await using Client client = NewClient(raw.Url, checkTimeoutMs: 200, failOpen: false);
        Stopwatch sw = Stopwatch.StartNew();
        CheckTimeoutException e = await Assert.ThrowsAsync<CheckTimeoutException>(() => client.CheckAsync(Fixtures.SampleEvent()));
        AssertBounded(sw, 200);
        Assert.Equal("timed out calling " + raw.Url, e.Message);
    }

    [Fact]
    public async Task TheCheckDeadlineCoversASilentServer()
    {
        using Raw raw = new(s =>
        {
            _ = Raw.ReadRequest(s);
            Thread.Sleep(5000);
        });
        await using Client client = NewClient(raw.Url, checkTimeoutMs: 200);
        Stopwatch sw = Stopwatch.StartNew();
        CheckResult r = await client.CheckAsync(Fixtures.SampleEvent());
        AssertBounded(sw, 200);
        Assert.True(r.FailedOpen);
        Assert.Null(r.RequestId);
    }

    /// <summary>
    /// A server that takes the connection and never answers the TLS handshake:
    /// the check fails open within its deadline, and the connection the
    /// handshake was for is abandoned 25 ms after the client's longest timeout.
    /// </summary>
    [Fact]
    public async Task TheCheckDeadlineCoversAStalledTlsHandshake()
    {
        Stopwatch sw = new();
        long closedAt = -1;
        // The server reads the client's hello and whatever follows, answers
        // nothing, and notes when the client closes the connection.
        using Raw raw = new(s =>
        {
            byte[] b = new byte[4096];
            while (s.Receive(b) > 0)
            {
            }
            Interlocked.Exchange(ref closedAt, sw.ElapsedMilliseconds);
        });
        CaptureLogger logs = new();
        await using Client client = NewClient("https://127.0.0.1:" + raw.Port.ToString(CultureInfo.InvariantCulture), checkTimeoutMs: 300,
            logTimeoutMs: 300, logs: logs);
        sw.Start();
        CheckResult r = await client.CheckAsync(Fixtures.SampleEvent());
        AssertBounded(sw, 300);
        Assert.True(r.FailedOpen);
        Assert.Equal(1, logs.FailedOpen("TimeoutError"));
        Assert.True(Fixtures.WaitFor(TimeSpan.FromSeconds(3), () => Interlocked.Read(ref closedAt) >= 0), "the stalled connection was not abandoned");
        Assert.True(Interlocked.Read(ref closedAt) < 300 + 400, closedAt + " ms to abandon the connection");
    }

    [Fact]
    public async Task ARefusedConnectionIsANetworkError()
    {
        string url = Stub.ClosedPortUrl();
        CaptureLogger logs = new();
        await using Client client = NewClient(url, failOpen: false, logs: logs);
        NetworkException e = await Assert.ThrowsAsync<NetworkException>(() => client.CheckAsync(Fixtures.SampleEvent()));
        Assert.StartsWith("network error calling " + url + ": HttpRequestException", e.Message, StringComparison.Ordinal);
        Assert.Contains("ConnectionRefused", e.Message, StringComparison.Ordinal);
        await using Client open = NewClient(url);
        Assert.True((await open.CheckAsync(Fixtures.SampleEvent())).FailedOpen);
    }

    [Fact]
    public async Task ANameThatDoesNotResolveIsANetworkError()
    {
        await using Client client = NewClient("http://signalgate-oss-test.invalid:8080", failOpen: false);
        NetworkException e = await Assert.ThrowsAsync<NetworkException>(() => client.CheckAsync(Fixtures.SampleEvent()));
        Assert.StartsWith("network error calling http://signalgate-oss-test.invalid:8080: HttpRequestException", e.Message, StringComparison.Ordinal);
    }

    /// <summary>
    /// A 3xx is never followed: the check throws REDIRECT_REFUSED with the
    /// hint, the log is rejected at once, and the target of the Location
    /// header never gets a request (so never the API key).
    /// </summary>
    [Theory]
    [InlineData(301)]
    [InlineData(302)]
    [InlineData(303)]
    [InlineData(307)]
    [InlineData(308)]
    public async Task ARedirectIsNeverFollowed(int status)
    {
        using Stub target = new(Stub.CheckOrLog);
        using Stub s = new((r, n) => Stub.Raw(status, [new("Location", target.Url + r.Path)], "moved"));
        await using (Client client = NewClient(s.Url))
        {
            ServerException e = await Assert.ThrowsAsync<ServerException>(() => client.CheckAsync(Fixtures.SampleEvent()));
            Assert.Equal(("REDIRECT_REFUSED", status, Constants.BaseUrlHint), (e.Code, e.StatusCode, e.Hint));
        }
        await using (Client client = NewClient(s.Url))
        {
            client.Log(Fixtures.SampleEvent());
            Assert.True(Fixtures.WaitFor(TimeSpan.FromSeconds(5), () => Fixtures.Dropped(client.Metrics()) == 1));
            Assert.Equal(1, client.Metrics().Get("log_dropped_total", new Dictionary<string, string> { ["reason"] = "rejected" }));
        }
        Assert.Equal(2, s.Count);
        Assert.Equal(0, target.Count);
    }

    /// <summary>The client asks for identity and never inflates: a gzip answer is malformed, its compressed bytes read as they came.</summary>
    [Fact]
    public async Task ACompressedAnswerIsNotInflated()
    {
        using MemoryStream zipped = new();
        using (GZipStream z = new(zipped, CompressionLevel.Optimal, leaveOpen: true))
        {
            z.Write(Encoding.UTF8.GetBytes(VerdictBody));
        }
        byte[] gz = zipped.ToArray();
        using Stub s = new((r, n) => new Stub.Answer(200, [new("Content-Type", "application/json"), new("Content-Encoding", "gzip")], gz));
        CaptureLogger logs = new();
        await using Client client = NewClient(s.Url, logs: logs);
        CheckResult r = await client.CheckAsync(Fixtures.SampleEvent());
        Assert.True(r.FailedOpen);
        Assert.Equal(1, logs.FailedOpen("MalformedResponse"));
        Assert.Equal("identity", s.Requests()[0].Header("Accept-Encoding"));
        HttpTransport t = new(Fixtures.TestApiKey, Constants.UserAgent());
        HttpResponse a = await t.PostAsync(s.Url + "/v1/check", new byte[] { 0x7b, 0x7d }, new PostOptions("r1", TimeSpan.FromSeconds(2)), default);
        Assert.Equal(gz, a.Body!.Value.ToArray());
        t.Dispose();
    }

    /// <summary>The request line and every header the transport sends, and none it must not.</summary>
    [Fact]
    public async Task TheRequestHeaders()
    {
        ConcurrentQueue<string> heads = new();
        using Raw raw = new(s =>
        {
            while (true)
            {
                string req = Raw.ReadRequest(s);
                if (req.Length == 0)
                {
                    return;
                }
                heads.Enqueue(req);
                Raw.Write(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: a=b\r\nContent-Length: "
                    + VerdictBody.Length.ToString(CultureInfo.InvariantCulture) + "\r\n\r\n" + VerdictBody);
            }
        });
        await using Client client = NewClient(raw.Url + "/base");
        using (Activity act = new("test-activity"))
        {
            _ = act.Start();
            Assert.True((await client.CheckAsync(Fixtures.SampleEvent())).IsBlock);
            Assert.True((await client.CheckAsync(Fixtures.SampleEvent())).IsBlock);
        }
        string[] all = [.. heads];
        Assert.Equal(2, all.Length);
        foreach (string head in all)
        {
            string[] lines = head[..head.IndexOf("\r\n\r\n", StringComparison.Ordinal)].Split("\r\n");
            Assert.Equal("POST /base/v1/check HTTP/1.1", lines[0]);
            Dictionary<string, string> h = lines.Skip(1).ToDictionary(l => l[..l.IndexOf(':', StringComparison.Ordinal)],
                l => l[(l.IndexOf(':', StringComparison.Ordinal) + 1)..].Trim(), StringComparer.OrdinalIgnoreCase);
            Assert.Equal("Bearer " + Fixtures.TestApiKey, h["Authorization"]);
            Assert.Equal("application/json", h["Content-Type"]);
            Assert.Equal("application/json", h["Accept"]);
            Assert.Equal("identity", h["Accept-Encoding"]);
            Assert.Matches("^" + Regex.Escape(Constants.SdkName + "/" + Constants.SdkVersion) + @" \(dotnet/[0-9]+\.[0-9]+\.[0-9]+[^ ;()]*; [a-z0-9._-]+\)$", h["User-Agent"]);
            Assert.Matches(Fixtures.RequestIdForm, h["X-Request-Id"]);
            Assert.Equal("127.0.0.1:" + raw.Port.ToString(CultureInfo.InvariantCulture), h["Host"]);
            // The fixture's forbidden headers are ContractTest's; these are
            // the runtime's own that the transport turns off.
            foreach (string absent in new[] { "traceparent", "tracestate", "Request-Id", "Cookie", "Expect", "Proxy-Authorization", "Transfer-Encoding" })
            {
                Assert.False(h.ContainsKey(absent), absent + " was sent");
            }
            Assert.Equal(h.Count, h.Keys.Distinct(StringComparer.OrdinalIgnoreCase).Count());
        }
        Assert.Equal(Constants.OsToken(), Regex.Match(Constants.UserAgent(), "; ([^)]+)\\)$").Groups[1].Value);
        Assert.Contains(Constants.OsToken(), new[] { "darwin", "linux", "windows", "freebsd" });
    }

    /// <summary>
    /// A server that closes each connection soon after it answers (an idle
    /// timeout racing the next request): every check reaches it at most once,
    /// never resent with the same X-Request-Id, and a check that met a closed
    /// connection fails open as a network error.
    /// </summary>
    [Fact]
    public async Task OneAttemptPerCheckWhenTheServerClosesIdleConnections()
    {
        ConcurrentQueue<string> ids = new();
        using Raw raw = new(s =>
        {
            string req = Raw.ReadRequest(s);
            Match m = Regex.Match(req, "X-Request-Id: ([^\r]+)", RegexOptions.IgnoreCase);
            ids.Enqueue(m.Groups[1].Value);
            Raw.Write(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                + VerdictBody.Length.ToString(CultureInfo.InvariantCulture) + "\r\n\r\n" + VerdictBody);
            Thread.Sleep(3);
            s.Close();
        });
        CaptureLogger logs = new();
        await using Client client = NewClient(raw.Url, logs: logs);
        int checks = 80;
        int answered = 0;
        for (int i = 0; i < checks; i++)
        {
            CheckResult r = await client.CheckAsync(Fixtures.SampleEvent());
            answered += r.FailedOpen ? 0 : 1;
            await Task.Delay(i % 6);
        }
        string[] seen = [.. ids];
        Assert.Equal(seen.Length, seen.Distinct().Count());
        Assert.True(seen.Length <= checks, seen.Length + " requests for " + checks + " checks");
        // The server answers every request it reads, so a check it received
        // was answered, and a check it never received failed open.
        Assert.Equal(seen.Length, answered);
        Assert.Equal(checks - answered, client.Metrics().Get("check_failed_open_total"));
        Assert.Equal(checks - answered, logs.FailedOpen("NetworkError"));
    }

    /// <summary>Each log attempt has its own deadline over the body: a 503 whose body dribbles is retried, each attempt cut at its deadline.</summary>
    [Fact]
    public async Task TheLogDeadlineCoversTheBody()
    {
        int requests = 0;
        using Raw raw = new(s =>
        {
            while (true)
            {
                if (Raw.ReadRequest(s).Length == 0)
                {
                    return;
                }
                _ = Interlocked.Increment(ref requests);
                Raw.Write(s, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 500\r\n\r\n");
                Raw.Dribble(s, new string('x', 500), 20);
            }
        });
        await using Client client = NewClient(raw.Url, logTimeoutMs: 200, retries: 1);
        Stopwatch sw = Stopwatch.StartNew();
        client.Log(Fixtures.SampleEvent());
        Assert.True(Fixtures.WaitFor(TimeSpan.FromSeconds(5), () => Fixtures.Dropped(client.Metrics()) == 1));
        Assert.True(sw.ElapsedMilliseconds < (2 * (200 + SlackMs)) + 100, sw.ElapsedMilliseconds + " ms for two attempts of 200 ms");
        Assert.Equal(1, client.Metrics().Get("log_dropped_total", new Dictionary<string, string> { ["reason"] = "retry_exhausted" }));
        Assert.Equal(2, Volatile.Read(ref requests));
    }

    /// <summary>A close at its deadline aborts the real attempt in flight: the server sees its connection closed, the event counted closed.</summary>
    [Fact]
    public async Task CloseAbortsTheRealAttemptInFlight()
    {
        using Raw raw = new(s =>
        {
            _ = Raw.ReadRequest(s);
            Thread.Sleep(30_000);
        });
        Client client = NewClient(raw.Url, logTimeoutMs: 60_000);
        client.Log(Fixtures.SampleEvent());
        Assert.True(Fixtures.WaitFor(TimeSpan.FromSeconds(5), () => raw.Sockets().Count == 1));
        Thread.Sleep(50);
        Stopwatch sw = Stopwatch.StartNew();
        await client.CloseAsync(TimeSpan.FromMilliseconds(150));
        Assert.True(sw.ElapsedMilliseconds < 150 + 100 + 50, sw.ElapsedMilliseconds + " ms");
        Assert.Equal(1, client.Metrics().Get("log_dropped_total", new Dictionary<string, string> { ["reason"] = "closed" }));
        Assert.True(Fixtures.WaitFor(TimeSpan.FromSeconds(2), () => Raw.PeerClosed(raw.Sockets()[0])), "the attempt's connection stayed open");
    }

    /// <summary>An answer of 8 MiB is read only to the cap: a 2xx is malformed, a 4xx has no code, quickly.</summary>
    [Fact]
    public async Task AnAnswerIsCutAtTheCap()
    {
        byte[] big = Encoding.ASCII.GetBytes("{\"ok\":false,\"error\":{\"code\":\"X\",\"message\":\"" + new string('y', 8 * 1024 * 1024) + "\"}}");
        using Stub s = new((r, n) => new Stub.Answer(n == 1 ? 200 : 400, [new("Content-Type", "application/json")], big));
        CaptureLogger logs = new();
        await using Client client = NewClient(s.Url, logs: logs);
        Stopwatch sw = Stopwatch.StartNew();
        CheckResult r = await client.CheckAsync(Fixtures.SampleEvent());
        Assert.True(r.FailedOpen);
        Assert.Equal(1, logs.FailedOpen("MalformedResponse"));
        ServerException e = await Assert.ThrowsAsync<ServerException>(() => client.CheckAsync(Fixtures.SampleEvent()));
        Assert.Equal(("", 400), (e.Code, e.StatusCode));
        Assert.True(sw.ElapsedMilliseconds < 2000, sw.ElapsedMilliseconds + " ms");
        HttpTransport t = new(Fixtures.TestApiKey, Constants.UserAgent());
        HttpResponse a = await t.PostAsync(s.Url + "/v1/check", new byte[] { 0x7b, 0x7d }, new PostOptions("r1", TimeSpan.FromSeconds(2)), default);
        Assert.True(a.Truncated);
        Assert.Null(a.Body);
        t.Dispose();
    }

    /// <summary>An HTTP/1.0 answer framed by the close of its connection is read whole.</summary>
    [Fact]
    public async Task AnAnswerFramedByTheCloseIsRead()
    {
        using Raw raw = new(s =>
        {
            _ = Raw.ReadRequest(s);
            Raw.Write(s, "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nX-Request-Id: req-10\r\n\r\n" + VerdictBody);
            s.Shutdown(SocketShutdown.Send);
            Thread.Sleep(100);
            s.Close();
        });
        await using Client client = NewClient(raw.Url);
        CheckResult r = await client.CheckAsync(Fixtures.SampleEvent());
        Assert.Equal(("block", false, "req-10"), (r.Action, r.FailedOpen, r.RequestId));
    }

    private const string NoIpv6Loopback = "needs the IPv6 loopback ::1";

    /// <summary>
    /// Whether this host can listen on the IPv6 loopback [::1], probed once
    /// per process. A host or container with IPv6 turned off cannot, and the
    /// tests that listen on or connect to [::1] skip there.
    /// </summary>
    private static readonly Lazy<bool> HasIpv6Loopback = new(() =>
    {
        try
        {
            using Socket s = new(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp);
            s.Bind(new IPEndPoint(IPAddress.IPv6Loopback, 0));
            s.Listen(1);
            return true;
        }
        catch (SocketException)
        {
            return false;
        }
    });

    /// <summary>
    /// A listener on [::1] whose accept queue is full, so the SYN of every
    /// new connect to it is dropped (on Windows the connect is refused only
    /// after about 2 s of retries), sharing its port with a stub on 127.0.0.1
    /// (or on a port of its own when given 0). A test that makes one skips on
    /// a host that cannot listen on [::1] or that resets a connect to a full
    /// accept queue.
    /// </summary>
    private sealed class Ipv6Blackhole : IDisposable
    {
        private const string NoBlackhole = "needs a full loopback accept queue that leaves a new connect pending, and this host resets such a connect";

        /// <summary>
        /// Whether this host resets a connect to a full loopback accept queue
        /// instead of leaving it pending, probed once per process: it does
        /// when none of 64 connects, made one at a time to a [::1] listener
        /// with a backlog of 1, is still pending after 100 ms, the wait the
        /// constructor takes for a full queue. Such a host (macOS 27 is one)
        /// resets each connect past the queue at once or just after it
        /// completes, so a path through the queue fails at once instead of
        /// dropping packets. It runs only where this host can listen on
        /// [::1]; should its listen fail all the same, the constructor's own
        /// listen reports it.
        /// </summary>
        private static readonly Lazy<bool> ResetsAFullQueue = new(() =>
        {
            using Socket listener = new(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                listener.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.IPv6Only, true);
                listener.Bind(new IPEndPoint(IPAddress.IPv6Loopback, 0));
                listener.Listen(1);
            }
            catch (SocketException)
            {
                return false;
            }
            List<Socket> connects = [];
            try
            {
                for (int i = 0; i < 64; i++)
                {
                    Socket c = new(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp);
                    connects.Add(c);
                    if (!c.BeginConnect(listener.LocalEndPoint!, null, null).AsyncWaitHandle.WaitOne(100))
                    {
                        return false;
                    }
                }
                return true;
            }
            finally
            {
                foreach (Socket c in connects)
                {
                    c.Dispose();
                }
            }
        });

        private readonly Socket _listener;
        private readonly List<Socket> _fillers = [];

        internal Ipv6Blackhole(int port)
        {
            Assert.SkipUnless(HasIpv6Loopback.Value, NoIpv6Loopback);
            Assert.SkipWhen(ResetsAFullQueue.Value, NoBlackhole);
            _listener = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                _listener.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.IPv6Only, true);
                _listener.Bind(new IPEndPoint(IPAddress.IPv6Loopback, port));
                _listener.Listen(1);
            }
            catch (SocketException e)
            {
                _listener.Dispose();
                throw new FixtureException("this host cannot listen on [::1]:" + port + " (" + e.SocketErrorCode + "): the dual-stack tests need the IPv6 loopback", e);
            }
            Port = ((IPEndPoint)_listener.LocalEndPoint!).Port;
            for (int i = 0; i < 64; i++)
            {
                Socket f = new(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp);
                IAsyncResult ar = f.BeginConnect(new IPEndPoint(IPAddress.IPv6Loopback, Port), null, null);
                if (!ar.AsyncWaitHandle.WaitOne(100) || !f.Connected)
                {
                    f.Dispose();
                    return;
                }
                _fillers.Add(f);
            }
            Dispose();
            throw new FixtureException("the accept queue of the [::1] listener never filled");
        }

        /// <summary>The listener's port.</summary>
        internal int Port { get; }

        public void Dispose()
        {
            foreach (Socket f in _fillers)
            {
                f.Dispose();
            }
            _listener.Dispose();
        }
    }

    private static HttpTransport Resolving(params IPAddress[] addrs) =>
        new(Fixtures.TestApiKey, Constants.UserAgent(), 3000) { Resolve = (host, ct) => Task.FromResult(addrs) };

    /// <summary>
    /// A name whose IPv6 path drops packets is reached over IPv4: the IPv4
    /// connect starts 300 ms after the IPv6 one, within any deadline above it,
    /// and the log of the default timeout is delivered.
    /// </summary>
    [Theory]
    [InlineData(500)]
    [InlineData(1000)]
    [InlineData(3000)]
    public async Task ANameWhoseIPv6PathDropsPacketsIsReachedOverIPv4(int budgetMs)
    {
        using Stub s = new(Stub.CheckOrLog);
        using Ipv6Blackhole hole = new(s.Port);
        using HttpTransport t = Resolving(IPAddress.IPv6Loopback, IPAddress.Loopback);
        await using Client client = NewClient("http://dual.test:" + s.Port.ToString(CultureInfo.InvariantCulture), checkTimeoutMs: budgetMs, transport: t);
        Stopwatch sw = Stopwatch.StartNew();
        CheckResult r = await client.CheckAsync(Fixtures.SampleEvent());
        Assert.False(r.FailedOpen, "the check failed open after " + sw.ElapsedMilliseconds + " ms");
        Assert.True(sw.ElapsedMilliseconds >= 290 && sw.ElapsedMilliseconds < 300 + 500, sw.ElapsedMilliseconds + " ms");
        Assert.Equal("dual.test:" + s.Port.ToString(CultureInfo.InvariantCulture), s.Requests()[0].Header("Host"));
    }

    [Fact]
    public async Task ALogWithItsDefaultTimeoutIsDeliveredOverIPv4()
    {
        using Stub s = new(Stub.CheckOrLog);
        using Ipv6Blackhole hole = new(s.Port);
        using HttpTransport t = Resolving(IPAddress.IPv6Loopback, IPAddress.Loopback);
        await using Client client = NewClient("http://dual.test:" + s.Port.ToString(CultureInfo.InvariantCulture), transport: t);
        client.Log(Fixtures.SampleEvent());
        Assert.True(Fixtures.WaitFor(TimeSpan.FromSeconds(3), () => s.Count == 1), client.Metrics().ToString());
        await client.CloseAsync(TimeSpan.FromSeconds(2));
        Assert.Equal(1, s.Count);
        Assert.Equal(0, Fixtures.Dropped(client.Metrics()));
    }

    /// <summary>
    /// When the first family fails at once, the other starts at once, not
    /// 300 ms later. The first address is [::] on the stub's port, where
    /// only the IPv4 stub listens: Linux and macOS connect it to [::1],
    /// which refuses at once, and Windows refuses the address itself at once
    /// (WSAEADDRNOTAVAIL), where a refused connect to [::1] would fail only
    /// after the system has retried its SYN, about 2 s later. So on every
    /// system the other family must start at once. A host with no [::1]
    /// fails that connect at once too, so the test runs there as well.
    /// </summary>
    [Fact]
    public async Task TheOtherFamilyStartsAtOnceWhenTheFirstHasFailed()
    {
        using Stub s = new(Stub.CheckOrLog);
        using HttpTransport t = Resolving(IPAddress.IPv6Any, IPAddress.Loopback);
        await using Client client = NewClient("http://dual.test:" + s.Port.ToString(CultureInfo.InvariantCulture), transport: t);
        Stopwatch sw = Stopwatch.StartNew();
        CheckResult r = await client.CheckAsync(Fixtures.SampleEvent());
        Assert.False(r.FailedOpen);
        Assert.True(sw.ElapsedMilliseconds < 250, sw.ElapsedMilliseconds + " ms");
    }

    /// <summary>IPv4 first: the IPv6 address is the fallback, and a working first family never waits for it.</summary>
    [Fact]
    public async Task TheFirstAddressFamilyIsTriedFirst()
    {
        using Stub s = new(Stub.CheckOrLog);
        using Ipv6Blackhole hole = new(s.Port);
        using HttpTransport t = Resolving(IPAddress.Loopback, IPAddress.IPv6Loopback);
        await using Client client = NewClient("http://dual.test:" + s.Port.ToString(CultureInfo.InvariantCulture), transport: t);
        Stopwatch sw = Stopwatch.StartNew();
        Assert.False((await client.CheckAsync(Fixtures.SampleEvent())).FailedOpen);
        Assert.True(sw.ElapsedMilliseconds < 250, sw.ElapsedMilliseconds + " ms");
    }

    /// <summary>
    /// Both families failing reports the first family's error, within the
    /// deadline (on Windows, after its SYN retries). The first family is
    /// [::1], whose refusal is the error reported, so the test skips on a
    /// host that cannot listen on [::1].
    /// </summary>
    [Fact]
    public async Task BothFamiliesFailingReportsTheFirstFamilysError()
    {
        Assert.SkipUnless(HasIpv6Loopback.Value, NoIpv6Loopback);
        string closed = Stub.ClosedPortUrl();
        int port = new Uri(closed).Port;
        int timeout = OperatingSystem.IsWindows() ? 6000 : 1000;
        using HttpTransport t = new(Fixtures.TestApiKey, Constants.UserAgent(), timeout) { Resolve = (host, ct) => Task.FromResult(new[] { IPAddress.IPv6Loopback, IPAddress.Loopback }) };
        await using Client client = NewClient("http://dual.test:" + port.ToString(CultureInfo.InvariantCulture), failOpen: false, checkTimeoutMs: timeout, transport: t);
        Stopwatch sw = Stopwatch.StartNew();
        NetworkException e = await Assert.ThrowsAsync<NetworkException>(() => client.CheckAsync(Fixtures.SampleEvent()));
        Assert.Contains("ConnectionRefused", e.Message, StringComparison.Ordinal);
        AssertBounded(sw, timeout);
    }

    /// <summary>
    /// A resolver that does not answer holds a check no longer than its
    /// deadline, whether it honours its cancellation token (the lookup ends
    /// with the attempt) or not (the attempt ends anyway, and the lookup is
    /// left to end on its own).
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AResolverThatDoesNotAnswerIsBoundedByTheDeadline(bool cooperative)
    {
        TaskCompletionSource<IPAddress[]> never = new(TaskCreationOptions.RunContinuationsAsynchronously);
        bool cancelled = false;
        using HttpTransport t = new(Fixtures.TestApiKey, Constants.UserAgent(), 300)
        {
            Resolve = async (host, ct) =>
            {
                if (!cooperative)
                {
                    return await never.Task;
                }
                try
                {
                    await Task.Delay(Timeout.Infinite, ct);
                }
                catch (OperationCanceledException)
                {
                    cancelled = true;
                    throw;
                }
                return [];
            },
        };
        CaptureLogger logs = new();
        await using Client client = NewClient("http://stalled.test:8080", checkTimeoutMs: 300, logs: logs, transport: t);
        Stopwatch sw = Stopwatch.StartNew();
        CheckResult r = await client.CheckAsync(Fixtures.SampleEvent());
        AssertBounded(sw, 300);
        Assert.True(r.FailedOpen);
        Assert.Equal(1, logs.FailedOpen("TimeoutError"));
        if (cooperative)
        {
            Assert.True(Fixtures.WaitFor(TimeSpan.FromSeconds(2), () => Volatile.Read(ref cancelled)), "the lookup outlived the attempt");
        }
        never.SetResult([]);
    }

    /// <summary>
    /// A TCP connect or a name lookup still pending at the deadline is a
    /// timeout every time, whichever of the attempt's own timer and the
    /// connection set-up's fires first: a connect to a full accept queue
    /// through the client's own transport (whose connect timeout is then the
    /// check's deadline) and a resolver that honours its token, each many
    /// times in one warm process, read from the DEBUG line of the check that
    /// failed open.
    /// </summary>
    [Theory]
    [InlineData("connect")]
    [InlineData("lookup")]
    public async Task ASetUpCutByTheDeadlineIsATimeoutEveryTime(string stall)
    {
        const int Rounds = 40;
        const int TimeoutMs = 60;
        using Ipv6Blackhole? hole = stall == "connect" ? new(0) : null;
        List<string> others = [];
        for (int i = 0; i < Rounds; i++)
        {
            using HttpTransport? t = hole is null
                ? new(Fixtures.TestApiKey, Constants.UserAgent(), TimeoutMs)
                {
                    Resolve = async (host, ct) =>
                    {
                        await Task.Delay(Timeout.Infinite, ct);
                        return [];
                    },
                }
                : null;
            string url = hole is null ? "http://stalled.test:8080" : "http://[::1]:" + hole.Port.ToString(CultureInfo.InvariantCulture);
            CaptureLogger logs = new();
            await using Client client = NewClient(url, checkTimeoutMs: TimeoutMs, logTimeoutMs: TimeoutMs, logs: logs, transport: t);
            Stopwatch sw = Stopwatch.StartNew();
            CheckResult r = await client.CheckAsync(Fixtures.SampleEvent());
            long ms = sw.ElapsedMilliseconds;
            if (!r.FailedOpen)
            {
                others.Add(i + ": answered");
            }
            else if (logs.FailedOpen("TimeoutError") != 1 || logs.Count("DEBUG") != 1)
            {
                others.Add(i + ": after " + ms + " ms: " + logs.Dump());
            }
            AssertBounded(sw, TimeoutMs);
        }
        Assert.True(others.Count == 0, others.Count + " of " + Rounds + " were not a timeout:\n" + string.Join("\n", others));
    }

    /// <summary>
    /// The time left until a deadline is exact however far away it is, at
    /// any Stopwatch frequency (a product of the Stopwatch ticks left and
    /// TimeSpan.TicksPerSecond leaves a long past about 922 s at the 1 GHz of
    /// Linux and macOS, and past about 25.6 h at 10 MHz), is never negative,
    /// and is at most int.MaxValue ms, the longest wait a timer takes.
    /// </summary>
    [Fact]
    public void TheTimeLeftOfAFarDeadlineIsExact()
    {
        foreach (long seconds in new long[] { 1, 921, 923, 1000, 1845, 2000, 100_000, 2_000_000 })
        {
            TimeSpan want = TimeSpan.FromSeconds(seconds);
            TimeSpan left = Dialer.Remaining(Dialer.DeadlineAfter(want));
            Assert.True(left <= want && left > want - TimeSpan.FromSeconds(1), left + " left of a deadline " + want + " away");
        }
        TimeSpan most = TimeSpan.FromMilliseconds(int.MaxValue);
        Assert.Equal(most, Dialer.Remaining(Dialer.DeadlineAfter(TimeSpan.FromDays(30))));
        Assert.Equal(most, Dialer.Remaining(long.MaxValue));
        Assert.Equal(TimeSpan.Zero, Dialer.Remaining(Stopwatch.GetTimestamp() - Stopwatch.Frequency));
        Assert.Equal(TimeSpan.Zero, Dialer.Remaining(long.MinValue));
        Assert.Equal(TimeSpan.FromMilliseconds(1500), Dialer.Span(Stopwatch.Frequency * 3 / 2));
        Assert.Equal(TimeSpan.FromSeconds(1000), Dialer.Span(Stopwatch.Frequency * 1000));
    }

    /// <summary>
    /// Every check and log timeout the client accepts is honoured, up to
    /// int.MaxValue ms: against a server that answers at once, with fail-open
    /// off and no log retry, a log event is delivered and a check gets its
    /// verdict, each over a connection of its own (by an address and by a
    /// name the transport looks up), and the close of the default deadline,
    /// five times the log timeout cut to int.MaxValue ms, ends at once.
    /// </summary>
    [Theory]
    [InlineData(930_000, false)]
    [InlineData(1_000_000, false)]
    [InlineData(100_000_000, false)]
    [InlineData(int.MaxValue, false)]
    [InlineData(1_000_000, true)]
    [InlineData(int.MaxValue, true)]
    public async Task ALongTimeoutIsHonoured(int timeoutMs, bool named)
    {
        using Stub s = new((r, n) => Stub.CheckOrLog(r, n) with { Close = true });
        bool lookupCut = false;
        using HttpTransport? t = named
            ? new(Fixtures.TestApiKey, Constants.UserAgent(), timeoutMs)
            {
                Resolve = async (host, ct) =>
                {
                    try
                    {
                        await Task.Delay(10, ct);
                    }
                    catch (OperationCanceledException)
                    {
                        Volatile.Write(ref lookupCut, true);
                        throw;
                    }
                    return [IPAddress.Loopback];
                },
            }
            : null;
        string url = named ? "http://far.test:" + s.Port.ToString(CultureInfo.InvariantCulture) : s.Url;
        Client client = NewClient(url, checkTimeoutMs: timeoutMs, logTimeoutMs: timeoutMs, failOpen: false, transport: t, retries: 0);
        try
        {
            client.Log(Fixtures.SampleEvent());
            Assert.True(Fixtures.WaitFor(TimeSpan.FromSeconds(5), () => s.Count == 1), client.Metrics().ToString());
            CheckResult r = await client.CheckAsync(Fixtures.SampleEvent());
            Assert.False(r.FailedOpen);
            Assert.Equal("block", r.Action);
            Assert.Equal(2, s.Count);
            Assert.Equal(2, s.Connections);
            Assert.False(Volatile.Read(ref lookupCut), "a lookup was cancelled at once");
        }
        finally
        {
            Stopwatch sw = Stopwatch.StartNew();
            await client.CloseAsync();
            Assert.True(sw.ElapsedMilliseconds < 1000, sw.ElapsedMilliseconds + " ms to close an empty queue");
        }
        Assert.Equal(0, Fixtures.Dropped(client.Metrics()));
    }

    /// <summary>Each address of one family gets its share of the time left: a first IPv4 address that drops packets leaves the second its turn.</summary>
    [Fact]
    public async Task EachAddressOfOneFamilyGetsItsShare()
    {
        using Stub s = new(Stub.CheckOrLog);
        // 192.0.2.1 (TEST-NET-1) is never routed: its connect hangs or fails.
        using HttpTransport t = Resolving(IPAddress.Parse("192.0.2.1"), IPAddress.Loopback);
        await using Client client = NewClient("http://dual.test:" + s.Port.ToString(CultureInfo.InvariantCulture), checkTimeoutMs: 3000, transport: t);
        Stopwatch sw = Stopwatch.StartNew();
        CheckResult r = await client.CheckAsync(Fixtures.SampleEvent());
        Assert.False(r.FailedOpen, "after " + sw.ElapsedMilliseconds + " ms");
        Assert.True(sw.ElapsedMilliseconds < 2900, sw.ElapsedMilliseconds + " ms");
    }

    /// <summary>
    /// A system proxy's lookup (WinINet's auto-detection or a PAC script on
    /// Windows, a PAC URL on macOS) runs before the attempt's deadline can
    /// cut it, since the runtime asks the proxy synchronously; the check
    /// still ends at the client's backstop, the timeout plus 100 ms, failed
    /// open as a TimeoutError (the README records it).
    /// The runtime asks the proxy before its first await, so the client starts
    /// each attempt on a pool thread: two checks, since only the first
    /// request (which builds the runtime's handler) can yield before the
    /// lookup without that.
    /// </summary>
    [Fact]
    public void ASlowSystemProxyLookupEndsAtTheBackstop()
    {
        (int code, string output, string error) = Child.Run(["slowproxy", "http://signalgate-oss-test.invalid:8080", "300"],
            new Dictionary<string, string?>(), TimeSpan.FromSeconds(30));
        Assert.True(code == 0, output + error);
        MatchCollection m = Regex.Matches(output, "^check action=allow failedOpen=True timeouts=([0-9]+) lookups=([0-9]+) ms=([0-9]+)\r?$",
            RegexOptions.Multiline);
        Assert.True(m.Count == 2, output + error);
        for (int i = 0; i < 2; i++)
        {
            string n = (i + 1).ToString(CultureInfo.InvariantCulture);
            Assert.True(m[i].Groups[1].Value == n && m[i].Groups[2].Value == n, output);
            Assert.True(int.Parse(m[i].Groups[3].Value, CultureInfo.InvariantCulture) < 300 + Constants.BackstopMs + 3 * SlackMs, output);
        }
    }

    /// <summary>
    /// The runtime's default proxy, read from the process's environment
    /// (once per process, so each case runs in a child process): HTTP_PROXY
    /// sends a check through the proxy, NO_PROXY, a CGI process and a
    /// loopback server go direct, and a proxy that never answers is bounded
    /// by the deadline.
    /// </summary>
    [Fact]
    public void TheProxyOfTheEnvironmentIsUsed()
    {
        using Stub proxy = new((r, n) => Stub.Verdict(r, "block"));
        using Stub direct = new((r, n) => Stub.Verdict(r, "dry_run_block"));
        string p = proxy.Url;
        (int code, string output, string error) = Child.Run(["check", "http://signalgate.test:8080/sg"], new Dictionary<string, string?> { ["HTTP_PROXY"] = p }, TimeSpan.FromSeconds(30));
        Assert.True(code == 0, output + error);
        Assert.StartsWith("check action=block failedOpen=False", output, StringComparison.Ordinal);
        Assert.Equal("http://signalgate.test:8080/sg/v1/check", proxy.Requests()[0].Path);
        Assert.Equal("Bearer " + Fixtures.TestApiKey, proxy.Requests()[0].Header("Authorization"));

        (code, output, error) = Child.Run(["check", "http://signalgate.test:8080", "500"],
            new Dictionary<string, string?> { ["http_proxy"] = p, ["NO_PROXY"] = "signalgate.test" }, TimeSpan.FromSeconds(30));
        Assert.True(code == 0, output + error);
        Assert.StartsWith("check action=allow failedOpen=True", output, StringComparison.Ordinal);
        Assert.Equal(1, proxy.Count);

        // In a CGI process (REQUEST_METHOD set), where a request's Proxy
        // header becomes HTTP_PROXY, an http server is called directly,
        // whatever the case of the variable.
        foreach (string name in new[] { "HTTP_PROXY", "http_proxy" })
        {
            (code, output, error) = Child.Run(["check", "http://signalgate.test:8080", "500"],
                new Dictionary<string, string?> { [name] = p, ["REQUEST_METHOD"] = "GET" }, TimeSpan.FromSeconds(30));
            Assert.True(code == 0, output + error);
            Assert.StartsWith("check action=allow failedOpen=True", output, StringComparison.Ordinal);
            Assert.Equal(1, proxy.Count);
        }

        (code, output, error) = Child.Run(["check", direct.Url], new Dictionary<string, string?> { ["HTTP_PROXY"] = Stub.ClosedPortUrl() }, TimeSpan.FromSeconds(30));
        Assert.True(code == 0, output + error);
        Assert.StartsWith("check action=dry_run_block failedOpen=False", output, StringComparison.Ordinal);
        Assert.Equal(1, direct.Count);

        using Raw silent = new(s =>
        {
            _ = Raw.ReadRequest(s);
            Thread.Sleep(10_000);
        });
        (code, output, error) = Child.Run(["check", "http://signalgate.test:8080", "300"], new Dictionary<string, string?> { ["HTTP_PROXY"] = silent.Url },
            TimeSpan.FromSeconds(30));
        Assert.True(code == 0, output + error);
        Match m = Regex.Match(output, "^check action=allow failedOpen=True ms=([0-9]+)");
        Assert.True(m.Success, output);
        Assert.True(int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture) < 300 + SlackMs, output);
    }
}
