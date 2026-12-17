using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Xunit;

namespace SignalGate.Oss.Tests;

/// <summary>Building a client: the base URL rule, the key, the options, the INFO line and the default logger.</summary>
public sealed class ConfigTest
{
    private static ConfigException Refused(string? baseUrl, string? apiKey = Fixtures.TestApiKey, ClientOptions? options = null)
    {
        CaptureLogger logs = new();
        ClientOptions o = options is null
            ? new ClientOptions { Logger = logs }
            : new ClientOptions
            {
                Logger = logs,
                CheckTimeoutMs = options.CheckTimeoutMs,
                LogTimeoutMs = options.LogTimeoutMs,
                LogQueueCapacity = options.LogQueueCapacity,
                LogMaxRetries = options.LogMaxRetries,
                LogRetryBaseMs = options.LogRetryBaseMs,
            };
        ConfigException e = Assert.Throws<ConfigException>(() => new Client(baseUrl!, apiKey!, o).Dispose());
        Assert.Empty(logs.Lines());
        return e;
    }

    private static string Origin(string baseUrl)
    {
        CaptureLogger logs = new();
        using Client c = new(baseUrl, Fixtures.TestApiKey, new ClientOptions { Logger = logs });
        List<CaptureLogger.Line> lines = logs.Lines();
        Assert.Single(lines);
        string text = lines[0].Text;
        Assert.StartsWith("signalgate-oss: client ready server=", text, StringComparison.Ordinal);
        return text["signalgate-oss: client ready server=".Length..text.IndexOf(" version=", StringComparison.Ordinal)];
    }

    /// <summary>The base URL is required: there is no default host to fall back to.</summary>
    [Fact]
    public void AnEmptyBaseUrlIsRefused()
    {
        foreach (string? u in new[] { null, "", "   ", "\t\n" })
        {
            Assert.Equal("base_url must be a non-empty string", Refused(u).Message);
        }
    }

    [Theory]
    [InlineData("localhost:8080")]
    [InlineData("ftp://localhost:8080")]
    [InlineData("http://")]
    [InlineData("http://:8080")]
    [InlineData("/v1")]
    [InlineData("http:host")]
    [InlineData("http:/host")]
    [InlineData("http:///v1")]
    [InlineData("http://localhost:8080?x=1")]
    [InlineData("http://localhost:8080?")]
    [InlineData("http://localhost:8080#frag")]
    [InlineData("http://localhost:8080#")]
    [InlineData("http://local host:8080")]
    [InlineData("http://[localhost]:8080")]
    [InlineData("http://[::1")]
    [InlineData("http://[127.0.0.1]")]
    [InlineData("http://localhost:80a")]
    [InlineData("http://host\\@evil")]
    [InlineData("http://bücher.example")]
    [InlineData("http://local\nhost")]
    [InlineData("http://localhost:-1")]
    [InlineData("http://localhost:+80")]
    [InlineData("mailto:x")]
    public void AnInvalidBaseUrlIsRefused(string url) => _ = Refused(url);

    /// <summary>
    /// A host whose authority no server can have is refused, and the refusal
    /// names no part of the URL: user info without its "@host" would otherwise
    /// be the host, logged and looked up.
    /// </summary>
    [Fact]
    public void ARefusalNeverPrintsTheUrl()
    {
        foreach (string u in new[]
        {
            "http://a:b:8080", "http://alice:s3cret:8080", "http://admin:pw:127.0.0.1:1", "http://alice:s3cretpw.localhost:8080",
            "http://alice:pw＠localhost:8080", "http://localhost:99999", "http://localhost:65536", "https://alice:s3cret:443/sg",
            "http://alice:s3cret@localhost:8080", "http://admin:2024/secret@localhost:8080", "alice:s3cret@localhost", "s3cret:8080",
            "http://[s3cret]:80", "http://localhost:8080/p?token=s3cret", "http://localhost:8080/#s3cret",
        })
        {
            string msg = Refused(u).Message;
            foreach (string part in new[] { "alice", "s3cret", "admin", "pw", "localhost", "127.0.0.1", "99999", "65536", "a:b", "2024", "token" })
            {
                Assert.False(msg.Contains(part, StringComparison.Ordinal), "the message " + msg + " repeats " + part);
            }
        }
    }

    /// <summary>Each rule names its fault, and only the fault.</summary>
    [Fact]
    public void EachRefusalNamesItsFault()
    {
        Dictionary<string, string> want = new()
        {
            ["http://alice:s3cret:8080"] = "not a valid URL",
            ["http://a:b:c"] = "not a valid URL",
            ["http://[localhost]:8080"] = "not a valid URL",
            ["http://[::1"] = "not a valid URL",
            ["http://localhost:65536"] = "not a valid URL",
            ["http://localhost:8080?x=1"] = "query or fragment",
            ["localhost:8080"] = "absolute http or https URL",
            ["http://local host"] = "a space, a control character or a backslash",
            ["http://localhost:80a"] = "not a valid URL",
            ["http:///v1"] = "not a valid URL",
            ["http://bücher.example"] = "outside ASCII",
        };
        foreach ((string u, string part) in want)
        {
            string msg = Refused(u).Message;
            Assert.True(msg.Contains(part, StringComparison.Ordinal), u.Replace("s3cret", "x", StringComparison.Ordinal) + ": " + msg);
        }
    }

    /// <summary>An "@" anywhere is refused before the URL is parsed, with the fixed message.</summary>
    [Fact]
    public void AnAtSignIsRefused()
    {
        string msg = Refused("http://localhost:8080/%40ok/a@b").Message;
        Assert.Contains("%40", msg, StringComparison.Ordinal);
        Assert.DoesNotContain("ok/a", msg, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("http://[::1]:8080", "http://[::1]:8080")]
    [InlineData("http://[2001:DB8::7]", "http://[2001:db8::7]:80")]
    [InlineData("http://localhost", "http://localhost:80")]
    [InlineData("http://localhost:0", "http://localhost:0")]
    [InlineData("http://localhost:65535/", "http://localhost:65535")]
    [InlineData("http://localhost:080", "http://localhost:80")]
    [InlineData("https://127.0.0.1:8443", "https://127.0.0.1:8443")]
    [InlineData("HTTPS://SignalGate.Example.com/sg/", "https://signalgate.example.com:443")]
    [InlineData("http://[::ffff:192.0.2.1]:9", "http://[::ffff:192.0.2.1]:9")]
    [InlineData("  http://localhost:8080/%40team  ", "http://localhost:8080")]
    public void TheOriginHasTheDefaultPortAndKeepsIPv6Brackets(string url, string origin) => Assert.Equal(origin, Origin(url));

    /// <summary>A check and a log go to base + /v1/check and base + /v1/log: trailing slashes stripped, a path prefix kept as written.</summary>
    [Theory]
    [InlineData("", "")]
    [InlineData("/", "")]
    [InlineData("/sg//", "/sg")]
    [InlineData("/a/b", "/a/b")]
    [InlineData("/%40team/sg", "/%40team/sg")]
    [InlineData("/a/../b", "/a/../b")]
    [InlineData("/%7Euser", "/%7Euser")]
    public async Task TheBaseUrlRoutesCheckAndLog(string suffix, string prefix)
    {
        using Stub s = new(Stub.CheckOrLog);
        await using Client client = new(s.Url + suffix, Fixtures.TestApiKey, new ClientOptions { Logger = new CaptureLogger() });
        _ = await client.CheckAsync(Fixtures.SampleEvent());
        client.Log(Fixtures.SampleEvent());
        Assert.True(Fixtures.WaitFor(TimeSpan.FromSeconds(2), () => s.Count == 2));
        List<Stub.Request> reqs = s.Requests();
        Assert.Equal(2, reqs.Count);
        Assert.Equal(prefix + "/v1/check", reqs[0].Path);
        Assert.Equal(prefix + "/v1/log", reqs[1].Path);
    }

    [Fact]
    public void TheApiKeyMustBeVisibleAscii()
    {
        foreach (string? k in new[] { null, "" })
        {
            Assert.Equal("api_key must be a non-empty string", Refused("http://localhost:8080", k).Message);
        }
        foreach (string k in new[] { "sgk_a b", "sgk_é", "sgk_\t", "sgk_\n", "sgk_\u007f", " sgk_x" })
        {
            string msg = Refused("http://localhost:8080", k).Message;
            Assert.Equal("api_key must be visible ASCII, with no space or control character", msg);
        }
        // No format check: a key of another form is sent as it is (the server answers 401).
        using Client c = new("http://localhost:8080", "not-an-sgk-key", new ClientOptions { Logger = DiscardLogger.Instance });
    }

    [Fact]
    public void TheNumericOptionsHaveTheirMinimums()
    {
        Assert.Equal("check_timeout_ms must be at least 1, got 0", Refused("http://localhost:8080", options: new ClientOptions { CheckTimeoutMs = 0 }).Message);
        Assert.Equal("log_timeout_ms must be at least 1, got -5", Refused("http://localhost:8080", options: new ClientOptions { LogTimeoutMs = -5 }).Message);
        Assert.Equal("log_queue_capacity must be at least 1, got 0", Refused("http://localhost:8080", options: new ClientOptions { LogQueueCapacity = 0 }).Message);
        Assert.Equal("log_max_retries must be at least 0, got -1", Refused("http://localhost:8080", options: new ClientOptions { LogMaxRetries = -1 }).Message);
        Assert.Equal("log_retry_base_ms must be at least 0, got -1", Refused("http://localhost:8080", options: new ClientOptions { LogRetryBaseMs = -1 }).Message);
        using Client c = new("http://localhost:8080", Fixtures.TestApiKey, new ClientOptions
        {
            Logger = DiscardLogger.Instance,
            CheckTimeoutMs = 1,
            LogTimeoutMs = int.MaxValue,
            LogQueueCapacity = 1,
            LogMaxRetries = 0,
            LogRetryBaseMs = 0,
        });
        ClientOptions d = new();
        Assert.Equal((3000, 1000, 10000, 3, 200, true), (d.CheckTimeoutMs, d.LogTimeoutMs, d.LogQueueCapacity, d.LogMaxRetries, d.LogRetryBaseMs, d.FailOpen));
        Assert.Null(d.Transport);
        Assert.Null(d.Logger);
    }

    [Fact]
    public void TheClientLogsTheServerOnceAtInfo()
    {
        CaptureLogger logs = new();
        using (Client c = new("http://u:8080/sg", Fixtures.TestApiKey, new ClientOptions { Logger = logs }))
        {
            List<CaptureLogger.Line> lines = logs.Lines();
            Assert.Single(lines);
            Assert.Equal("INFO", lines[0].Level);
            Assert.Equal("signalgate-oss: client ready server=http://u:8080 version=" + Constants.SdkVersion, lines[0].Text);
            Assert.Equal(["server", "version"], lines[0].Fields.Select(f => f.Key));
        }
        Assert.Single(logs.Lines());
    }

    /// <summary>The default logger is a ConsoleLogger of standard error: the INFO line reaches it, standard output gets nothing.</summary>
    [Fact]
    public void TheDefaultLoggerWritesToStandardError()
    {
        TextWriter err = Console.Error;
        TextWriter output = Console.Out;
        using StringWriter capturedErr = new();
        using StringWriter capturedOut = new();
        Console.SetError(capturedErr);
        Console.SetOut(capturedOut);
        try
        {
            using Client c = new("http://localhost:8080", Fixtures.TestApiKey);
        }
        finally
        {
            Console.SetError(err);
            Console.SetOut(output);
        }
        Assert.Equal("INFO signalgate-oss: client ready server=http://localhost:8080 version=" + Constants.SdkVersion + Environment.NewLine,
            capturedErr.ToString());
        Assert.Equal("", capturedOut.ToString());
    }

    [Fact]
    public async Task TheDiscardLoggerWritesNothing()
    {
        TextWriter err = Console.Error;
        using StringWriter captured = new();
        Console.SetError(captured);
        try
        {
            await using Client c = new(Stub.ClosedPortUrl(), Fixtures.TestApiKey, new ClientOptions { Logger = DiscardLogger.Instance });
            _ = await c.CheckAsync(new Event("", "", ""));
        }
        catch (ConfigException)
        {
        }
        finally
        {
            Console.SetError(err);
        }
        Assert.Equal("", captured.ToString());
    }

    /// <summary>
    /// No exit hook: a client that was never closed does not hold its process.
    /// A child process logs an event to a server that holds every answer (its
    /// attempt would wait a minute) and returns from Main without closing the
    /// client; it exits at once.
    /// </summary>
    [Fact]
    public void AnUnclosedClientDoesNotHoldTheProcess()
    {
        Stub? held = null;
        using Stub s = held = new Stub((r, n) =>
        {
            held!.Hold();
            return null;
        });
        Stopwatch sw = Stopwatch.StartNew();
        (int code, string output, string error) = Child.Run(["unclosed", s.Url], null, TimeSpan.FromSeconds(30));
        sw.Stop();
        Assert.True(code == 0, "exit " + code + "\n" + output + error);
        Assert.Contains("logged; returning without close", output, StringComparison.Ordinal);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(10), "the child took " + sw.Elapsed);
    }
}
