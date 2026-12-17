using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Reflection;
using System.Threading.Tasks;
using Xunit;

namespace SignalGate.Oss.Tests;

/// <summary>The API key, the event's values and the URL beyond its origin are in no line, no message and no object's text.</summary>
public sealed class RedactionTest
{
    private const string Key = "sgk_redaction-sentinel-7f3a";

    /// <summary>A run through every path that logs or throws: none of its lines or messages carries the key, an event value or the base URL's path.</summary>
    [Fact]
    public async Task TheKeyIsInNoLineAndNoMessage()
    {
        CaptureLogger logs = new();
        List<string> messages = [];
        using Stub s = new((r, n) => n switch
        {
            1 => Stub.Error(r, 401, "UNAUTHORIZED", "unknown key"),
            2 => Stub.Raw(500, [], "<html>"),
            3 => Stub.Raw(307, [new("Location", "http://elsewhere.example/")], ""),
            4 => Stub.Verdict(r, "mystery", "ENVELOPE_MISSING"),
            _ => Stub.Error(r, 422, "TIMESTAMP_OUT_OF_WINDOW", "skewed"),
        });
        Event ev = new("user-secret-id", "203.0.113.99", "secret-method")
        {
            Envelope = "sgo1.secret-envelope-" + new string('Z', 50000),
            Custom = new Dictionary<string, object?> { ["secret"] = "custom-secret-value" },
        };
        await using (Client client = new(s.Url + "/secret-path", Key, new ClientOptions { Logger = logs, FailOpen = true, LogRetryBaseMs = 1 }))
        {
            for (int i = 0; i < 4; i++)
            {
                try
                {
                    _ = await client.CheckAsync(ev);
                }
                catch (ClientException e)
                {
                    messages.Add(e.Message + " " + e);
                }
            }
            client.Log(ev);
            client.Log(new Event("user-secret-id", "", "m"));
            Assert.True(Fixtures.WaitFor(TimeSpan.FromSeconds(5), () => Fixtures.Dropped(client.Metrics()) == 2));
            messages.Add(client.ToString());
            messages.Add(client.Metrics().ToString());
        }
        await using (Client down = new(Stub.ClosedPortUrl() + "/secret-path", Key, new ClientOptions { Logger = logs, FailOpen = false }))
        {
            try
            {
                _ = await down.CheckAsync(ev);
            }
            catch (ClientException e)
            {
                messages.Add(e.Message + " " + e);
            }
        }
        string all = logs.Dump() + string.Join("\n", messages);
        Assert.Contains("UNAUTHORIZED", all, StringComparison.Ordinal);
        foreach (string secret in new[] { Key, "redaction-sentinel", "user-secret-id", "203.0.113.99", "secret-method", "secret-envelope", "custom-secret-value", "secret-path", "Bearer" })
        {
            Assert.False(all.Contains(secret, StringComparison.Ordinal), secret + " appears in:\n" + all);
        }
    }

    /// <summary>No object's text and no debugger view shows the key: the client, its options, the transport, the event.</summary>
    [Fact]
    public void NoObjectShowsTheKey()
    {
        HttpTransport t = new(Key, Constants.UserAgent());
        ClientOptions o = new() { Transport = t, Logger = DiscardLogger.Instance };
        using Client c = new("http://localhost:8080", Key, o);
        foreach (object x in new object[] { t, o, c, new Event("u", "i", "m") { Envelope = Key }, new PostOptions("r", TimeSpan.FromSeconds(1)) })
        {
            Assert.DoesNotContain(Key, x.ToString(), StringComparison.Ordinal);
            Assert.DoesNotContain("sgk_", x.ToString(), StringComparison.Ordinal);
        }
        foreach (Type type in new[] { typeof(HttpTransport), typeof(Client) })
        {
            foreach (FieldInfo f in type.GetFields(BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public))
            {
                if (f.FieldType == typeof(string) && f.GetValue(type == typeof(Client) ? c : t) is string v && v.Contains(Key, StringComparison.Ordinal))
                {
                    DebuggerBrowsableAttribute? a = f.GetCustomAttribute<DebuggerBrowsableAttribute>();
                    Assert.True(a?.State == DebuggerBrowsableState.Never, type.Name + "." + f.Name + " holds the key and a debugger shows it");
                }
            }
        }
        // The client keeps no copy of the key itself: only its transport does, behind the attribute.
        Assert.DoesNotContain(typeof(Client).GetFields(BindingFlags.Instance | BindingFlags.NonPublic), f => f.FieldType == typeof(string) && f.GetValue(c) is string v && v.Contains(Key, StringComparison.Ordinal));
        Assert.Contains(typeof(HttpTransport).GetFields(BindingFlags.Instance | BindingFlags.NonPublic), f => f.GetCustomAttribute<DebuggerBrowsableAttribute>()?.State == DebuggerBrowsableState.Never);
        t.Dispose();
    }

    /// <summary>A refused key or URL is never repeated, nor any proxy text.</summary>
    [Fact]
    public void ARefusalRepeatsNothing()
    {
        foreach ((string url, string key) in new[] { ("http://localhost:8080", "sgk_bad key"), ("http://user:s3cretpw@localhost", Key), ("http://localhost:8080?k=" + Key, Key) })
        {
            ConfigException e = Assert.Throws<ConfigException>(() => new Client(url, key, new ClientOptions { Logger = DiscardLogger.Instance }));
            Assert.DoesNotContain("bad key", e.Message, StringComparison.Ordinal);
            Assert.DoesNotContain("s3cretpw", e.Message, StringComparison.Ordinal);
            Assert.DoesNotContain(Key, e.Message, StringComparison.Ordinal);
            Assert.DoesNotContain("localhost", e.Message, StringComparison.Ordinal);
        }
        ConfigException ua = Assert.Throws<ConfigException>(() => new HttpTransport(Key, "agent\r\nX-Evil: 1"));
        Assert.DoesNotContain("Evil", ua.Message, StringComparison.Ordinal);
    }

    /// <summary>A request id that could inject a header is refused before anything is sent.</summary>
    [Fact]
    public async Task ARequestIdThatIsNoTokenIsRefused()
    {
        using Stub s = new(Stub.CheckOrLog);
        using HttpTransport t = new(Key, Constants.UserAgent());
        foreach (string id in new[] { "", "a b", "a\r\nX-Evil: 1", new string('a', 65), "é" })
        {
            NetworkException e = await Assert.ThrowsAsync<NetworkException>(() => t.PostAsync(s.Url + "/v1/check", new byte[] { 0x7b, 0x7d }, new PostOptions(id, TimeSpan.FromSeconds(1)), default));
            Assert.StartsWith("the request id is not 1 to 64 of [A-Za-z0-9._-]; no request to http://127.0.0.1:", e.Message, StringComparison.Ordinal);
        }
        Assert.Equal(0, s.Count);
    }
}
