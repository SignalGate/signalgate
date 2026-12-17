using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Xunit;
using static SignalGate.Oss.Tests.Fixtures;

namespace SignalGate.Oss.Tests;

/// <summary>
/// The shared contract fixtures through the real HTTP transport: every answer
/// comes from a local stub server.
/// </summary>
public sealed class ContractTest
{
    private const string Lang = "dotnet";

    private static Client NewClient(string baseUrl, CaptureLogger logs) =>
        new(baseUrl, TestApiKey, new ClientOptions { Logger = logs, LogRetryBaseMs = 1 });

    [Fact]
    public void TheConstantsAreTheFixtures()
    {
        JsonElement req = LoadRequests();
        Assert.Equal("/v1/check", Str(Get(req, "paths"), "check"));
        Assert.Equal("/v1/log", Str(Get(req, "paths"), "log"));
        Assert.Equal("v1", Constants.ApiVersion);
        JsonElement resp = LoadResponses();
        Assert.Equal(Constants.BaseUrlHint, Str(resp, "hint"));
        Assert.Equal(Constants.MaxAnswerBytes, Int32Of(Get(resp, "max_answer_bytes")));
        Assert.Equal("signalgate-oss-" + Lang, Constants.SdkName);
    }

    public static TheoryData<string, string, bool> RequestCases()
    {
        TheoryData<string, string, bool> data = [];
        foreach (JsonElement c in List(Get(LoadRequests(), "cases")))
        {
            foreach (string route in new[] { "check", "log" })
            {
                foreach (bool nativeTime in new[] { false, true })
                {
                    data.Add(Str(c, "name")!, route, nativeTime);
                }
            }
        }
        return data;
    }

    /// <summary>
    /// Every event of requests.v1.json, given to a check and to a log, with an
    /// explicit timestamp both as text and as a DateTimeOffset at +03:00,
    /// reaches the stub as exactly the fixture's wire body, at the fixture's
    /// path, with the fixture's headers on every attempt and none of the
    /// forbidden ones. The log side answers 503 first, so the retry is seen to
    /// resend the same bytes with a fresh X-Request-Id. The stub refuses a body
    /// over the server's 64 KiB cap with its 413, so an envelope sent as given
    /// where the fixture replaces it fails here as it would against the server.
    /// </summary>
    [Theory]
    [MemberData(nameof(RequestCases))]
    public async Task Requests(string name, string route, bool nativeTime)
    {
        JsonElement f = LoadRequests();
        JsonElement c = Named(Get(f, "cases"), name);
        DateTimeOffset now = Truncate(DateTimeOffset.UtcNow - TimeSpan.FromMinutes(1));
        CaptureLogger logs = new();
        using Stub s = new(Stub.WithBodyCap((r, n) =>
            route == "check" ? Stub.Verdict(r, "allow") : n == 1 ? Stub.Error(r, 503, "INTERNAL_ERROR", "try again") : Stub.Accepted(r)));
        await using Client client = NewClient(s.Url, logs);
        Event ev = FixtureEvent(Get(c, "event"), now, v => ResolveFill(v)!, nativeTime);
        DateTimeOffset before = DateTimeOffset.UtcNow;
        int wantAttempts = 1;
        if (route == "check")
        {
            CheckResult res = await client.CheckAsync(ev);
            Assert.False(res.FailedOpen || res.CheckId != TestCheckId, "check = " + res + ", want the stub's verdict\n" + logs.Dump());
        }
        else
        {
            wantAttempts = 2;
            client.Log(ev);
            Assert.True(WaitFor(TimeSpan.FromSeconds(5), () => s.Count == 2), "the log was not retried: " + client.Metrics() + "\n" + logs.Dump());
            await client.CloseAsync(TimeSpan.FromSeconds(2));
            Assert.True(Dropped(client.Metrics()) == 0, "the log was not sent: " + client.Metrics() + "\n" + logs.Dump());
        }
        DateTimeOffset after = DateTimeOffset.UtcNow;
        List<Stub.Request> reqs = s.Requests();
        Assert.Equal(wantAttempts, reqs.Count);
        string path = Str(Get(f, "paths"), route)!;
        List<string> errs = [];
        for (int i = 0; i < reqs.Count; i++)
        {
            Stub.Request r = reqs[i];
            if (r.Method != "POST" || r.Path != path)
            {
                errs.Add("attempt " + (i + 1) + ": " + r.Method + " " + r.Path + ", want POST " + path);
            }
            errs.AddRange(CheckHeaders(f, r));
            errs.AddRange(CheckWire(Get(c, "wire"), r.Body, now, before, after));
        }
        string? wireEnvelope = Str(Get(c, "wire"), "envelope");
        int replaced = wireEnvelope is not null && ResolveFill(wireEnvelope) != ev.Envelope ? 1 : 0;
        int warned = logs.Lines().Count(l => l.Level == "WARN"
            && l.Message.StartsWith("signalgate-oss: an envelope longer than the server accepts was replaced", StringComparison.Ordinal));
        if (warned != replaced)
        {
            errs.Add(warned + " WARN lines of a replaced envelope, want " + replaced);
        }
        if (route == "log")
        {
            if (!reqs[0].Body.AsSpan().SequenceEqual(reqs[1].Body))
            {
                errs.Add("the retry sent another body");
            }
            if (reqs[0].Header("X-Request-Id") == reqs[1].Header("X-Request-Id"))
            {
                errs.Add("the retry reused its X-Request-Id");
            }
        }
        Assert.True(errs.Count == 0, string.Join("\n", errs));
    }

    private static DateTimeOffset Truncate(DateTimeOffset t) => new(t.Ticks - (t.Ticks % TimeSpan.TicksPerMillisecond), t.Offset);

    /// <summary>One request's headers against the fixture's.</summary>
    public static List<string> CheckHeaders(JsonElement f, Stub.Request r)
    {
        List<string> errs = [];
        foreach (JsonProperty h in Get(f, "headers").EnumerateObject())
        {
            string want = h.Value.GetString()!;
            string? got = r.Header(h.Name);
            switch (h.Name)
            {
                case "Authorization":
                    if (want != "Bearer $api_key" || got != "Bearer " + TestApiKey)
                    {
                        errs.Add("Authorization = " + got + ", want " + want + " with the client's key");
                    }
                    break;
                case "Content-Type":
                    string mt = got is null ? "" : got.Split(';', 2)[0].Trim();
                    if (!mt.Equals(want, StringComparison.OrdinalIgnoreCase))
                    {
                        errs.Add("Content-Type = " + got + ", want the media type " + want);
                    }
                    break;
                case "User-Agent":
                    string product = want.Replace("$lang", Lang, StringComparison.Ordinal).Replace("$version", Constants.SdkVersion, StringComparison.Ordinal);
                    if (got is null || !(got == product || got.StartsWith(product + " ", StringComparison.Ordinal)))
                    {
                        errs.Add("User-Agent = " + got + ", want the product " + product + " first");
                    }
                    break;
                case "X-Request-Id":
                    if (want != "$request_id" || got is null || !RequestIdForm.IsMatch(got))
                    {
                        errs.Add("X-Request-Id = " + got + ", want a fresh 1 to 64 characters of [A-Za-z0-9._-]");
                    }
                    break;
                default:
                    errs.Add("header " + h.Name + ": no rule in this test for the fixture's value " + want);
                    break;
            }
        }
        foreach (JsonElement h in List(Get(f, "forbidden_headers")))
        {
            if (r.Headers.ContainsKey(h.GetString()!))
            {
                errs.Add("forbidden header " + h.GetString() + " sent");
            }
        }
        return errs;
    }

    /// <summary>
    /// A request body against the fixture's wire: <c>$now</c> is now in the
    /// client form, <c>$client_now</c> the client's own clock between before and
    /// after (within 5 s).
    /// </summary>
    public static List<string> CheckWire(JsonElement wireRaw, byte[] body, DateTimeOffset now, DateTimeOffset before, DateTimeOffset after)
    {
        JsonElement got;
        try
        {
            got = Parse(body, "the body");
        }
        catch (FixtureException e)
        {
            return ["the body is not one JSON value: " + e.Message + ": " + Abbreviate(body)];
        }
        if (got.ValueKind != JsonValueKind.Object)
        {
            return ["the body is not an object: " + Abbreviate(body)];
        }
        List<string> errs = [];
        Dictionary<string, object?> want = [];
        foreach (JsonProperty p in wireRaw.EnumerateObject())
        {
            want[p.Name] = p.Value;
        }
        if (Str(wireRaw, "envelope") is string env)
        {
            want["envelope"] = ResolveFill(env);
        }
        string? ts = Str(wireRaw, "timestamp");
        if (ts == "$now")
        {
            want["timestamp"] = ClientTimeOf(now);
        }
        else if (ts == "$client_now")
        {
            string? g = Get(got, "timestamp").ValueKind == JsonValueKind.String ? Str(got, "timestamp") : null;
            if (g is null || !ClientTime.IsMatch(g))
            {
                errs.Add("timestamp " + Get(got, "timestamp") + " is not UTC RFC 3339 with three fractional digits and Z");
            }
            else
            {
                DateTimeOffset t = DateTimeOffset.Parse(g, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal);
                if (t < before - TimeSpan.FromSeconds(5) || t > after + TimeSpan.FromSeconds(5))
                {
                    errs.Add("timestamp " + g + " is not the client's now (the call ran between " + before + " and " + after + ")");
                }
            }
            want["timestamp"] = g;
        }
        JsonElement wantDoc = Parse(JsonSerializer.SerializeToUtf8Bytes(want), "the wire");
        if (Diff("body", wantDoc, got) is string d)
        {
            errs.Add(d + "\n got: " + Abbreviate(body));
        }
        return errs;
    }

    private static string Abbreviate(byte[] b)
    {
        string s = Encoding.UTF8.GetString(b);
        return s.Length > 300 ? s[..300] + "..." : s;
    }

    public static TheoryData<string> ResponseCases()
    {
        TheoryData<string> data = [];
        foreach (JsonElement c in List(Get(LoadResponses(), "cases")))
        {
            data.Add(Str(c, "name")!);
        }
        return data;
    }

    /// <summary>
    /// Every answer of responses.v1.json, served by the stub, gives the
    /// fixture's outcome: the result or the exception of a check (twice, so a
    /// once-only warning is seen not to repeat), or the fate of a log after
    /// close, with the attempts, the WARN lines and the counters that follow
    /// from the expectation. A log expected sent is waited for at the stub,
    /// one expected dropped at its drop. The log retry base is 1 ms; every
    /// other option is the default.
    /// </summary>
    [Theory]
    [MemberData(nameof(ResponseCases))]
    public async Task Responses(string name)
    {
        JsonElement c = Named(Get(LoadResponses(), "cases"), name);
        string body = AnswerBody(c);
        if (Has(c, "body_bytes"))
        {
            Assert.Equal(Int32Of(Get(c, "body_bytes")), Encoding.UTF8.GetByteCount(body));
        }
        string wantPath = Str(c, "path") ?? "/v1/" + Str(c, "route");
        int status = Int32Of(Get(c, "status"));
        List<KeyValuePair<string, string>> headers = [.. Get(c, "headers").EnumerateObject().Select(p => new KeyValuePair<string, string>(p.Name, p.Value.GetString()!))];
        List<string> errs = [];
        CaptureLogger logs = new();
        JsonElement exp = Get(c, "expect");
        using Stub s = new((r, n) =>
        {
            if (r.Path != wantPath)
            {
                lock (errs)
                {
                    errs.Add("request to " + r.Path + ", want " + wantPath);
                }
            }
            return Stub.Raw(status, headers, body);
        });
        await using Client client = NewClient(s.Url + Prefix(c), logs);
        Metrics m = client.Metrics();
        JsonElement attempts = Get(exp, "attempts");
        switch (Str(c, "route"))
        {
            case "check":
                {
                    (CheckResult? res, Exception? err) = await Outcome(client);
                    errs.AddRange(CheckOutcome(exp, res, err));
                    errs.AddRange(CounterOutcome(exp, "check", m));
                    if (!IsNull(attempts) && s.Count != Int32Of(attempts))
                    {
                        errs.Add(s.Count + " requests, want " + attempts);
                    }
                    int first = logs.Count("WARN");
                    (res, err) = await Outcome(client);
                    errs.AddRange(CheckOutcome(exp, res, err).Select(e => "second call: " + e));
                    errs.AddRange(WarnOutcome(exp, first, logs.Count("WARN")));
                    break;
                }
            case "log":
                {
                    client.Log(SampleEvent());
                    bool sent = Str(exp, "log") == "sent";
                    int want = IsNull(attempts) ? 1 : Int32Of(attempts);
                    Assert.True(WaitFor(TimeSpan.FromSeconds(10), () => sent ? s.Count >= want : Dropped(m) >= 1),
                        "the log reached no outcome: " + s.Count + " requests, " + m + "\n" + logs.Dump());
                    await client.CloseAsync(TimeSpan.FromSeconds(2));
                    errs.AddRange(CounterOutcome(exp, "log", m));
                    if (!IsNull(attempts) && s.Count != Int32Of(attempts))
                    {
                        errs.Add(s.Count + " requests, want " + attempts);
                    }
                    int n = logs.Count("WARN");
                    errs.AddRange(WarnOutcome(exp, n, n));
                    break;
                }
            default:
                Assert.Fail("unknown route " + Str(c, "route"));
                break;
        }
        Assert.True(errs.Count == 0, string.Join("\n", errs) + "\n" + logs.Dump());
    }

    private static async Task<(CheckResult?, Exception?)> Outcome(Client client)
    {
        try
        {
            return (await client.CheckAsync(SampleEvent()), null);
        }
        catch (ClientException e)
        {
            return (null, e);
        }
    }
}
