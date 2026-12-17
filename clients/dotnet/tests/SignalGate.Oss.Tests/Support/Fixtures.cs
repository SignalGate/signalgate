using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Numerics;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;

namespace SignalGate.Oss.Tests;

/// <summary>A fixture that cannot be read, or an outcome the fixture does not allow.</summary>
public sealed class FixtureException : Exception
{
    public FixtureException()
    {
    }

    public FixtureException(string message)
        : base(message)
    {
    }

    public FixtureException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>
/// The shared contract fixtures of the repository's testdata/contract, read in
/// place: the tests walk up from the working directory, else from the
/// assembly's directory, to the go.mod that declares the repository's
/// module. A missing directory or file fails
/// the test; nothing is skipped. The loaders are strict: an unknown or
/// missing member, a duplicate member or data after the value fails. No test
/// framework is used here, so the T1 runner shares this file.
/// </summary>
public static class Fixtures
{
    public const string RootModule = "github.com/SignalGate/signalgate";
    public const string TestApiKey = "sgk_test-placeholder";
    public const string TestCheckId = "019a7c2e-5b1f-7d3a-9c4e-2f6b8a1d3e57";
    public static readonly Regex RequestIdForm = new("^[A-Za-z0-9._-]{1,64}$");
    public static readonly Regex UuidV7 = new("^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$");
    public static readonly Regex ClientTime = new(@"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$");

    private static readonly JsonDocumentOptions Strict = new()
    {
        AllowDuplicateProperties = false,
        CommentHandling = JsonCommentHandling.Disallow,
        AllowTrailingCommas = false,
        MaxDepth = 256,
    };

    private static readonly Lazy<string> Root = new(FindRoot, LazyThreadSafetyMode.ExecutionAndPublication);

    public static string RepoRoot() => Root.Value;

    private static string FindRoot()
    {
        // The working directory (the T1 runner runs from the client's
        // directory, built elsewhere), then the assembly's own directory
        // (the suite's, under the client's bin).
        foreach (string start in new[] { Directory.GetCurrentDirectory(), AppContext.BaseDirectory })
        {
            for (DirectoryInfo? dir = new(start); dir is not null; dir = dir.Parent)
            {
                string mod = Path.Combine(dir.FullName, "go.mod");
                if (File.Exists(mod) && ModulePath(mod) == RootModule)
                {
                    return dir.FullName;
                }
            }
        }
        throw new FixtureException("no go.mod declaring " + RootModule + " above the working directory or the assembly: the contract fixtures "
            + "cannot be read");
    }

    private static string? ModulePath(string gomod)
    {
        foreach (string line in File.ReadLines(gomod))
        {
            string[] f = line.Trim().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (f.Length >= 2 && f[0] == "module")
            {
                return f[1].Replace("\"", "", StringComparison.Ordinal);
            }
        }
        return null;
    }

    public static string ContractDir(string sub)
    {
        string dir = Path.Combine(RepoRoot(), "testdata", "contract", sub);
        if (!Directory.Exists(dir))
        {
            throw new FixtureException("contract fixture directory " + dir + " is missing");
        }
        return dir;
    }

    /// <summary>One JSON value, strictly: duplicate members, comments and trailing data are refused.</summary>
    public static JsonElement Parse(byte[] utf8, string where)
    {
        try
        {
            using JsonDocument doc = JsonDocument.Parse(utf8, Strict);
            return doc.RootElement.Clone();
        }
        catch (JsonException e)
        {
            throw new FixtureException(where + ": " + e.Message, e);
        }
    }

    public static JsonElement Load(string path) => Parse(File.ReadAllBytes(path), "fixture " + path);

    /// <summary><paramref name="obj"/> as an object with every required member and none outside required and optional.</summary>
    public static JsonElement Members(JsonElement obj, string where, string[] required, string[] optional)
    {
        if (obj.ValueKind != JsonValueKind.Object)
        {
            throw new FixtureException(where + ": want an object, got " + obj.ValueKind);
        }
        HashSet<string> names = [.. obj.EnumerateObject().Select(p => p.Name)];
        foreach (string r in required)
        {
            if (!names.Contains(r))
            {
                throw new FixtureException(where + ": missing member " + r);
            }
        }
        foreach (string n in names)
        {
            if (!required.Contains(n) && !optional.Contains(n))
            {
                throw new FixtureException(where + ": unknown member " + n);
            }
        }
        return obj;
    }

    public static bool Has(JsonElement obj, string name) => obj.TryGetProperty(name, out _);

    /// <summary>The member, or a null element (Undefined) when it is absent.</summary>
    public static JsonElement Get(JsonElement obj, string name) => obj.TryGetProperty(name, out JsonElement v) ? v : default;

    public static bool IsNull(JsonElement v) => v.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined;

    public static string? Str(JsonElement obj, string name)
    {
        JsonElement v = Get(obj, name);
        return IsNull(v) ? null : v.GetString();
    }

    public static int Int32Of(JsonElement v) => v.GetInt32();

    public static IEnumerable<JsonElement> List(JsonElement v) =>
        v.ValueKind == JsonValueKind.Array ? v.EnumerateArray() : [];

    private static readonly string[] ExpectMembers = ["result", "raises", "log", "reason", "attempts", "warn"];
    private static readonly string[] ResultMembers =
        ["action", "is_block", "check_id", "envelope_error", "processing_time_us", "request_id", "failed_open"];
    private static readonly string[] RaisesMembers = ["message_contains", "status", "code", "hint", "details", "request_id"];
    private static readonly string[] EventRequired = ["user_id", "ip", "method"];
    private static readonly string[] EventOptional = ["timestamp", "envelope", "custom"];

    private static void CheckExpect(JsonElement x, string where)
    {
        JsonElement e = Members(x, where, [], ExpectMembers);
        if (Has(e, "result"))
        {
            _ = Members(Get(e, "result"), where + ".result", [], ResultMembers);
        }
        if (Has(e, "raises"))
        {
            JsonElement r = Members(Get(e, "raises"), where + ".raises", ["class"], RaisesMembers);
            int i = 0;
            foreach (JsonElement d in List(Get(r, "details")))
            {
                _ = Members(d, where + ".raises.details[" + i++ + "]", ["field", "issue"], ["message"]);
            }
        }
    }

    private static readonly Lazy<JsonElement> RequestsFile = new(LoadRequestsFile);
    private static readonly Lazy<JsonElement> ResponsesFile = new(LoadResponsesFile);
    private static readonly Lazy<JsonElement> T1File = new(LoadT1File);

    public static JsonElement LoadRequests() => RequestsFile.Value;

    public static JsonElement LoadResponses() => ResponsesFile.Value;

    public static JsonElement LoadT1() => T1File.Value;

    private static JsonElement LoadRequestsFile()
    {
        string p = Path.Combine(ContractDir("clients"), "requests.v1.json");
        JsonElement f = Members(Load(p), "requests.v1.json",
            ["contract", "version", "description", "directives", "paths", "headers", "forbidden_headers", "cases"], []);
        if (Str(f, "contract") != "client-request" || Int32Of(Get(f, "version")) != 1 || !List(Get(f, "cases")).Any())
        {
            throw new FixtureException("requests.v1.json: contract " + Str(f, "contract") + " version " + Get(f, "version"));
        }
        _ = Members(Get(f, "paths"), "paths", ["check", "log"], []);
        int i = 0;
        foreach (JsonElement c in List(Get(f, "cases")))
        {
            JsonElement m = Members(c, "cases[" + i + "]", ["name", "description", "event", "wire"], ["stored_ip", "stored_envelope_error"]);
            _ = Members(Get(m, "event"), "cases[" + i + "].event", EventRequired, EventOptional);
            i++;
        }
        return f;
    }

    private static JsonElement LoadResponsesFile()
    {
        string p = Path.Combine(ContractDir("clients"), "responses.v1.json");
        JsonElement f = Members(Load(p), "responses.v1.json",
            ["contract", "version", "description", "directives", "expectations", "hint", "max_answer_bytes", "cases"], []);
        if (Str(f, "contract") != "client-response" || Int32Of(Get(f, "version")) != 1 || !List(Get(f, "cases")).Any())
        {
            throw new FixtureException("responses.v1.json: contract " + Str(f, "contract") + " version " + Get(f, "version"));
        }
        if (Str(f, "hint") != Constants.BaseUrlHint)
        {
            throw new FixtureException("responses.v1.json hint " + Str(f, "hint") + ", the client's BaseUrlHint " + Constants.BaseUrlHint);
        }
        if (Int32Of(Get(f, "max_answer_bytes")) != Constants.MaxAnswerBytes)
        {
            throw new FixtureException("responses.v1.json max_answer_bytes " + Get(f, "max_answer_bytes") + ", the client's "
                + Constants.MaxAnswerBytes);
        }
        int i = 0;
        foreach (JsonElement c in List(Get(f, "cases")))
        {
            JsonElement m = Members(c, "cases[" + i + "]", ["name", "description", "route", "status", "headers", "documented", "expect"],
                ["path", "body", "raw_body", "body_bytes"]);
            if (Has(m, "body") == Has(m, "raw_body"))
            {
                throw new FixtureException("cases[" + i + "] " + Str(m, "name") + ": exactly one of body and raw_body");
            }
            CheckExpect(Get(m, "expect"), "cases[" + i + "].expect");
            i++;
        }
        return f;
    }

    private static JsonElement LoadT1File()
    {
        string p = Path.Combine(ContractDir("clients"), "t1-scenarios.v1.json");
        JsonElement f = Members(Load(p), "t1-scenarios.v1.json",
            ["contract", "version", "description", "directives", "expectations", "setup", "scenarios"], []);
        if (Str(f, "contract") != "client-t1" || Int32Of(Get(f, "version")) != 1 || !List(Get(f, "scenarios")).Any())
        {
            throw new FixtureException("t1-scenarios.v1.json: contract " + Str(f, "contract") + " version " + Get(f, "version"));
        }
        int i = 0;
        foreach (JsonElement s in List(Get(f, "scenarios")))
        {
            JsonElement m = Members(s, "scenarios[" + i + "]", ["name", "description", "base_url", "api_key", "call", "event", "expect", "stored"],
                ["calls"]);
            _ = Members(Get(m, "event"), "scenarios[" + i + "].event", EventRequired, EventOptional);
            CheckExpect(Get(m, "expect"), "scenarios[" + i + "].expect");
            i++;
        }
        return f;
    }

    /// <summary>The case of a fixture list whose name is <paramref name="name"/>.</summary>
    public static JsonElement Named(JsonElement list, string name) =>
        List(list).FirstOrDefault(c => Str(c, "name") == name) is { ValueKind: JsonValueKind.Object } c
            ? c
            : throw new FixtureException("no case named " + name);

    // Directives and events.

    public const string Fill = "$fill:";

    /// <summary>The string a <c>$fill:&lt;length&gt;:&lt;prefix&gt;:&lt;char&gt;</c> directive stands for, or s itself.</summary>
    public static string? ResolveFill(string? s)
    {
        if (s is null || !s.StartsWith(Fill, StringComparison.Ordinal))
        {
            return s;
        }
        string[] parts = s[Fill.Length..].Split(':', 3);
        if (parts.Length != 3 || !parts[0].All(char.IsAsciiDigit) || parts[2].EnumerateRunes().Count() != 1)
        {
            throw new FixtureException(s[..Math.Min(40, s.Length)] + " is not $fill:<length>:<prefix>:<char>");
        }
        int n = int.Parse(parts[0], CultureInfo.InvariantCulture);
        string prefix = parts[1];
        int pl = prefix.EnumerateRunes().Count();
        if (n < pl)
        {
            throw new FixtureException(s + " is shorter than its prefix");
        }
        return prefix + string.Concat(Enumerable.Repeat(parts[2], n - pl));
    }

    /// <summary>The client form of a time: UTC RFC 3339 with three fractional digits and Z.</summary>
    public static string ClientTimeOf(DateTimeOffset t) =>
        t.UtcDateTime.ToString("yyyy'-'MM'-'dd'T'HH':'mm':'ss'.'fff'Z'", CultureInfo.InvariantCulture);

    /// <summary>
    /// An event from a fixture event (the shared member names). A member absent
    /// or null is not set. <c>$now</c> is <paramref name="now"/>, passed as
    /// client-form text or (nativeTime) as a DateTimeOffset at +03:00, so the
    /// conversion to UTC shows; resolve maps the other strings. A fixture
    /// number with a fraction or an exponent is a double, an integer a long
    /// (or a BigInteger past its range).
    /// </summary>
    public static Event FixtureEvent(JsonElement raw, DateTimeOffset now, Func<string, string> resolve, bool nativeTime)
    {
        _ = Members(raw, "event", EventRequired, EventOptional);
        string? Text(string k) => Str(raw, k) is string v ? resolve(v) : null;
        object? timestamp = null;
        if (Str(raw, "timestamp") is string s)
        {
            DateTimeOffset? t = s switch
            {
                "$now" => now,
                _ => null,
            };
            timestamp = t is null ? s : nativeTime ? t.Value.ToOffset(TimeSpan.FromHours(3)) : ClientTimeOf(t.Value);
        }
        JsonElement custom = Get(raw, "custom");
        return new Event(Text("user_id")!, Text("ip")!, Text("method")!)
        {
            Timestamp = timestamp,
            Envelope = Text("envelope"),
            Custom = IsNull(custom) ? null : (IReadOnlyDictionary<string, object?>)Native(custom)!,
        };
    }

    /// <summary>A fixture value as the client takes it.</summary>
    public static object? Native(JsonElement v) => v.ValueKind switch
    {
        JsonValueKind.Object => v.EnumerateObject().ToDictionary(p => p.Name, p => Native(p.Value), StringComparer.Ordinal),
        JsonValueKind.Array => v.EnumerateArray().Select(Native).ToList(),
        JsonValueKind.String => v.GetString(),
        JsonValueKind.True => true,
        JsonValueKind.False => false,
        JsonValueKind.Null => null,
        JsonValueKind.Number => NativeNumber(v.GetRawText()),
        _ => throw new FixtureException("no value"),
    };

    private static object NativeNumber(string raw)
    {
        if (raw.AsSpan().IndexOfAny('.', 'e', 'E') >= 0)
        {
            return double.Parse(raw, NumberStyles.Float, CultureInfo.InvariantCulture);
        }
        return long.TryParse(raw, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out long l)
            ? l
            : BigInteger.Parse(raw, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture);
    }

    /// <summary>A response case's exact answer body.</summary>
    public static string AnswerBody(JsonElement c)
    {
        if (!Has(c, "raw_body"))
        {
            return Get(c, "body").GetRawText();
        }
        string s = Str(c, "raw_body")!;
        if (Has(c, "body_bytes"))
        {
            int want = Int32Of(Get(c, "body_bytes"));
            int at = s.IndexOf("$pad", StringComparison.Ordinal);
            if (at < 0 || at != s.LastIndexOf("$pad", StringComparison.Ordinal))
            {
                throw new FixtureException(Str(c, "name") + ": body_bytes needs exactly one $pad");
            }
            int n = want - (Encoding.UTF8.GetByteCount(s) - "$pad".Length);
            if (n < 0)
            {
                throw new FixtureException(Str(c, "name") + ": body_bytes is shorter than the raw body");
            }
            s = s.Replace("$pad", new string('x', n), StringComparison.Ordinal);
        }
        return s;
    }

    /// <summary>The base path a response case's client is built with: its path minus /v1/&lt;route&gt;.</summary>
    public static string Prefix(JsonElement c)
    {
        string route = "/v1/" + Str(c, "route");
        string? path = Str(c, "path");
        if (path is null)
        {
            return "";
        }
        if (!path.EndsWith(route, StringComparison.Ordinal))
        {
            throw new FixtureException(Str(c, "name") + ": path " + path + " does not end in " + route);
        }
        return path[..^route.Length];
    }

    // Outcomes.

    /// <summary>A fixture string expectation: absent (not fixed), null (empty) or a value ($uuidv7 any UUIDv7).</summary>
    private static void Expect(List<string> errs, JsonElement x, string key, string name, string? got)
    {
        if (!Has(x, key))
        {
            return;
        }
        JsonElement w = Get(x, key);
        if (IsNull(w))
        {
            if (got is not null)
            {
                errs.Add(name + " = " + got + ", want null");
            }
        }
        else if (w.GetString() == "$uuidv7")
        {
            if (got is null || !UuidV7.IsMatch(got))
            {
                errs.Add(name + " = " + got + ", want a UUIDv7");
            }
        }
        else if (w.GetString() != got)
        {
            errs.Add(name + " = " + got + ", want " + w.GetString());
        }
    }

    /// <summary>Compares a check outcome (a result, or the exception thrown) with the expectation's result or raises.</summary>
    public static List<string> CheckOutcome(JsonElement exp, CheckResult? res, Exception? err)
    {
        List<string> errs = [];
        if (!IsNull(Get(exp, "result")))
        {
            if (err is not null || res is null)
            {
                return ["check threw " + err + ", want a result"];
            }
            JsonElement r = Get(exp, "result");
            Expect(errs, r, "action", "Action", res.Action);
            if (Has(r, "is_block") && Get(r, "is_block").GetBoolean() != res.IsBlock)
            {
                errs.Add("IsBlock = " + res.IsBlock + ", want " + Get(r, "is_block"));
            }
            Expect(errs, r, "check_id", "CheckId", res.CheckId);
            Expect(errs, r, "envelope_error", "EnvelopeError", res.EnvelopeError);
            if (Has(r, "processing_time_us"))
            {
                JsonElement w = Get(r, "processing_time_us");
                long? g = res.ProcessingTimeUs;
                if (IsNull(w) ? g is not null : g is null || w.GetDouble() != g.Value)
                {
                    errs.Add("ProcessingTimeUs = " + g + ", want " + w);
                }
            }
            Expect(errs, r, "request_id", "RequestId", res.RequestId);
            if (Has(r, "failed_open") && Get(r, "failed_open").GetBoolean() != res.FailedOpen)
            {
                errs.Add("FailedOpen = " + res.FailedOpen + ", want " + Get(r, "failed_open"));
            }
            return errs;
        }
        if (!IsNull(Get(exp, "raises")))
        {
            JsonElement x = Get(exp, "raises");
            if (Str(x, "class") != "ServerError")
            {
                return ["unknown error class " + Str(x, "class") + " in the fixture"];
            }
            if (err is not ServerException se)
            {
                return ["check = (" + res + ", " + err + "), want a ServerException"];
            }
            if (se is MalformedResponseException)
            {
                errs.Add("a MalformedResponseException, want a plain ServerException");
            }
            if (Has(x, "status") && Int32Of(Get(x, "status")) != se.StatusCode)
            {
                errs.Add("StatusCode = " + se.StatusCode + ", want " + Get(x, "status"));
            }
            if (Has(x, "code") && (Str(x, "code") ?? "") != se.Code)
            {
                errs.Add("Code = " + se.Code + ", want " + Get(x, "code"));
            }
            foreach (JsonElement sub in List(Get(x, "message_contains")))
            {
                string t = sub.GetString()!;
                if (!se.Message.Contains(t, StringComparison.Ordinal) || !se.ServerMessage.Contains(t, StringComparison.Ordinal))
                {
                    errs.Add("ServerMessage " + se.ServerMessage + " / Message " + se.Message + " lacks " + t);
                }
            }
            if (Has(x, "hint"))
            {
                bool want = Get(x, "hint").GetBoolean();
                bool has = se.Hint == Constants.BaseUrlHint && se.Message.EndsWith("; " + Constants.BaseUrlHint, StringComparison.Ordinal);
                if (want != has || (!want && se.Hint is not null))
                {
                    errs.Add("Hint = " + se.Hint + " in " + se.Message + ", want the hint " + want);
                }
            }
            if (Has(x, "details"))
            {
                List<JsonElement> want = [.. List(Get(x, "details"))];
                IReadOnlyList<Detail> got = se.Details;
                if (want.Count != got.Count)
                {
                    errs.Add("Details = [" + string.Join(", ", got) + "], want " + Get(x, "details"));
                }
                else
                {
                    for (int i = 0; i < want.Count; i++)
                    {
                        JsonElement d = want[i];
                        Detail g = got[i];
                        if (Str(d, "field") != g.Field || Str(d, "issue") != g.Issue || (Has(d, "message") && Str(d, "message") != g.Message))
                        {
                            errs.Add("Details[" + i + "] = " + g + ", want " + d);
                        }
                    }
                }
            }
            Expect(errs, x, "request_id", "RequestId", se.RequestId);
            return errs;
        }
        return ["the fixture expects neither a result nor an error for a check"];
    }

    /// <summary>
    /// The two counters as the case's expect fixes them after
    /// <paramref name="calls"/> calls of <paramref name="call"/> (a log's read
    /// after close). A check counts check_failed_open_total once per call
    /// when result.failed_open is true, and never otherwise (raises
    /// included). A dropped log counts log_dropped_total once per call under
    /// its reason and under no other; a sent log counts no drop under any
    /// reason. After close every queued event has ended exactly once, so no
    /// drop means it was sent; the caller proves the send itself by what the
    /// server received.
    /// </summary>
    public static List<string> CounterOutcome(JsonElement exp, string call, Metrics m, long calls = 1)
    {
        if (call == "check")
        {
            JsonElement result = Get(exp, "result");
            long want = !IsNull(result) && Get(result, "failed_open").ValueKind == JsonValueKind.True ? calls : 0;
            long got = m.Get("check_failed_open_total");
            return got == want ? [] : ["check_failed_open_total = " + got + ", want " + want + " (" + m + ")"];
        }
        string? log = Str(exp, "log");
        if (log == "sent")
        {
            return Dropped(m) == 0 ? [] : ["a drop was counted, want the event sent: " + m];
        }
        if (log == "dropped")
        {
            string reason = Str(exp, "reason")!;
            long got = m.Get("log_dropped_total", new Dictionary<string, string> { ["reason"] = reason });
            return got == calls && Dropped(m) == calls ? [] : ["log_dropped_total{reason=" + reason + "} = " + got + ", want " + calls
                + " and no other drop (" + m + ")"];
        }
        return ["unknown log outcome " + log + " in the fixture"];
    }

    public static List<string> WarnOutcome(JsonElement exp, int first, int last)
    {
        string? want = Str(exp, "warn");
        return want switch
        {
            null => [],
            "none" => last == 0 ? [] : [last + " WARN lines, want none"],
            "once" => first == 1 && last == 1 ? [] : [first + " WARN lines after the first call and " + last + " after the last, want exactly one"],
            "yes" => last >= 1 ? [] : ["no WARN line, want one"],
            _ => ["unknown warn expectation " + want],
        };
    }

    public static readonly string[] DropReasons = ["queue_full", "closed", "retry_exhausted", "rejected", "invalid_event"];

    /// <summary>The log events dropped, summed over the five reasons.</summary>
    public static long Dropped(Metrics m)
    {
        long n = 0;
        foreach (string r in DropReasons)
        {
            n += m.Get("log_dropped_total", new Dictionary<string, string> { ["reason"] = r });
        }
        return n;
    }

    /// <summary>Polls until the condition holds or the timeout passes.</summary>
    public static bool WaitFor(TimeSpan timeout, Func<bool> p)
    {
        DateTime end = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < end)
        {
            if (p())
            {
                return true;
            }
            Thread.Sleep(2);
        }
        return p();
    }

    /// <summary>A valid event with an envelope and a custom object.</summary>
    public static Event SampleEvent() => new("u_123", "203.0.113.42", "login")
    {
        Envelope = "sgo1.opaque-test-envelope",
        Custom = new Dictionary<string, object?> { ["plan"] = "pro" },
    };

    // JSON compared as the fixtures say: members in any order, strings
    // exactly, numbers as the same double.

    /// <summary>Where two JSON values differ, or null when they are equal.</summary>
    public static string? Diff(string path, JsonElement want, JsonElement got)
    {
        if (want.ValueKind != got.ValueKind && !(want.ValueKind is JsonValueKind.True or JsonValueKind.False && got.ValueKind is JsonValueKind.True or JsonValueKind.False))
        {
            return path + ": " + Short(got) + ", want " + Short(want);
        }
        switch (want.ValueKind)
        {
            case JsonValueKind.Object:
                Dictionary<string, JsonElement> w = want.EnumerateObject().ToDictionary(p => p.Name, p => p.Value, StringComparer.Ordinal);
                Dictionary<string, JsonElement> g = [];
                foreach (JsonProperty p in got.EnumerateObject())
                {
                    if (!g.TryAdd(p.Name, p.Value))
                    {
                        return path + ": the member " + p.Name + " twice";
                    }
                }
                foreach (string k in w.Keys)
                {
                    if (!g.ContainsKey(k))
                    {
                        return path + ": no member " + k;
                    }
                }
                foreach (string k in g.Keys)
                {
                    if (!w.ContainsKey(k))
                    {
                        return path + ": the member " + k + ", which the fixture does not send";
                    }
                }
                foreach (string k in w.Keys)
                {
                    if (Diff(path + "." + k, w[k], g[k]) is string d)
                    {
                        return d;
                    }
                }
                return null;
            case JsonValueKind.Array:
                List<JsonElement> wa = [.. want.EnumerateArray()];
                List<JsonElement> ga = [.. got.EnumerateArray()];
                if (wa.Count != ga.Count)
                {
                    return path + ": " + ga.Count + " items, want " + wa.Count;
                }
                for (int i = 0; i < wa.Count; i++)
                {
                    if (Diff(path + "[" + i + "]", wa[i], ga[i]) is string d)
                    {
                        return d;
                    }
                }
                return null;
            case JsonValueKind.String:
                return want.GetString() == got.GetString() ? null : path + ": " + Short(got) + ", want " + Short(want);
            case JsonValueKind.Number:
                return want.GetDouble() == got.GetDouble() ? null : path + ": " + got.GetRawText() + ", want " + want.GetRawText();
            default:
                return want.ValueKind == got.ValueKind ? null : path + ": " + got.ValueKind + ", want " + want.ValueKind;
        }
    }

    private static string Short(JsonElement v)
    {
        string s = v.GetRawText();
        return s.Length > 120 ? s[..120] + "..." : s;
    }
}
