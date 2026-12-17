using System;
using System.Collections;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Linq;
using System.Numerics;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using SignalGate.Oss.Internal;
using Xunit;

namespace SignalGate.Oss.Tests;

/// <summary>The request body and the reading of answers.</summary>
public sealed class WireTest
{
    private static readonly DateTimeOffset Now = new(2026, 1, 2, 3, 4, 5, 678, TimeSpan.Zero);

    private static string Body(Event ev) => Encoding.UTF8.GetString(Wire.Encode(ev, Now).Body);

    private static string CustomBody(object? value) =>
        Body(new Event("u", "198.51.100.7", "m") { Custom = new Dictionary<string, object?> { ["v"] = value } });

    private static string CustomValue(object? value)
    {
        string b = CustomBody(value);
        int at = b.IndexOf("\"custom\":{\"v\":", StringComparison.Ordinal) + "\"custom\":{\"v\":".Length;
        return b[at..^2];
    }

    private static ConfigException Refused(Event? ev) => Assert.Throws<ConfigException>(() => Wire.Encode(ev, Now));

    [Fact]
    public void TheBodyIsCompactInTheMemberOrder()
    {
        string b = Body(new Event("u_1", "198.51.100.7", "signup")
        {
            Envelope = "sgo1.x",
            Custom = new Dictionary<string, object?> { ["a"] = 1, ["b"] = new List<object?> { true, null, "<&>" } },
        });
        Assert.Equal("{\"user_id\":\"u_1\",\"ip\":\"198.51.100.7\",\"method\":\"signup\",\"timestamp\":\"2026-01-02T03:04:05.678Z\","
            + "\"envelope\":\"sgo1.x\",\"custom\":{\"a\":1,\"b\":[true,null,\"<&>\"]}}", b);
        // UTF-8 without escapes, no HTML escaping, the line terminators raw.
        Assert.Equal("{\"user_id\":\"\u00fcn\u00efcode \u2713\",\"ip\":\"i\",\"method\":\"m/\\\"\\\\\\b\\f\\n\\r\\t\\u0001\\u001f\u2028\u2029\u007f\",\"timestamp\":\"2026-01-02T03:04:05.678Z\"}",
            Body(new Event("\u00fcn\u00efcode \u2713", "i", "m/\"\\\b\f\n\r\t\u0001\u001f\u2028\u2029\u007f")));
    }

    [Fact]
    public void TheRequiredMembersAreRequired()
    {
        Assert.Equal("event.user_id is required", Refused(new Event(null!, "i", "m")).Message);
        Assert.Equal("event.ip is required", Refused(new Event("u", "", "m")).Message);
        Assert.Equal("event.method is required", Refused(new Event("u", "i", null!)).Message);
        Assert.Equal("the event must be a SignalGate.Oss.Event, got null", Refused(null).Message);
    }

    [Fact]
    public void TextThatIsNotUnicodeIsRefused()
    {
        foreach (Event ev in new[]
        {
            new Event("u\ud800", "i", "m"),
            new Event("u", "i\udc00x", "m"),
            new Event("u", "i", "m") { Envelope = "sgo1.\ud83d" },
            new Event("u", "i", "m") { Envelope = new string('A', 60000) + "\ud83d" },
            new Event("u", "i", "m") { Custom = new Dictionary<string, object?> { ["k\udfff"] = 1 } },
            new Event("u", "i", "m") { Custom = new Dictionary<string, object?> { ["k"] = "\ud800" } },
            new Event("u", "i", "m") { Timestamp = "2026\ud800" },
        })
        {
            Assert.Equal(Wire.NotUnicode, Refused(ev).Message);
        }
        // A pair is fine.
        Assert.Contains("\ud83d\ude00", Body(new Event("u\ud83d\ude00", "i", "m")), StringComparison.Ordinal);
    }

    [Fact]
    public void TheTimestampForms()
    {
        static string Ts(object? t) => JsonDocument.Parse(Body(new Event("u", "i", "m") { Timestamp = t })).RootElement.GetProperty("timestamp").GetString()!;
        Assert.Equal("2026-01-02T03:04:05.678Z", Ts(null));
        Assert.Equal("2026-01-02T00:04:05.678Z", Ts(new DateTimeOffset(2026, 1, 2, 3, 4, 5, 678, TimeSpan.FromHours(3))));
        Assert.Equal("2026-01-02T03:04:05.678Z", Ts(new DateTimeOffset(2026, 1, 2, 3, 4, 5, 678, TimeSpan.Zero).AddTicks(9999)));
        Assert.Equal("2026-05-06T07:08:09.010Z", Ts(new DateTime(2026, 5, 6, 7, 8, 9, 10, DateTimeKind.Utc)));
        DateTime local = new(2026, 5, 6, 7, 8, 9, 10, DateTimeKind.Local);
        Assert.Equal(Wire.FormatTime(new DateTimeOffset(local.ToUniversalTime())), Ts(local));
        Assert.Equal("0001-01-01T00:00:00.000Z", Ts(DateTimeOffset.MinValue));
        Assert.Equal("9999-12-31T23:59:59.999Z", Ts(DateTimeOffset.MaxValue));
        Assert.Equal("anything the server judges", Ts("anything the server judges"));
        Assert.Contains("kind Unspecified", Refused(new Event("u", "i", "m") { Timestamp = new DateTime(2026, 1, 2) }).Message, StringComparison.Ordinal);
        Assert.Equal("event.timestamp is empty; leave it null for now", Refused(new Event("u", "i", "m") { Timestamp = "" }).Message);
        Assert.Equal("event.timestamp must be a DateTimeOffset, a DateTime of kind Utc or Local, an RFC 3339 string or null, got System.Int64",
            Refused(new Event("u", "i", "m") { Timestamp = 1_700_000_000_000L }).Message);
        Assert.Contains("System.DateOnly", Refused(new Event("u", "i", "m") { Timestamp = new DateOnly(2026, 1, 2) }).Message, StringComparison.Ordinal);
    }

    [Fact]
    public void CustomKeepsEveryDigitAndTheExactValue()
    {
        Assert.Equal("9007199254740993", CustomValue(9007199254740993L));
        Assert.Equal("18446744073709551615", CustomValue(ulong.MaxValue));
        Assert.Equal("-9223372036854775808", CustomValue(long.MinValue));
        Assert.Equal("170141183460469231731687303715884105727", CustomValue(Int128.MaxValue));
        Assert.Equal("340282366920938463463374607431768211455", CustomValue(UInt128.MaxValue));
        Assert.Equal("-123456789012345678901234567890", CustomValue(BigInteger.Parse("-123456789012345678901234567890", System.Globalization.CultureInfo.InvariantCulture)));
        Assert.Equal("1.50", CustomValue(1.50m));
        Assert.Equal("-0.0000001", CustomValue(-0.0000001m));
        Assert.Equal("79228162514264337593543950335", CustomValue(decimal.MaxValue));
        Assert.Equal("7", CustomValue((sbyte)7));
        Assert.Equal("255", CustomValue((byte)255));
        Assert.Equal("-32768", CustomValue(short.MinValue));
        Assert.Equal("65535", CustomValue(ushort.MaxValue));
        Assert.Equal("4294967295", CustomValue(uint.MaxValue));
        Assert.Equal("true", CustomValue(true));
        Assert.Equal("null", CustomValue(null));
        Assert.Equal("{}", CustomValue(new Dictionary<string, object?>()));
        Assert.Equal("[]", CustomValue(Array.Empty<object>()));
        Assert.Equal("[1,\"a\",[2]]", CustomValue(new object?[] { 1, "a", new List<int> { 2 } }));
        Assert.Equal("{\"x\":\"y\"}", CustomValue(new Dictionary<string, string> { ["x"] = "y" }));
        Assert.Equal("{\"x\":2}", CustomValue(new ReadOnlyDictionary<string, int>(new Dictionary<string, int> { ["x"] = 2 })));
        Assert.Equal("{\"a\":1}", CustomValue(new SortedList<string, object?> { ["a"] = 1 }));
    }

    /// <summary>A float is written in the shortest form that reads back as it, whatever the culture.</summary>
    [Fact]
    public void FloatsAreWrittenInTheirShortestForm()
    {
        System.Globalization.CultureInfo before = System.Globalization.CultureInfo.CurrentCulture;
        System.Globalization.CultureInfo.CurrentCulture = new System.Globalization.CultureInfo("ru-RU");
        try
        {
            (double, string)[] want =
            [
                (0.1, "0.1"),
                (0.3333333333333333, "0.3333333333333333"),
                (1e-7, "1E-07"),
                (1e21, "1E+21"),
                (1e20, "1E+20"),
                (123456789012345680000.0, "1.2345678901234568E+20"),
                (-2.5, "-2.5"),
                (0.000001, "1E-06"),
                (1.5e-6, "1.5E-06"),
                (double.MaxValue, "1.7976931348623157E+308"),
                (double.Epsilon, "5E-324"),
                (0.0, "0"),
                (-0.0, "-0"),
                (100.0, "100"),
                (1.0, "1"),
                (2e-7, "2E-07"),
                (1.2345e-10, "1.2345E-10"),
                (9007199254740993.0, "9007199254740992"),
            ];
            foreach ((double d, string s) in want)
            {
                Assert.Equal(s, CustomValue(d));
                Assert.Equal(BitConverter.DoubleToInt64Bits(d), BitConverter.DoubleToInt64Bits(double.Parse(s, System.Globalization.CultureInfo.InvariantCulture)));
            }
            Assert.Equal("0.1", CustomValue(0.1f));
            Assert.Equal("3.4028235E+38", CustomValue(float.MaxValue));
            Assert.Equal("1E-45", CustomValue(float.Epsilon));
            Assert.Equal("16777216", CustomValue(16777216f));
        }
        finally
        {
            System.Globalization.CultureInfo.CurrentCulture = before;
        }
    }

    private enum Color
    {
        Red,
    }

    [Fact]
    public void ValuesJsonCannotHoldAreRefusedByTheirType()
    {
        Dictionary<string, object?> cyclic = [];
        cyclic["self"] = cyclic;
        List<object?> loop = [];
        loop.Add(loop);
        Dictionary<object, object?> intKeys = new() { [1] = "x" };
        Dictionary<string, object?> deep = [];
        Dictionary<string, object?> at = deep;
        for (int i = 0; i < 600; i++)
        {
            Dictionary<string, object?> next = [];
            at["d"] = next;
            at = next;
        }
        Dictionary<object, string> cases = new()
        {
            [double.NaN] = "non-finite Double",
            [double.PositiveInfinity] = "non-finite Double",
            [float.NegativeInfinity] = "non-finite Single",
            ['c'] = "System.Char",
            [Color.Red] = "SignalGate.Oss.Tests.WireTest.Color",
            [new HashSet<int> { 1 }] = "System.Collections.Generic.HashSet<System.Int32>",
            [new byte[] { 1 }] = "System.Byte[]",
            [Guid.Empty] = "System.Guid",
            [DateTime.UtcNow] = "System.DateTime",
            [new object()] = "System.Object",
            [(Half)1] = "System.Half",
            [(nint)1] = "System.IntPtr",
            [cyclic] = "a cycle",
            [loop] = "a cycle",
            [intKeys] = "a System.Int32 key",
            [deep] = "nested too deeply",
            [default(JsonElement)] = "no value",
        };
        foreach ((object value, string part) in cases)
        {
            string msg = Refused(new Event("u", "i", "m") { Custom = new Dictionary<string, object?> { ["v"] = value } }).Message;
            Assert.Contains(part, msg, StringComparison.Ordinal);
        }
        // A value that holds an event value is never repeated.
        string m = Refused(new Event("u", "i", "m") { Custom = new Dictionary<string, object?> { ["v"] = new Uri("http://secret.example/") } }).Message;
        Assert.DoesNotContain("secret", m, StringComparison.Ordinal);
    }

    private sealed class Throwing : IReadOnlyDictionary<string, object?>
    {
        public object? this[string key] => throw new InvalidOperationException("secret");

        public IEnumerable<string> Keys => throw new InvalidOperationException("secret");

        public IEnumerable<object?> Values => throw new InvalidOperationException("secret");

        public int Count => 1;

        public bool ContainsKey(string key) => true;

        public IEnumerator<KeyValuePair<string, object?>> GetEnumerator() => throw new InvalidOperationException("secret");

        public bool TryGetValue(string key, out object? value) => throw new InvalidOperationException("secret");

        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
    }

    [Fact]
    public void ADictionaryThatThrowsIsRefused()
    {
        string m = Refused(new Event("u", "i", "m") { Custom = new Throwing() }).Message;
        Assert.Equal("event.custom cannot be read: reading it raised System.InvalidOperationException", m);
    }

    [Fact]
    public void CustomIsReadAtTheCall()
    {
        Dictionary<string, object?> custom = new() { ["a"] = 1 };
        byte[] body = Wire.Encode(new Event("u", "i", "m") { Custom = custom }, Now).Body;
        custom["a"] = 2;
        custom["b"] = 3;
        Assert.EndsWith("\"custom\":{\"a\":1}}", Encoding.UTF8.GetString(body), StringComparison.Ordinal);
    }

    [Fact]
    public void AJsonElementIsSentAsItsValue()
    {
        using JsonDocument doc = JsonDocument.Parse("{\"n\":12345678901234567890123,\"f\":1.000,\"s\":\"\\u00e9\\u2028<\",\"a\":[true,false,null,{}]}");
        Assert.Equal("{\"n\":12345678901234567890123,\"f\":1.000,\"s\":\"\u00e9\u2028<\",\"a\":[true,false,null,{}]}", CustomValue(doc.RootElement));
        using JsonDocument bad = JsonDocument.Parse("\"\\ud800\"");
        Assert.Equal(Wire.NotUnicode, Refused(new Event("u", "i", "m") { Custom = new Dictionary<string, object?> { ["v"] = bad.RootElement } }).Message);
    }

    [Fact]
    public void OnlyTheSixMembersAreSent()
    {
        using JsonDocument doc = JsonDocument.Parse(Body(Fixtures.SampleEvent()));
        Assert.Equal(["user_id", "ip", "method", "timestamp", "envelope", "custom"], doc.RootElement.EnumerateObject().Select(p => p.Name));
        Assert.Equal(["user_id", "ip", "method", "timestamp"],
            JsonDocument.Parse(Body(new Event("u", "i", "m") { Envelope = "" })).RootElement.EnumerateObject().Select(p => p.Name));
    }

    /// <summary>The bound is on the encoded form: escapes count, quotes do not, and U+2028 is three bytes.</summary>
    [Fact]
    public void TheEnvelopeBoundIsMeasuredOnTheEncodedForm()
    {
        static (string Env, bool Replaced) Sent(string envelope)
        {
            Wire.Encoded e = Wire.Encode(new Event("u", "i", "m") { Envelope = envelope }, Now);
            return (JsonDocument.Parse(e.Body).RootElement.GetProperty("envelope").GetString()!, e.EnvelopeReplaced);
        }
        string at = "sgo1." + new string('A', Constants.MaxEnvelopeBytes - 5);
        Assert.Equal((at, false), Sent(at));
        (string env, bool replaced) = Sent(at + "A");
        Assert.True(replaced);
        Assert.Equal(Constants.OversizedEnvelope, env);
        Assert.Equal(49153, Constants.OversizedEnvelope.Length);
        Assert.StartsWith("sgo1.AAAA", Constants.OversizedEnvelope, StringComparison.Ordinal);
        Assert.False(Sent(new string('\u2028', 16384)).Replaced);
        Assert.True(Sent(new string('\u2028', 16384) + "A").Replaced);
        Assert.False(Sent(new string('\n', 24576)).Replaced);
        Assert.True(Sent(new string('\n', 24576) + "A").Replaced);
        Assert.False(Sent(new string('\u0001', 8192)).Replaced);
        Assert.True(Sent(new string('\u0001', 8192) + "A").Replaced);
        Assert.False(Sent(string.Concat(Enumerable.Repeat("\ud83d\ude00", 12288))).Replaced);
        Assert.True(Sent(string.Concat(Enumerable.Repeat("\ud83d\ude00", 12288)) + "A").Replaced);
    }

    private static HttpResponse Answer(int status, string body, bool truncated = false, ClientException? bodyError = null) =>
        new(status, [new("X-Request-Id", ["req-1"])], truncated || bodyError is not null ? null : Encoding.UTF8.GetBytes(body), truncated, bodyError);

    [Fact]
    public void AVerdictIsReadStrictly()
    {
        CheckResult r = Wire.ParseVerdict(Answer(200, "{\"ok\":true,\"data\":{\"check_id\":\"c\",\"action\":\"block\",\"processing_time_us\":12,"
            + "\"envelope_error\":\"ENVELOPE_MISSING\",\"other\":[1]},\"extra\":{}}"))!;
        Assert.Equal(("c", "block", true, "ENVELOPE_MISSING", 12L, "req-1", false),
            (r.CheckId, r.Action, r.IsBlock, r.EnvelopeError, r.ProcessingTimeUs, r.RequestId, r.FailedOpen));
        CheckResult dup = Wire.ParseVerdict(Answer(200, "{\"data\":{\"check_id\":\"c\",\"action\":\"allow\",\"action\":\"block\"}}"))!;
        Assert.Equal("block", dup.Action);
        foreach (string ptu in new[] { "12.5", "1e3", "\"12\"", "null", "true", "9223372036854775808", "-1.0" })
        {
            Assert.Null(Wire.ParseVerdict(Answer(200, "{\"data\":{\"check_id\":\"c\",\"action\":\"allow\",\"processing_time_us\":" + ptu + "}}"))!.ProcessingTimeUs);
        }
        Assert.Equal(-7, Wire.ParseVerdict(Answer(200, "{\"data\":{\"check_id\":\"c\",\"action\":\"allow\",\"processing_time_us\":-7}}"))!.ProcessingTimeUs);
        foreach (string ee in new[] { "\"\"", "null", "3", "{}" })
        {
            Assert.Null(Wire.ParseVerdict(Answer(200, "{\"data\":{\"check_id\":\"c\",\"action\":\"allow\",\"envelope_error\":" + ee + "}}"))!.EnvelopeError);
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("null")]
    [InlineData("[]")]
    [InlineData("{}")]
    [InlineData("{\"data\":null}")]
    [InlineData("{\"data\":[]}")]
    [InlineData("{\"data\":{\"action\":\"allow\"}}")]
    [InlineData("{\"data\":{\"check_id\":\"c\"}}")]
    [InlineData("{\"data\":{\"check_id\":7,\"action\":\"allow\"}}")]
    [InlineData("{\"data\":{\"check_id\":\"c\",\"action\":null}}")]
    [InlineData("{\"data\":{\"check_id\":\"c\",\"action\":\"allow\"}} x")]
    [InlineData("{\"data\":{\"check_id\":\"c\",\"action\":\"allow\"}}{}")]
    [InlineData("\ufeff{\"data\":{\"check_id\":\"c\",\"action\":\"allow\"}}")]
    [InlineData("{\"data\":{\"check_id\":\"c\",\"action\":\"allow\",\"n\":NaN}}")]
    [InlineData("{\"data\":{\"check_id\":\"c\",\"action\":\"allow\",}}")]
    [InlineData("{\"data\":{\"check_id\":\"c\",\"action\":\"allow\"}/*c*/}")]
    [InlineData("{\"data\":{\"check_id\":\"c\",\"action\":\"\\ud800\"}}")]
    [InlineData("{'data':{}}")]
    public void AMalformedVerdictIsNull(string body) => Assert.Null(Wire.ParseVerdict(Answer(200, body)));

    [Fact]
    public void AVerdictCutOffOrUnreadIsMalformed()
    {
        Assert.Null(Wire.ParseVerdict(Answer(200, "", truncated: true)));
        Assert.Null(Wire.ParseVerdict(Answer(200, "", bodyError: new NetworkException("x"))));
        Assert.Null(Wire.ParseVerdict(new HttpResponse(200, null, [0x7b, 0xff, 0x7d], false, null)));
        string nested = new string('[', 600) + new string(']', 600);
        Assert.Null(Wire.ParseVerdict(Answer(200, "{\"data\":{\"check_id\":\"c\",\"action\":\"allow\",\"x\":" + nested + "}}")));
    }

    [Fact]
    public void AnErrorBodyIsTyped()
    {
        ServerException e = Wire.ServerError(Answer(400, "{\"ok\":false,\"error\":{\"code\":\"VALIDATION_FAILED\",\"message\":\"bad\","
            + "\"request_id\":\"req-body\",\"details\":[{\"field\":\"ip\",\"issue\":\"invalid\",\"message\":\"not an ip\"},null,{\"field\":\"x\",\"issue\":\"y\"}]}}"));
        Assert.Equal((400, "VALIDATION_FAILED", "bad", "req-body", (string?)null), (e.StatusCode, e.Code, e.ServerMessage, e.RequestId, e.Hint));
        Assert.Equal([new Detail("ip", "invalid", "not an ip"), new Detail("", "", null), new Detail("x", "y", null)], e.Details);
        Assert.Equal("[400] VALIDATION_FAILED: bad", e.Message);
        // A member of the wrong type, and any body that is no error, give no code; the header's request id stays.
        foreach (string body in new[]
        {
            "{\"error\":{\"code\":1,\"message\":\"m\"}}", "{\"error\":{\"code\":\"C\",\"message\":2}}", "{\"error\":{\"code\":\"C\",\"request_id\":3}}",
            "{\"error\":{\"code\":\"C\",\"details\":{}}}", "{\"error\":{\"code\":\"C\",\"details\":[1]}}", "{\"error\":{\"code\":\"C\",\"details\":[{\"field\":1,\"issue\":\"i\"}]}}",
            "{\"error\":{\"code\":\"C\",\"details\":[{\"field\":\"f\",\"issue\":\"i\",\"message\":5}]}}", "{\"error\":\"x\"}", "<html>", "", "[]",
        })
        {
            ServerException x = Wire.ServerError(Answer(422, body));
            Assert.Equal(("", "", "req-1"), (x.Code, x.ServerMessage, x.RequestId));
            Assert.Empty(x.Details);
            Assert.Equal("[422] the answer carries no SignalGate Open Source error", x.Message);
        }
        ServerException noId = Wire.ServerError(Answer(400, "{\"error\":{\"code\":\"C\",\"message\":\"m\",\"request_id\":\"\"}}"));
        Assert.Equal("req-1", noId.RequestId);
        ServerException missing = Wire.ServerError(new HttpResponse(400, null, Encoding.UTF8.GetBytes("{\"error\":{\"code\":\"C\"}}"), false, null));
        Assert.Equal(("C", "", (string?)null), (missing.Code, missing.ServerMessage, missing.RequestId));
        Assert.Equal("", Wire.ServerError(Answer(404, "", truncated: true)).Code);
        Assert.Equal("", Wire.ServerError(Answer(404, "", bodyError: new CheckTimeoutException("t"))).Code);
    }

    [Fact]
    public void TheRenderedServerError()
    {
        Assert.Equal("[401] UNAUTHORIZED: bad key; " + Constants.BaseUrlHint, ServerException.Render(401, "UNAUTHORIZED", "bad key", Constants.BaseUrlHint));
        Assert.Equal("[400] CODE", ServerException.Render(400, "CODE", "", null));
        Assert.Equal("[400] text only", ServerException.Render(400, "", "text only", null));
        Assert.Equal("[404] the answer carries no SignalGate Open Source error; " + Constants.BaseUrlHint, ServerException.Render(404, "", null, Constants.BaseUrlHint));
        ServerException redirect = Wire.ServerError(new HttpResponse(307, [new("Location", ["http://elsewhere.example/"])], [], false, null));
        Assert.Equal("REDIRECT_REFUSED", redirect.Code);
        Assert.Equal("[307] REDIRECT_REFUSED: the server answered 307, a redirect, which this client never follows (the API key is not sent to "
            + "another URL); " + Constants.BaseUrlHint, redirect.Message);
        Assert.Null(Wire.ServerError(Answer(400, "")).Hint);
        Assert.Equal(Constants.BaseUrlHint, Wire.ServerError(Answer(401, "")).Hint);
        MalformedResponseException m = new(200, "req-9");
        Assert.Equal(("MALFORMED_RESPONSE", "MalformedResponse", "req-9", "[200] MALFORMED_RESPONSE: " + MalformedResponseException.MalformedMessage),
            (m.Code, m.ErrorType, m.RequestId, m.Message));
    }

    [Fact]
    public void AnAnswerIsValidated()
    {
        _ = Assert.Throws<ArgumentException>(() => new HttpResponse(99, null, null, false, null));
        _ = Assert.Throws<ArgumentException>(() => new HttpResponse(1000, null, null, false, null));
        _ = Assert.Throws<ArgumentException>(() => new HttpResponse(200, null, new byte[Constants.MaxAnswerBytes + 1], false, null));
        _ = Assert.Throws<ArgumentException>(() => new HttpResponse(200, null, [], true, null));
        _ = Assert.Throws<ArgumentException>(() => new HttpResponse(200, null, null, false, new ConfigException("x")));
        HttpResponse r = new(200, [new("x-request-id", ["", "b"]), new("X-Request-Id", ["c"]), new("Empty", [])], new byte[Constants.MaxAnswerBytes], false, null);
        Assert.Null(r.Header("X-REQUEST-ID"));
        Assert.Equal(["", "b", "c"], r.Headers["X-Request-Id"]);
        Assert.Null(r.Header("Empty"));
        Assert.Null(r.Header("absent"));
        Assert.Equal(Constants.MaxAnswerBytes, r.Body!.Value.Length);
        Assert.Null(new HttpResponse(200, null, null, true, null).Body);
        Assert.Equal("HttpResponse[status=200, bodyBytes=65536, truncated=False, bodyError=none]", r.ToString());
    }

    /// <summary>Encoding keeps to the caller's thread and is quick even for a body at the bound.</summary>
    [Fact]
    public void EncodingAtTheBoundIsQuick()
    {
        Event ev = new("u", "i", "m") { Envelope = "sgo1." + new string('A', 70000) };
        Stopwatch sw = Stopwatch.StartNew();
        for (int i = 0; i < 200; i++)
        {
            _ = Wire.Encode(ev, Now);
        }
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5), sw.Elapsed.ToString());
        _ = Task.CompletedTask;
    }
}
