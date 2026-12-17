using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Numerics;
using System.Text;
using System.Text.Json;

namespace SignalGate.Oss.Internal;

/// <summary>The data plane's wire: the request body and the two kinds of answer.</summary>
internal static class Wire
{
    internal const string NotUnicode = "the event holds text that is not valid Unicode (a lone surrogate)";

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>The request body of one event, and whether its envelope was replaced for its length.</summary>
    internal readonly record struct Encoded(byte[] Body, bool EnvelopeReplaced);

    /// <summary>
    /// Validates <paramref name="ev"/> and encodes it once, on the caller's
    /// thread, into the bytes every attempt sends. A missing timestamp is
    /// <paramref name="now"/>. An envelope longer than
    /// <see cref="Constants.MaxEnvelopeBytes"/> as the body carries it is
    /// replaced by <see cref="Constants.OversizedEnvelope"/>; text that is not
    /// valid Unicode is refused whatever its length. The custom object is read
    /// only here, so a later change to it cannot reach the log thread. Any
    /// failure is a <see cref="ConfigException"/> whose message names the
    /// member, never its value.
    /// </summary>
    internal static Encoded Encode(Event? ev, DateTimeOffset now)
    {
        if (ev is null)
        {
            throw new ConfigException("the event must be a " + typeof(Event).FullName + ", got null");
        }
        StringBuilder output = new(256);
        try
        {
            _ = output.Append('{');
            Member(output, "user_id", Required("user_id", ev.UserId));
            _ = output.Append(',');
            Member(output, "ip", Required("ip", ev.Ip));
            _ = output.Append(',');
            Member(output, "method", Required("method", ev.Method));
            _ = output.Append(',');
            Member(output, "timestamp", Timestamp(ev.Timestamp, now));
            bool replaced = false;
            string? envelope = ev.Envelope;
            if (!string.IsNullOrEmpty(envelope))
            {
                _ = output.Append(",\"envelope\":");
                int mark = output.Length;
                int size = Json.Quote(output, envelope);
                if (size > Constants.MaxEnvelopeBytes)
                {
                    output.Length = mark;
                    _ = Json.Quote(output, Constants.OversizedEnvelope);
                    replaced = true;
                }
            }
            IReadOnlyDictionary<string, object?>? custom = ev.Custom;
            if (custom is not null)
            {
                _ = output.Append(",\"custom\":");
                new CustomWriter(output).Value(custom, 0);
            }
            _ = output.Append('}');
            return new Encoded(StrictUtf8.GetBytes(output.ToString()), replaced);
        }
        catch (Json.NotUnicodeException)
        {
            throw new ConfigException(NotUnicode);
        }
    }

    private static string Required(string name, string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            throw new ConfigException("event." + name + " is required");
        }
        return value;
    }

    private static void Member(StringBuilder output, string name, string value)
    {
        _ = output.Append('"').Append(name).Append("\":");
        _ = Json.Quote(output, value);
    }

    private static string Timestamp(object? ts, DateTimeOffset now)
    {
        switch (ts)
        {
            case null:
                return FormatTime(now);
            case string s:
                if (s.Length == 0)
                {
                    throw new ConfigException("event.timestamp is empty; leave it null for now");
                }
                return s;
            case DateTimeOffset o:
                return FormatTime(o);
            case DateTime d:
                if (d.Kind == DateTimeKind.Unspecified)
                {
                    throw new ConfigException("event.timestamp is a DateTime of kind Unspecified, whose time zone is unknown: "
                        + "give a DateTimeOffset, or a DateTime of kind Utc or Local");
                }
                return FormatTime(new DateTimeOffset(d.Kind == DateTimeKind.Utc ? d : d.ToUniversalTime(), TimeSpan.Zero));
            default:
                throw new ConfigException("event.timestamp must be a DateTimeOffset, a DateTime of kind Utc or Local, an RFC 3339 "
                    + "string or null, got " + TypeName(ts.GetType()));
        }
    }

    /// <summary>A type's name as C# writes it (<c>System.Collections.Generic.HashSet&lt;System.Int32&gt;</c>), never a value of it.</summary>
    internal static string TypeName(Type t)
    {
        if (!t.IsGenericType)
        {
            return (t.FullName ?? t.Name).Replace('+', '.');
        }
        string name = t.GetGenericTypeDefinition().FullName ?? t.Name;
        int tick = name.IndexOf('`', StringComparison.Ordinal);
        if (tick >= 0)
        {
            name = name[..tick];
        }
        return name.Replace('+', '.') + "<" + string.Join(", ", Array.ConvertAll(t.GetGenericArguments(), TypeName)) + ">";
    }

    /// <summary>UTC RFC 3339 with exactly three fractional digits (truncated) and <c>Z</c>.</summary>
    internal static string FormatTime(DateTimeOffset t) =>
        t.UtcDateTime.ToString("yyyy'-'MM'-'dd'T'HH':'mm':'ss'.'fff'Z'", CultureInfo.InvariantCulture);

    /// <summary>Writes the custom object: JSON values of .NET, refusing anything else by its type, never its value.</summary>
    private sealed class CustomWriter
    {
        private readonly StringBuilder _output;
        private readonly HashSet<object> _open = new(ReferenceEqualityComparer.Instance);

        internal CustomWriter(StringBuilder output) => _output = output;

        internal void Value(object? v, int depth)
        {
            if (depth > Json.MaxDepth)
            {
                throw new ConfigException("event.custom is nested too deeply to be sent as JSON");
            }
            switch (v)
            {
                case null:
                    _ = _output.Append("null");
                    break;
                case string s:
                    _ = Json.Quote(_output, s);
                    break;
                case bool b:
                    _ = _output.Append(b ? "true" : "false");
                    break;
                case sbyte or byte or short or ushort or int or uint or long or ulong or Int128 or UInt128 or BigInteger:
                    _ = _output.Append(((IFormattable)v).ToString(null, CultureInfo.InvariantCulture));
                    break;
                case decimal m:
                    _ = _output.Append(m.ToString(CultureInfo.InvariantCulture));
                    break;
                case double d:
                    _ = _output.Append(Json.Number(d)
                        ?? throw new ConfigException("event.custom holds a non-finite Double (NaN or an infinity), which JSON cannot hold"));
                    break;
                case float f:
                    _ = _output.Append(Json.Number(f)
                        ?? throw new ConfigException("event.custom holds a non-finite Single (NaN or an infinity), which JSON cannot hold"));
                    break;
                case JsonElement e:
                    Element(e, depth);
                    break;
                case byte[]:
                    throw new ConfigException("event.custom holds a System.Byte[], bytes that are not JSON; send them as a string "
                        + "(base64, for example)");
                case IReadOnlyDictionary<string, object?> map:
                    Object(map, depth, ReadOnlyEntries(map));
                    break;
                case IDictionary map:
                    Object(map, depth, Entries(map));
                    break;
                case IList list:
                    List(list, depth);
                    break;
                default:
                    throw new ConfigException("event.custom holds a value of type " + TypeName(v.GetType())
                        + ", which is not JSON (a string, a bool, a .NET number, a JsonElement, a list, a dictionary with string "
                        + "keys or null)");
            }
        }

        private static List<KeyValuePair<object?, object?>> ReadOnlyEntries(IReadOnlyDictionary<string, object?> map)
        {
            List<KeyValuePair<object?, object?>> entries = [];
            try
            {
                foreach (KeyValuePair<string, object?> e in map)
                {
                    entries.Add(new KeyValuePair<object?, object?>(e.Key, e.Value));
                }
            }
            catch (Exception x) when (x is not ConfigException)
            {
                throw new ConfigException("event.custom cannot be read: reading it raised " + TypeName(x.GetType()));
            }
            return entries;
        }

        private static List<KeyValuePair<object?, object?>> Entries(IDictionary map)
        {
            List<KeyValuePair<object?, object?>> entries = [];
            try
            {
                IDictionaryEnumerator it = map.GetEnumerator();
                while (it.MoveNext())
                {
                    DictionaryEntry e = it.Entry;
                    entries.Add(new KeyValuePair<object?, object?>(e.Key, e.Value));
                }
            }
            catch (Exception x) when (x is not ConfigException)
            {
                throw new ConfigException("event.custom cannot be read: reading it raised " + TypeName(x.GetType()));
            }
            return entries;
        }

        private void Enter(object container)
        {
            if (!_open.Add(container))
            {
                throw new ConfigException("event.custom holds a cycle (a dictionary or list that holds itself)");
            }
        }

        private void Object(object map, int depth, List<KeyValuePair<object?, object?>> entries)
        {
            Enter(map);
            _ = _output.Append('{');
            bool first = true;
            foreach (KeyValuePair<object?, object?> e in entries)
            {
                if (e.Key is not string k)
                {
                    throw new ConfigException("event.custom has a " + (e.Key is null ? "null" : TypeName(e.Key.GetType()))
                        + " key; every key of a JSON object is a string");
                }
                if (!first)
                {
                    _ = _output.Append(',');
                }
                first = false;
                _ = Json.Quote(_output, k);
                _ = _output.Append(':');
                Value(e.Value, depth + 1);
            }
            _ = _output.Append('}');
            _ = _open.Remove(map);
        }

        private void List(IList list, int depth)
        {
            Enter(list);
            List<object?> items = [];
            try
            {
                foreach (object? item in list)
                {
                    items.Add(item);
                }
            }
            catch (Exception x) when (x is not ConfigException)
            {
                throw new ConfigException("event.custom cannot be read: reading it raised " + TypeName(x.GetType()));
            }
            _ = _output.Append('[');
            for (int i = 0; i < items.Count; i++)
            {
                if (i > 0)
                {
                    _ = _output.Append(',');
                }
                Value(items[i], depth + 1);
            }
            _ = _output.Append(']');
            _ = _open.Remove(list);
        }

        private void Element(JsonElement e, int depth)
        {
            if (depth > Json.MaxDepth)
            {
                throw new ConfigException("event.custom is nested too deeply to be sent as JSON");
            }
            switch (e.ValueKind)
            {
                case JsonValueKind.Object:
                    _ = _output.Append('{');
                    bool first = true;
                    foreach (JsonProperty p in e.EnumerateObject())
                    {
                        if (!first)
                        {
                            _ = _output.Append(',');
                        }
                        first = false;
                        _ = Json.Quote(_output, p.Name);
                        _ = _output.Append(':');
                        Element(p.Value, depth + 1);
                    }
                    _ = _output.Append('}');
                    break;
                case JsonValueKind.Array:
                    _ = _output.Append('[');
                    int i = 0;
                    foreach (JsonElement item in e.EnumerateArray())
                    {
                        if (i++ > 0)
                        {
                            _ = _output.Append(',');
                        }
                        Element(item, depth + 1);
                    }
                    _ = _output.Append(']');
                    break;
                case JsonValueKind.String:
                    _ = Json.Quote(_output, Json.Text(e) ?? throw new Json.NotUnicodeException());
                    break;
                case JsonValueKind.Number:
                    _ = _output.Append(e.GetRawText());
                    break;
                case JsonValueKind.True:
                    _ = _output.Append("true");
                    break;
                case JsonValueKind.False:
                    _ = _output.Append("false");
                    break;
                case JsonValueKind.Null:
                    _ = _output.Append("null");
                    break;
                default:
                    throw new ConfigException("event.custom holds a JsonElement with no value (default(JsonElement))");
            }
        }
    }

    // Answers.

    /// <summary>
    /// Reads a 2xx check answer: <c>{"data": {"check_id", "action",
    /// "processing_time_us"?, "envelope_error"?}}</c> with unknown members
    /// ignored. Null (malformed) when it is not one JSON object, has no data
    /// object, lacks a string action or check_id, or was longer than the cap.
    /// </summary>
    internal static CheckResult? ParseVerdict(HttpResponse resp)
    {
        if (resp.Truncated || resp.Body is not ReadOnlyMemory<byte> body)
        {
            return null;
        }
        using JsonDocument? doc = Json.Read(body);
        if (doc is null || !Json.Member(doc.RootElement, "data", out JsonElement d) || d.ValueKind != JsonValueKind.Object)
        {
            return null;
        }
        string? action = Json.Member(d, "action", out JsonElement a) ? Json.Text(a) : null;
        string? checkId = Json.Member(d, "check_id", out JsonElement c) ? Json.Text(c) : null;
        if (action is null || checkId is null)
        {
            return null;
        }
        long? processing = Json.Member(d, "processing_time_us", out JsonElement p) && p.ValueKind == JsonValueKind.Number
            && p.TryGetInt64(out long us) ? us : null;
        string? envelopeError = Json.Member(d, "envelope_error", out JsonElement ee) ? Json.Text(ee) : null;
        return new CheckResult(checkId, action, string.IsNullOrEmpty(envelopeError) ? null : envelopeError, processing,
            resp.Header("X-Request-Id"), false);
    }

    /// <summary>The typed members of a SignalGate Open Source error answer.</summary>
    private sealed record ErrorBody(string Code, string Message, string RequestId, List<Detail> Details);

    /// <summary>The error body of <paramref name="body"/>, or null when it is not one.</summary>
    private static ErrorBody? ReadErrorBody(ReadOnlyMemory<byte> body)
    {
        using JsonDocument? doc = Json.Read(body);
        if (doc is null || !Json.Member(doc.RootElement, "error", out JsonElement e) || e.ValueKind != JsonValueKind.Object)
        {
            return null;
        }
        string? code = TextMember(e, "code");
        string? message = TextMember(e, "message");
        string? requestId = TextMember(e, "request_id");
        if (code is null || message is null || requestId is null)
        {
            return null;
        }
        List<Detail> details = [];
        if (Json.Member(e, "details", out JsonElement raw) && raw.ValueKind != JsonValueKind.Null)
        {
            if (raw.ValueKind != JsonValueKind.Array)
            {
                return null;
            }
            foreach (JsonElement item in raw.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.Null)
                {
                    details.Add(new Detail("", "", null)); // a null entry is an empty detail
                    continue;
                }
                if (item.ValueKind != JsonValueKind.Object)
                {
                    return null;
                }
                string? field = TextMember(item, "field");
                string? issue = TextMember(item, "issue");
                string? msg = null;
                if (Json.Member(item, "message", out JsonElement m) && m.ValueKind != JsonValueKind.Null)
                {
                    msg = Json.Text(m);
                    if (msg is null)
                    {
                        return null;
                    }
                }
                if (field is null || issue is null)
                {
                    return null;
                }
                details.Add(new Detail(field, issue, msg));
            }
        }
        return new ErrorBody(code, message, requestId, details);
    }

    /// <summary>A string member: absent or null is <c>""</c>, another type is no string (null).</summary>
    private static string? TextMember(JsonElement obj, string name)
    {
        if (!Json.Member(obj, name, out JsonElement v) || v.ValueKind == JsonValueKind.Null)
        {
            return "";
        }
        return Json.Text(v);
    }

    /// <summary>
    /// The <see cref="ServerException"/> of a non-2xx answer. A 3xx is
    /// <c>REDIRECT_REFUSED</c>. A body that is not a SignalGate Open Source
    /// error (another kind of server, an unreadable body or one over the cap)
    /// gives an empty code. A 401, a 404 and a 3xx carry the base URL hint.
    /// </summary>
    internal static ServerException ServerError(HttpResponse resp)
    {
        int status = resp.StatusCode;
        string code = "";
        string message = "";
        string? requestId = resp.Header("X-Request-Id");
        IReadOnlyList<Detail> details = [];
        if (status is >= 300 and < 400)
        {
            code = "REDIRECT_REFUSED";
            message = "the server answered " + status.ToString(CultureInfo.InvariantCulture) + ", a redirect, which this client "
                + "never follows (the API key is not sent to another URL)";
        }
        else if (resp.BodyError is null && !resp.Truncated && resp.Body is ReadOnlyMemory<byte> body)
        {
            ErrorBody? b = ReadErrorBody(body);
            if (b is not null)
            {
                code = b.Code;
                message = b.Message;
                details = b.Details;
                if (b.RequestId.Length > 0)
                {
                    requestId = b.RequestId;
                }
            }
        }
        string? hint = status is 401 or 404 or (>= 300 and < 400) ? Constants.BaseUrlHint : null;
        return ServerException.Of(status, code, message, requestId, details, hint);
    }
}
