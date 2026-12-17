using System;
using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Unicode;

namespace SignalGate.Oss.Internal;

/// <summary>
/// The client's JSON: the writers the request body is made of, and the strict
/// reading of the server's answers.
/// </summary>
internal static class Json
{
    /// <summary>The deepest nesting either side handles; deeper input is refused, never a stack overflow.</summary>
    internal const int MaxDepth = 512;

    private static readonly JsonDocumentOptions ReadOptions = new()
    {
        MaxDepth = MaxDepth,
        CommentHandling = JsonCommentHandling.Disallow,
        AllowTrailingCommas = false,
    };

    private const string Hex = "0123456789abcdef";

    /// <summary>Thrown by <see cref="Quote"/> for a lone surrogate, which has no UTF-8 form.</summary>
    internal sealed class NotUnicodeException : Exception
    {
        public NotUnicodeException()
            : base("a lone surrogate")
        {
        }

        public NotUnicodeException(string message)
            : base(message)
        {
        }

        public NotUnicodeException(string message, Exception innerException)
            : base(message, innerException)
        {
        }
    }

    /// <summary>
    /// Writes <paramref name="s"/> as a JSON string: <c>"</c> and <c>\</c>
    /// escaped, the short escapes for backspace, form feed, newline, carriage
    /// return and tab, a six-byte <c>\u00XX</c> escape for any other control
    /// character, and everything else as written (no HTML escaping; U+2028 and
    /// U+2029 raw, as the Node, Python and Java clients write them).
    /// </summary>
    /// <returns>The bytes of the string's content in UTF-8, quotes excluded.</returns>
    /// <exception cref="NotUnicodeException">For a lone surrogate.</exception>
    internal static int Quote(StringBuilder output, string s)
    {
        _ = output.Append('"');
        int bytes = 0;
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            switch (c)
            {
                case '"':
                    _ = output.Append("\\\"");
                    bytes += 2;
                    continue;
                case '\\':
                    _ = output.Append("\\\\");
                    bytes += 2;
                    continue;
                case '\b':
                    _ = output.Append("\\b");
                    bytes += 2;
                    continue;
                case '\f':
                    _ = output.Append("\\f");
                    bytes += 2;
                    continue;
                case '\n':
                    _ = output.Append("\\n");
                    bytes += 2;
                    continue;
                case '\r':
                    _ = output.Append("\\r");
                    bytes += 2;
                    continue;
                case '\t':
                    _ = output.Append("\\t");
                    bytes += 2;
                    continue;
                default:
                    break;
            }
            if (c < 0x20)
            {
                _ = output.Append("\\u00").Append(Hex[c >> 4]).Append(Hex[c & 0xf]);
                bytes += 6;
            }
            else if (c < 0x80)
            {
                _ = output.Append(c);
                bytes += 1;
            }
            else if (c < 0x800)
            {
                _ = output.Append(c);
                bytes += 2;
            }
            else if (char.IsHighSurrogate(c))
            {
                if (i + 1 >= s.Length || !char.IsLowSurrogate(s[i + 1]))
                {
                    throw new NotUnicodeException();
                }
                _ = output.Append(c).Append(s[++i]);
                bytes += 4;
            }
            else if (char.IsLowSurrogate(c))
            {
                throw new NotUnicodeException();
            }
            else
            {
                _ = output.Append(c);
                bytes += 3;
            }
        }
        _ = output.Append('"');
        return bytes;
    }

    /// <summary><see cref="Quote"/> that leaves <paramref name="output"/> as it was and returns false for text that is not Unicode.</summary>
    internal static bool TryQuote(StringBuilder output, string s)
    {
        int mark = output.Length;
        try
        {
            _ = Quote(output, s);
            return true;
        }
        catch (NotUnicodeException)
        {
            output.Length = mark;
            return false;
        }
    }

    /// <summary>
    /// The shortest digits that read back as <paramref name="d"/>, whatever
    /// the culture (<c>0.1</c>, <c>1E+21</c>, <c>1E-07</c>); null for NaN and
    /// the infinities.
    /// </summary>
    internal static string? Number(double d) =>
        double.IsFinite(d) ? d.ToString("R", CultureInfo.InvariantCulture) : null;

    /// <summary><see cref="Number(double)"/> for a float: its own shortest digits, never its widened double's.</summary>
    internal static string? Number(float f) =>
        float.IsFinite(f) ? f.ToString("R", CultureInfo.InvariantCulture) : null;

    /// <summary>
    /// Reads exactly one JSON value in UTF-8: invalid UTF-8, a byte order mark,
    /// NaN and Infinity, a comment, a trailing comma, more than
    /// <see cref="MaxDepth"/> levels of nesting and any data after the value
    /// are refused (null). A repeated member's last value is the one
    /// <see cref="Member"/> finds.
    /// </summary>
    internal static JsonDocument? Read(ReadOnlyMemory<byte> utf8)
    {
        ReadOnlySpan<byte> span = utf8.Span;
        if (span.Length >= 3 && span[0] == 0xEF && span[1] == 0xBB && span[2] == 0xBF)
        {
            return null;
        }
        if (!Utf8.IsValid(span))
        {
            return null;
        }
        try
        {
            return JsonDocument.Parse(utf8, ReadOptions);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>The member <paramref name="name"/> of an object, the last one when it is repeated; false for none or for a value that is no object.</summary>
    internal static bool Member(JsonElement obj, string name, out JsonElement value)
    {
        value = default;
        if (obj.ValueKind != JsonValueKind.Object)
        {
            return false;
        }
        bool found = false;
        foreach (JsonProperty p in obj.EnumerateObject())
        {
            if (p.NameEquals(name))
            {
                value = p.Value;
                found = true;
            }
        }
        return found;
    }

    /// <summary>The text of a string value, or null for another kind or for text that is not Unicode.</summary>
    internal static string? Text(JsonElement v)
    {
        if (v.ValueKind != JsonValueKind.String)
        {
            return null;
        }
        try
        {
            return v.GetString();
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }
}
