using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using SignalGate.Oss.Internal;

namespace SignalGate.Oss;

/// <summary>
/// Where the client writes its lines (<see cref="ClientOptions.Logger"/>). The
/// default is a <see cref="ConsoleLogger"/> with DEBUG off;
/// <see cref="DiscardLogger.Instance"/> silences the client, and an adapter of
/// a few lines forwards to Microsoft.Extensions.Logging or any other logger
/// (the README shows one).
/// </summary>
/// <remarks>
/// <para>The client writes INFO once, when it is built (the server it calls,
/// <c>scheme://host:port</c> only); WARN once per distinct envelope_error code
/// and once per distinct unknown action a check answer carries; WARN for every
/// log event the server refuses and every event <see cref="Client.Log"/>
/// cannot encode, once for the first queue-full drop and once for the first
/// envelope replaced for its length; DEBUG for what an outage causes (a
/// failed-open check, a retried or exhausted log, a drop at close), and the
/// counters count each failed-open check and each drop; ERROR only for an
/// injected transport that fails in a way no transport should.</para>
/// <para>Each message starts with <c>signalgate-oss: </c>; the fields are the
/// line's <c>key=value</c> pairs, in order (a null value is left out). No
/// message or field carries the API key, a request body, an event value or a
/// URL other than the server's <c>scheme://host:port</c>. A logger that
/// throws never reaches the caller or the log thread. The methods are called
/// from the caller's threads and from the client's log thread.</para>
/// </remarks>
public interface IClientLogger
{
    /// <summary>A line about what an outage causes: a failed-open check, a retried or exhausted log, a drop at close.</summary>
    /// <param name="message">The message, starting <c>signalgate-oss: </c>.</param>
    /// <param name="fields">The line's fields, in order.</param>
    void Debug(string message, IReadOnlyList<KeyValuePair<string, object?>> fields);

    /// <summary>The line of a client that is built.</summary>
    /// <param name="message">The message, starting <c>signalgate-oss: </c>.</param>
    /// <param name="fields">The line's fields, in order.</param>
    void Info(string message, IReadOnlyList<KeyValuePair<string, object?>> fields);

    /// <summary>A line someone should read: a refused log, an envelope error, an unknown action.</summary>
    /// <param name="message">The message, starting <c>signalgate-oss: </c>.</param>
    /// <param name="fields">The line's fields, in order.</param>
    void Warn(string message, IReadOnlyList<KeyValuePair<string, object?>> fields);

    /// <summary>An injected transport that failed in a way no transport should.</summary>
    /// <param name="message">The message, starting <c>signalgate-oss: </c>.</param>
    /// <param name="fields">The line's fields, in order.</param>
    void Error(string message, IReadOnlyList<KeyValuePair<string, object?>> fields);
}

/// <summary>
/// The default logger: one line per call, <c>&lt;LEVEL&gt; &lt;message&gt; key=value …</c>,
/// written to the process's standard error (<see cref="Console.Error"/>, read
/// at each line), never to standard output; DEBUG lines only when built with
/// <c>debug: true</c>.
/// </summary>
public sealed class ConsoleLogger : IClientLogger
{
    private static readonly Regex Plain = new("^[^\\s\"=]+$", RegexOptions.CultureInvariant);
    private readonly bool _debug;

    /// <summary>A logger of standard error.</summary>
    /// <param name="debug">Whether to write DEBUG lines too (default false).</param>
    public ConsoleLogger(bool debug = false) => _debug = debug;

    /// <inheritdoc/>
    public void Debug(string message, IReadOnlyList<KeyValuePair<string, object?>> fields)
    {
        if (_debug)
        {
            Write("DEBUG", message, fields);
        }
    }

    /// <inheritdoc/>
    public void Info(string message, IReadOnlyList<KeyValuePair<string, object?>> fields) => Write("INFO", message, fields);

    /// <inheritdoc/>
    public void Warn(string message, IReadOnlyList<KeyValuePair<string, object?>> fields) => Write("WARN", message, fields);

    /// <inheritdoc/>
    public void Error(string message, IReadOnlyList<KeyValuePair<string, object?>> fields) => Write("ERROR", message, fields);

    private static void Write(string level, string message, IReadOnlyList<KeyValuePair<string, object?>> fields)
    {
        TextWriter err = Console.Error;
        err.WriteLine(level + " " + FormatLine(message, fields));
    }

    /// <summary>
    /// <c>message key=value key="value with spaces"</c>: a value with a space,
    /// a quote or an <c>=</c> is written as a JSON string, and a null value is
    /// left out. An adapter can use it to write the default logger's lines.
    /// </summary>
    /// <param name="message">The message.</param>
    /// <param name="fields">The fields, in order.</param>
    /// <returns>The line.</returns>
    public static string FormatLine(string message, IReadOnlyList<KeyValuePair<string, object?>>? fields)
    {
        StringBuilder b = new(message);
        if (fields is null)
        {
            return b.ToString();
        }
        foreach (KeyValuePair<string, object?> f in fields)
        {
            if (f.Value is null)
            {
                continue;
            }
            string text = f.Value is IFormattable x ? x.ToString(null, CultureInfo.InvariantCulture) : f.Value.ToString() ?? "";
            _ = b.Append(' ').Append(f.Key).Append('=');
            if (Plain.IsMatch(text) && !text.AsSpan().ContainsAnyInRange('\ud800', '\udfff'))
            {
                _ = b.Append(text);
            }
            else if (!Json.TryQuote(b, text))
            {
                _ = b.Append("\"(not valid Unicode)\"");
            }
        }
        return b.ToString();
    }
}

/// <summary>A logger that writes nothing: <see cref="Instance"/> silences the client.</summary>
public sealed class DiscardLogger : IClientLogger
{
    /// <summary>The one instance.</summary>
    public static readonly DiscardLogger Instance = new();

    private DiscardLogger()
    {
    }

    /// <inheritdoc/>
    public void Debug(string message, IReadOnlyList<KeyValuePair<string, object?>> fields)
    {
    }

    /// <inheritdoc/>
    public void Info(string message, IReadOnlyList<KeyValuePair<string, object?>> fields)
    {
    }

    /// <inheritdoc/>
    public void Warn(string message, IReadOnlyList<KeyValuePair<string, object?>> fields)
    {
    }

    /// <inheritdoc/>
    public void Error(string message, IReadOnlyList<KeyValuePair<string, object?>> fields)
    {
    }
}
