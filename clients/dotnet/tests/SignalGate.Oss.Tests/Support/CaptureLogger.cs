using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace SignalGate.Oss.Tests;

/// <summary>A logger that keeps every line at every level, for the tests; the T1 runner shares it.</summary>
public sealed class CaptureLogger : IClientLogger
{
    public sealed record Line(string Level, string Message, IReadOnlyList<KeyValuePair<string, object?>> Fields)
    {
        public string Text => ConsoleLogger.FormatLine(Message, Fields);
    }

    private readonly List<Line> _lines = [];

    public void Debug(string message, IReadOnlyList<KeyValuePair<string, object?>> fields) => Add("DEBUG", message, fields);

    public void Info(string message, IReadOnlyList<KeyValuePair<string, object?>> fields) => Add("INFO", message, fields);

    public void Warn(string message, IReadOnlyList<KeyValuePair<string, object?>> fields) => Add("WARN", message, fields);

    public void Error(string message, IReadOnlyList<KeyValuePair<string, object?>> fields) => Add("ERROR", message, fields);

    private void Add(string level, string message, IReadOnlyList<KeyValuePair<string, object?>> fields)
    {
        lock (_lines)
        {
            _lines.Add(new Line(level, message, [.. fields]));
        }
    }

    public List<Line> Lines()
    {
        lock (_lines)
        {
            return [.. _lines];
        }
    }

    public int Count(string level) => Lines().Count(l => l.Level == level);

    /// <summary>The DEBUG lines of a check that failed open whose error_type is <paramref name="errorType"/>.</summary>
    public int FailedOpen(string errorType) => Lines().Count(l => l.Level == "DEBUG" && l.Message == "signalgate-oss: check failed open"
        && l.Fields.Any(f => f.Key == "error_type" && f.Value as string == errorType));

    /// <summary>Every line, one per line, for messages.</summary>
    public string Dump()
    {
        StringBuilder b = new();
        foreach (Line l in Lines())
        {
            _ = b.Append(l.Level).Append(' ').Append(l.Text).Append('\n');
        }
        return b.ToString();
    }
}
