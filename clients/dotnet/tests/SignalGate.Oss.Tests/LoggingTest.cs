using System;
using System.Collections.Generic;
using System.IO;
using Xunit;

namespace SignalGate.Oss.Tests;

/// <summary>The default logger's lines, the line format, and the logger that writes nothing.</summary>
public sealed class LoggingTest
{
    private static readonly KeyValuePair<string, object?>[] Fields =
    [
        new("server", "http://h:80"),
        new("n", 42),
        new("skipped", null),
        new("text", "has a space"),
        new("eq", "a=b"),
        new("quote", "say \"x\""),
        new("ratio", 0.5),
        new("bad", "\ud800"),
    ];

    [Fact]
    public void TheLineFormat()
    {
        Assert.Equal("signalgate-oss: m server=http://h:80 n=42 text=\"has a space\" eq=\"a=b\" quote=\"say \\\"x\\\"\" ratio=0.5 bad=\"(not valid Unicode)\"",
            ConsoleLogger.FormatLine("signalgate-oss: m", Fields));
        Assert.Equal("m", ConsoleLogger.FormatLine("m", null));
        Assert.Equal("m e=\"\"", ConsoleLogger.FormatLine("m", [new("e", "")]));
    }

    [Fact]
    public void TheConsoleLoggerWritesEveryLevelButDebugToStandardError()
    {
        TextWriter err = Console.Error;
        TextWriter output = Console.Out;
        using StringWriter capturedErr = new();
        using StringWriter capturedOut = new();
        Console.SetError(capturedErr);
        Console.SetOut(capturedOut);
        try
        {
            ConsoleLogger l = new();
            l.Debug("d", []);
            l.Info("i", [new("k", "v")]);
            l.Warn("w", []);
            l.Error("e", []);
            new ConsoleLogger(debug: true).Debug("d2", []);
        }
        finally
        {
            Console.SetError(err);
            Console.SetOut(output);
        }
        string nl = Environment.NewLine;
        Assert.Equal("INFO i k=v" + nl + "WARN w" + nl + "ERROR e" + nl + "DEBUG d2" + nl, capturedErr.ToString());
        Assert.Equal("", capturedOut.ToString());
    }

    [Fact]
    public void TheDiscardLoggerIsOneInstanceThatWritesNothing()
    {
        Assert.Same(DiscardLogger.Instance, DiscardLogger.Instance);
        TextWriter err = Console.Error;
        using StringWriter captured = new();
        Console.SetError(captured);
        try
        {
            DiscardLogger.Instance.Debug("d", Fields);
            DiscardLogger.Instance.Info("i", Fields);
            DiscardLogger.Instance.Warn("w", Fields);
            DiscardLogger.Instance.Error("e", Fields);
        }
        finally
        {
            Console.SetError(err);
        }
        Assert.Equal("", captured.ToString());
    }
}
