using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Xunit;

namespace SignalGate.Oss.Tests;

/// <summary>The counters' flat keys and their thread safety.</summary>
public sealed class MetricsTest
{
    [Fact]
    public void TheFlatKeyAndTheSnapshot()
    {
        Metrics m = new();
        m.Inc("check_failed_open_total");
        m.Inc("check_failed_open_total");
        m.Inc("log_dropped_total", "reason", "queue_full");
        m.Inc("log_dropped_total", "reason", "closed", 3);
        Assert.Equal("log_dropped_total{reason=\"closed\"}", Metrics.Key("log_dropped_total", new Dictionary<string, string> { ["reason"] = "closed" }));
        Assert.Equal("x{a=\"1\",b=\"2\"}", Metrics.Key("x", new Dictionary<string, string> { ["b"] = "2", ["a"] = "1" }));
        Assert.Equal("x", Metrics.Key("x", new Dictionary<string, string>()));
        Assert.Equal(2, m.Get("check_failed_open_total"));
        Assert.Equal(1, m.Get("log_dropped_total", new Dictionary<string, string> { ["reason"] = "queue_full" }));
        Assert.Equal(3, m.Get("log_dropped_total", new Dictionary<string, string> { ["reason"] = "closed" }));
        Assert.Equal(0, m.Get("log_dropped_total"));
        Assert.Equal(0, m.Get("never"));
        Assert.Equal(["check_failed_open_total", "log_dropped_total{reason=\"closed\"}", "log_dropped_total{reason=\"queue_full\"}"], m.Snapshot().Keys);
        IReadOnlyDictionary<string, long> snap = m.Snapshot();
        m.Inc("check_failed_open_total");
        Assert.Equal(2, snap["check_failed_open_total"]);
        Assert.Equal("Metrics{check_failed_open_total=3, log_dropped_total{reason=\"closed\"}=3, log_dropped_total{reason=\"queue_full\"}=1}", m.ToString());
    }

    [Fact]
    public async Task CountersAreThreadSafe()
    {
        Metrics m = new();
        await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(() =>
        {
            for (int i = 0; i < 10_000; i++)
            {
                m.Inc("n");
                m.Inc("l", "k", "v");
            }
        })));
        Assert.Equal(80_000, m.Get("n"));
        Assert.Equal(80_000, m.Get("l", new Dictionary<string, string> { ["k"] = "v" }));
    }
}
