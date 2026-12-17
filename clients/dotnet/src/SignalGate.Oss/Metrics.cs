using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace SignalGate.Oss;

/// <summary>
/// The client's counters, labelled and thread-safe. A counter is its name plus
/// a set of label pairs; the order of the labels does not matter. The client
/// increments them; callers read them with <see cref="Get(string, IReadOnlyDictionary{string, string}?)"/>
/// and <see cref="Snapshot"/>.
/// </summary>
public sealed class Metrics
{
    private readonly object _lock = new();
    private readonly Dictionary<string, long> _counters = new(StringComparer.Ordinal);

    internal Metrics()
    {
    }

    /// <summary>
    /// The flat key of a counter, <c>name{k="v",...}</c> with the labels sorted
    /// by key, or the bare name when it has none.
    /// </summary>
    internal static string Key(string name, IReadOnlyDictionary<string, string>? labels)
    {
        if (labels is null || labels.Count == 0)
        {
            return name;
        }
        StringBuilder b = new StringBuilder(name).Append('{');
        bool first = true;
        foreach (KeyValuePair<string, string> e in labels.OrderBy(e => e.Key, StringComparer.Ordinal))
        {
            if (!first)
            {
                _ = b.Append(',');
            }
            first = false;
            _ = b.Append(e.Key).Append("=\"").Append(e.Value).Append('"');
        }
        return b.Append('}').ToString();
    }

    internal void Inc(string name) => Add(name);

    internal void Inc(string name, string labelKey, string labelValue) =>
        Add(Key(name, new Dictionary<string, string>(StringComparer.Ordinal) { [labelKey] = labelValue }));

    internal void Inc(string name, string labelKey, string labelValue, long n)
    {
        string key = Key(name, new Dictionary<string, string>(StringComparer.Ordinal) { [labelKey] = labelValue });
        lock (_lock)
        {
            _ = _counters.TryGetValue(key, out long v);
            _counters[key] = v + n;
        }
    }

    private void Add(string key)
    {
        lock (_lock)
        {
            _ = _counters.TryGetValue(key, out long v);
            _counters[key] = v + 1;
        }
    }

    /// <summary>The value of an unlabelled counter.</summary>
    /// <param name="name">The counter.</param>
    /// <returns>Its value, 0 when it was never counted.</returns>
    public long Get(string name) => Get(name, null);

    /// <summary>The value of a counter for one label set.</summary>
    /// <param name="name">The counter.</param>
    /// <param name="labels">Its labels (null or empty for none).</param>
    /// <returns>Its value, 0 when it was never counted.</returns>
    public long Get(string name, IReadOnlyDictionary<string, string>? labels)
    {
        ArgumentNullException.ThrowIfNull(name);
        string key = Key(name, labels);
        lock (_lock)
        {
            return _counters.TryGetValue(key, out long v) ? v : 0;
        }
    }

    /// <summary>
    /// Every counter by its flat key, for example
    /// <c>log_dropped_total{reason="queue_full"}</c>, sorted by key.
    /// </summary>
    /// <returns>A copy of the counters.</returns>
    public IReadOnlyDictionary<string, long> Snapshot()
    {
        lock (_lock)
        {
            return new SortedDictionary<string, long>(_counters, StringComparer.Ordinal);
        }
    }

    /// <summary>The counters, as <see cref="Snapshot"/> gives them.</summary>
    /// <returns>The text.</returns>
    public override string ToString() =>
        "Metrics{" + string.Join(", ", Snapshot().Select(e => e.Key + "=" + e.Value)) + "}";
}
