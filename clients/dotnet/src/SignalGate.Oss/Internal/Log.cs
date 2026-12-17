using System;
using System.Collections.Generic;

namespace SignalGate.Oss.Internal;

/// <summary>
/// The client's lines, written to its <see cref="IClientLogger"/>: each message
/// starts with <see cref="Constants.LogPrefix"/>, and a logger that throws
/// never reaches the caller or the log thread.
/// </summary>
internal sealed class Log
{
    private readonly IClientLogger _logger;

    internal Log(IClientLogger logger) => _logger = logger;

    internal void Debug(string message, params (string Key, object? Value)[] fields) => Emit(0, message, fields);

    internal void Info(string message, params (string Key, object? Value)[] fields) => Emit(1, message, fields);

    internal void Warn(string message, params (string Key, object? Value)[] fields) => Emit(2, message, fields);

    internal void Error(string message, params (string Key, object? Value)[] fields) => Emit(3, message, fields);

    private void Emit(int level, string message, (string Key, object? Value)[] fields)
    {
        try
        {
            KeyValuePair<string, object?>[] kv = new KeyValuePair<string, object?>[fields.Length];
            for (int i = 0; i < fields.Length; i++)
            {
                kv[i] = new KeyValuePair<string, object?>(fields[i].Key, fields[i].Value);
            }
            string m = Constants.LogPrefix + message;
            switch (level)
            {
                case 0:
                    _logger.Debug(m, kv);
                    break;
                case 1:
                    _logger.Info(m, kv);
                    break;
                case 2:
                    _logger.Warn(m, kv);
                    break;
                default:
                    _logger.Error(m, kv);
                    break;
            }
        }
#pragma warning disable CA1031 // A failing logger must never reach the caller or the log thread.
        catch (Exception)
#pragma warning restore CA1031
        {
        }
    }

    /// <summary>Remembers up to <see cref="Constants.MaxDistinct"/> values, for the once-only warnings.</summary>
    internal sealed class OnceSet
    {
        private readonly HashSet<string> _seen = new(StringComparer.Ordinal);

        /// <summary>Whether <paramref name="v"/> is new (and remembers it); a value past the bound is never new.</summary>
        internal bool First(string v)
        {
            lock (_seen)
            {
                if (_seen.Contains(v) || _seen.Count >= Constants.MaxDistinct)
                {
                    return false;
                }
                _ = _seen.Add(v);
                return true;
            }
        }
    }
}
