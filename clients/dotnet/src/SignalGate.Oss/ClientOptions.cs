namespace SignalGate.Oss;

/// <summary>
/// The options of a <see cref="Client"/>, each with the default of the other
/// SignalGate Open Source clients; the client checks them when it is built.
/// </summary>
public sealed class ClientOptions
{
    /// <summary>The deadline of one check, the answer's body included (default 3000; at least 1).</summary>
    public int CheckTimeoutMs { get; init; } = Constants.DefaultCheckTimeoutMs;

    /// <summary>The deadline of each log attempt, the answer's body included (default 1000; at least 1).</summary>
    public int LogTimeoutMs { get; init; } = Constants.DefaultLogTimeoutMs;

    /// <summary>The size of the bounded log queue (default 10000; at least 1).</summary>
    public int LogQueueCapacity { get; init; } = Constants.DefaultLogQueueCapacity;

    /// <summary>The retries after the first log attempt (default 3, so 4 attempts; at least 0).</summary>
    public int LogMaxRetries { get; init; } = Constants.DefaultLogMaxRetries;

    /// <summary>The base of the exponential backoff between log attempts (default 200, then 400 and 800; at least 0).</summary>
    public int LogRetryBaseMs { get; init; } = Constants.DefaultLogRetryBaseMs;

    /// <summary>Whether a check fails open (default true); with false, the check throws the error instead of returning an allow.</summary>
    public bool FailOpen { get; init; } = Constants.DefaultFailOpen;

    /// <summary>
    /// An <see cref="ITransport"/> in place of the network, chiefly for tests;
    /// null (the default) for the client's own <see cref="HttpTransport"/>.
    /// The client does not own it and never disposes it.
    /// </summary>
    public ITransport? Transport { get; init; }

    /// <summary>
    /// The logger; null (the default) for a <see cref="ConsoleLogger"/> of
    /// standard error with DEBUG off. <see cref="DiscardLogger.Instance"/>
    /// silences the client.
    /// </summary>
    public IClientLogger? Logger { get; init; }

    /// <summary>The numeric options and whether a transport and a logger are set.</summary>
    /// <returns>The text.</returns>
    public override string ToString() =>
        "ClientOptions[checkTimeoutMs=" + CheckTimeoutMs + ", logTimeoutMs=" + LogTimeoutMs + ", logQueueCapacity="
        + LogQueueCapacity + ", logMaxRetries=" + LogMaxRetries + ", logRetryBaseMs=" + LogRetryBaseMs + ", failOpen="
        + FailOpen + ", transport=" + (Transport is null ? "default" : "set") + ", logger="
        + (Logger is null ? "default" : "set") + "]";
}
