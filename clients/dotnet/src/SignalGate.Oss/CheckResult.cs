namespace SignalGate.Oss;

/// <summary>
/// The verdict <see cref="Client.CheckAsync"/> returns. Only
/// <see cref="Constants.ActionBlock"/> blocks: use <see cref="IsBlock"/>. An
/// action this client does not know (from a later server) is passed through
/// verbatim with a warning and does not block.
/// </summary>
public sealed class CheckResult
{
    internal CheckResult(string? checkId, string action, string? envelopeError, long? processingTimeUs, string? requestId,
        bool failedOpen)
    {
        CheckId = checkId;
        Action = action;
        EnvelopeError = envelopeError;
        ProcessingTimeUs = processingTimeUs;
        RequestId = requestId;
        FailedOpen = failedOpen;
    }

    /// <summary>The allow the client makes up when the server gave no verdict.</summary>
    internal static CheckResult FailedOpenAllow(string? requestId) =>
        new(null, Constants.ActionAllow, null, null, requestId, true);

    /// <summary>The server's UUIDv7 id of this check (the id the admin plane's explain route takes); null when the client failed open.</summary>
    public string? CheckId { get; }

    /// <summary>The verdict, verbatim: <c>allow</c>, <c>dry_run_block</c>, <c>block</c> or an action of a later server.</summary>
    public string Action { get; }

    /// <summary>Whether the verdict blocks: only <c>block</c> does.</summary>
    public bool IsBlock => Action == Constants.ActionBlock;

    /// <summary>
    /// The server's code for an envelope it could not use (for example
    /// <c>ENVELOPE_MISSING</c>), the verdict then being the configured
    /// invalid_envelope_action, or a stricter one from a rule on request
    /// fields (ip, method, tenant_id, user_id); null when the envelope was
    /// fine.
    /// </summary>
    public string? EnvelopeError { get; }

    /// <summary>The server's processing time in microseconds; null when the answer carries none.</summary>
    public long? ProcessingTimeUs { get; }

    /// <summary>The X-Request-Id header of the server's answer; null when there was no answer or it had none.</summary>
    public string? RequestId { get; }

    /// <summary>
    /// True only for an allow the client made up because the server could not
    /// give a verdict (a timeout, no connection, a 5xx or a malformed answer).
    /// It is never read from the wire.
    /// </summary>
    public bool FailedOpen { get; }

    /// <summary>Every member of the verdict.</summary>
    /// <returns>The text.</returns>
    public override string ToString() =>
        "CheckResult[action=" + Action + ", checkId=" + CheckId + ", envelopeError=" + EnvelopeError + ", processingTimeUs="
        + ProcessingTimeUs + ", requestId=" + RequestId + ", failedOpen=" + FailedOpen + "]";
}
