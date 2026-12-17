using System;
using System.Collections.Generic;
using System.Text;

namespace SignalGate.Oss;

/// <summary>
/// The root of the client's exceptions. Every exception this client throws by
/// design is one of its four kinds, so a caller can tell a client error from
/// any other: <see cref="ConfigException"/>, <see cref="CheckTimeoutException"/>,
/// <see cref="NetworkException"/> and <see cref="ServerException"/> (with its
/// subclass <see cref="MalformedResponseException"/>). The one other exception
/// is the <see cref="OperationCanceledException"/> of a caller's own
/// cancellation token.
/// </summary>
/// <remarks>
/// The set is closed: only this assembly derives from it. No message carries
/// the API key, an event value or any part of the base URL beyond the server's
/// <c>scheme://host:port</c>.
/// </remarks>
public abstract class ClientException : Exception
{
    private protected ClientException(string message)
        : base(message)
    {
    }

    /// <summary>
    /// The error's type name, as the DEBUG line's <c>error_type</c> shows it:
    /// <c>ConfigError</c>, <c>TimeoutError</c>, <c>NetworkError</c>,
    /// <c>ServerError</c> or <c>MalformedResponse</c>, the same in every client
    /// whatever its class names.
    /// </summary>
    public abstract string ErrorType { get; }
}

/// <summary>
/// A client that cannot be built, an event that cannot be sent, or a call on a
/// closed client. Nothing was sent.
/// </summary>
public sealed class ConfigException : ClientException
{
    internal ConfigException(string message)
        : base(message)
    {
    }

    /// <inheritdoc/>
    public override string ErrorType => "ConfigError";
}

/// <summary>
/// The attempt's deadline passed before an answer arrived (before the attempt
/// started, connecting, TLS, a proxy tunnel, the request or the headers).
/// </summary>
public sealed class CheckTimeoutException : ClientException
{
    /// <summary>A timed-out attempt; the message names the server by its origin only.</summary>
    /// <param name="message">What timed out.</param>
    /// <remarks>Public so that an injected <see cref="ITransport"/> can raise it.</remarks>
    public CheckTimeoutException(string message)
        : base(message)
    {
    }

    /// <inheritdoc/>
    public override string ErrorType => "TimeoutError";
}

/// <summary>
/// No answer: the connection was refused or reset, the name did not resolve, a
/// TLS or proxy failure, or the attempt was cancelled at a close's deadline.
/// </summary>
public sealed class NetworkException : ClientException
{
    /// <summary>A failed attempt; the message names the server by its origin only.</summary>
    /// <param name="message">What failed.</param>
    /// <remarks>Public so that an injected <see cref="ITransport"/> can raise it.</remarks>
    public NetworkException(string message)
        : base(message)
    {
    }

    /// <inheritdoc/>
    public override string ErrorType => "NetworkError";
}

/// <summary>
/// An answer that refuses the request: a 3xx (a redirect is never followed), a
/// 4xx, and, when fail-open is off, a 5xx or a malformed 2xx
/// (<see cref="MalformedResponseException"/>). A 4xx is a bug in the
/// integration (a bad API key, a base URL that is not this server, a bad
/// event); a bad envelope never gives one (it is a 200 verdict with an
/// envelope error).
/// </summary>
/// <remarks>
/// <see cref="Exception.Message"/> renders <c>[&lt;status&gt;] &lt;code&gt;: &lt;message&gt;; &lt;hint&gt;</c>,
/// leaving out the parts the answer did not carry.
/// </remarks>
public class ServerException : ClientException
{
    private readonly Detail[] _details;

    private protected ServerException(int statusCode, string? code, string? serverMessage, string? requestId,
        IReadOnlyList<Detail>? details, string? hint)
        : base(Render(statusCode, code, serverMessage, hint))
    {
        StatusCode = statusCode;
        Code = code ?? "";
        ServerMessage = serverMessage ?? "";
        RequestId = requestId;
        _details = details is null ? [] : [.. details];
        Hint = hint;
    }

    internal static ServerException Of(int statusCode, string? code, string? serverMessage, string? requestId,
        IReadOnlyList<Detail>? details, string? hint) =>
        new(statusCode, code, serverMessage, requestId, details, hint);

    /// <summary>The HTTP status of the answer.</summary>
    public int StatusCode { get; }

    /// <summary>
    /// The error code of the answer's body (for example <c>UNAUTHORIZED</c>),
    /// <c>REDIRECT_REFUSED</c> for a 3xx, <c>MALFORMED_RESPONSE</c> for a
    /// malformed 2xx, and <c>""</c> when the answer carries no SignalGate Open
    /// Source error (another kind of server, or a body over
    /// <see cref="Constants.MaxAnswerBytes"/>). Never null.
    /// </summary>
    public string Code { get; }

    /// <summary>The server's message, verbatim; <c>""</c> when it gives none. Never null.</summary>
    public string ServerMessage { get; }

    /// <summary>The request_id of the error body, else the answer's X-Request-Id header; null when the answer carries none.</summary>
    public string? RequestId { get; }

    /// <summary>The body's details, for example the fields a 400 names; empty when there are none.</summary>
    public IReadOnlyList<Detail> Details => _details;

    /// <summary>
    /// <see cref="Constants.BaseUrlHint"/> for a 401, a 404 or a refused
    /// redirect, else null; <see cref="Exception.Message"/> ends with it.
    /// </summary>
    public string? Hint { get; }

    /// <inheritdoc/>
    public override string ErrorType => "ServerError";

    internal static string Render(int statusCode, string? code, string? message, string? hint)
    {
        string c = code ?? "";
        string m = message ?? "";
        StringBuilder b = new();
        _ = b.Append('[').Append(statusCode).Append(']');
        if (c.Length > 0)
        {
            _ = b.Append(' ').Append(c);
        }
        if (m.Length > 0 && c.Length > 0)
        {
            _ = b.Append(": ").Append(m);
        }
        else if (m.Length > 0)
        {
            _ = b.Append(' ').Append(m);
        }
        else if (c.Length == 0)
        {
            _ = b.Append(" the answer carries no SignalGate Open Source error");
        }
        if (!string.IsNullOrEmpty(hint))
        {
            _ = b.Append("; ").Append(hint);
        }
        return b.ToString();
    }
}

/// <summary>
/// A 2xx check answer that is not a verdict: not one JSON object, no
/// <c>data</c> object, no string <c>action</c> and <c>check_id</c>, or longer
/// than <see cref="Constants.MaxAnswerBytes"/>. A check fails open on it, and
/// throws it when fail-open is off. Its code is <c>MALFORMED_RESPONSE</c>.
/// </summary>
public sealed class MalformedResponseException : ServerException
{
    /// <summary>The message of every malformed answer.</summary>
    internal const string MalformedMessage = "the answer has no string action and check_id, or is longer than 64 KiB";

    internal MalformedResponseException(int statusCode, string? requestId)
        : base(statusCode, "MALFORMED_RESPONSE", MalformedMessage, requestId, null, null)
    {
    }

    /// <inheritdoc/>
    public override string ErrorType => "MalformedResponse";
}

/// <summary>One entry of an error answer's <c>details</c>: the field and the issue the server names.</summary>
/// <param name="Field">The event member, for example <c>ip</c>.</param>
/// <param name="Issue">The issue, for example <c>invalid</c>.</param>
/// <param name="Message">The server's text for it, or null.</param>
public sealed record Detail(string Field, string Issue, string? Message);
