using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace SignalGate.Oss;

/// <summary>
/// The injectable HTTP seam, chiefly so tests can put a fake in place of the
/// network (<see cref="ClientOptions.Transport"/>); the production one is
/// <see cref="HttpTransport"/>. A transport sets its own headers: the client
/// hands it only the URL, the body and the attempt's <see cref="PostOptions"/>.
/// </summary>
public interface ITransport : IDisposable
{
    /// <summary>
    /// One POST attempt of <paramref name="body"/> to <paramref name="url"/>.
    /// The task completes with the answer, whatever its status. With no answer
    /// at all it faults with a <see cref="CheckTimeoutException"/> (the
    /// attempt's deadline, <see cref="PostOptions.Timeout"/>, passed) or a
    /// <see cref="NetworkException"/> (anything else).
    /// </summary>
    /// <param name="url">The check or log URL.</param>
    /// <param name="body">The encoded event, the same bytes on every attempt.</param>
    /// <param name="options">The attempt's request id and deadline.</param>
    /// <param name="cancellationToken">
    /// Ends the attempt at once when it is cancelled: the client cancels it at
    /// <see cref="Client.CloseAsync"/>'s deadline, and a check's caller through
    /// the token given to <see cref="Client.CheckAsync"/>. The task then ends
    /// with an <see cref="OperationCanceledException"/> or a
    /// <see cref="NetworkException"/>, or with the answer whose headers had
    /// arrived and a <see cref="NetworkException"/> as its body error.
    /// </param>
    /// <returns>The answer.</returns>
    Task<HttpResponse> PostAsync(string url, ReadOnlyMemory<byte> body, PostOptions options, CancellationToken cancellationToken);
}

/// <summary>What the client hands an <see cref="ITransport"/> for one attempt.</summary>
/// <param name="RequestId">The fresh X-Request-Id of this attempt.</param>
/// <param name="Timeout">
/// The attempt's deadline, from the call of <see cref="ITransport.PostAsync"/>:
/// it covers resolving the name, connecting (TLS and a proxy tunnel included),
/// the headers and the whole body. A check's attempt is given what is left of
/// the check timeout, which runs from the call of <see cref="Client.CheckAsync"/>.
/// </param>
public sealed record PostOptions(string RequestId, TimeSpan Timeout);

/// <summary>
/// One answer, whatever its status, as an <see cref="ITransport"/> returns it.
/// The body holds at most <see cref="Constants.MaxAnswerBytes"/>;
/// <see cref="Truncated"/> reports a longer answer, whose body is then null.
/// <see cref="BodyError"/> is a <see cref="CheckTimeoutException"/> or
/// <see cref="NetworkException"/> when the status and headers arrived but
/// reading the body failed (the client then decides on the status alone).
/// </summary>
public sealed class HttpResponse
{
    private readonly Dictionary<string, IReadOnlyList<string>> _headers;
    private readonly byte[]? _body;

    /// <summary>An answer.</summary>
    /// <param name="statusCode">The HTTP status, 100 to 999.</param>
    /// <param name="headers">The headers by name, compared case-insensitively (the values of a repeated name are joined in order); null for none.</param>
    /// <param name="body">The body, at most <see cref="Constants.MaxAnswerBytes"/> bytes; null when the answer was truncated or its body could not be read.</param>
    /// <param name="truncated">Whether the answer was longer than <see cref="Constants.MaxAnswerBytes"/>.</param>
    /// <param name="bodyError">Null, or the <see cref="CheckTimeoutException"/> or <see cref="NetworkException"/> that ended the body's read.</param>
    /// <exception cref="ArgumentException">For a status out of range, a body over the cap, a truncated answer with a body, or another kind of body error.</exception>
    public HttpResponse(int statusCode, IEnumerable<KeyValuePair<string, IEnumerable<string>>>? headers, byte[]? body,
        bool truncated, ClientException? bodyError)
    {
        if (statusCode is < 100 or > 999)
        {
            throw new ArgumentException("the status of an answer is 100 to 999", nameof(statusCode));
        }
        if (body is not null && (body.Length > Constants.MaxAnswerBytes || truncated))
        {
            throw new ArgumentException("a body holds at most MaxAnswerBytes, and a truncated answer none", nameof(body));
        }
        if (bodyError is not null and not CheckTimeoutException and not NetworkException)
        {
            throw new ArgumentException("a body error is a CheckTimeoutException or a NetworkException", nameof(bodyError));
        }
        StatusCode = statusCode;
        Dictionary<string, List<string>> h = new(StringComparer.OrdinalIgnoreCase);
        if (headers is not null)
        {
            foreach (KeyValuePair<string, IEnumerable<string>> e in headers)
            {
                if (e.Key is null || e.Value is null)
                {
                    continue;
                }
                if (!h.TryGetValue(e.Key, out List<string>? list))
                {
                    list = [];
                    h[e.Key] = list;
                }
                list.AddRange(e.Value.Where(v => v is not null));
            }
        }
        _headers = h.ToDictionary(e => e.Key, e => (IReadOnlyList<string>)e.Value.AsReadOnly(), StringComparer.OrdinalIgnoreCase);
        _body = body is null ? null : (byte[])body.Clone();
        Truncated = truncated;
        BodyError = bodyError;
    }

    /// <summary>The HTTP status.</summary>
    public int StatusCode { get; }

    /// <summary>Every header, by name compared case-insensitively.</summary>
    public IReadOnlyDictionary<string, IReadOnlyList<string>> Headers => _headers;

    /// <summary>The body; null when the answer was truncated or its body could not be read.</summary>
    public ReadOnlyMemory<byte>? Body => _body is null ? (ReadOnlyMemory<byte>?)null : new ReadOnlyMemory<byte>(_body);

    /// <summary>Whether the answer was longer than <see cref="Constants.MaxAnswerBytes"/>.</summary>
    public bool Truncated { get; }

    /// <summary>The error that ended reading the body after the status and headers arrived: a <see cref="CheckTimeoutException"/> or a <see cref="NetworkException"/>, or null.</summary>
    public ClientException? BodyError { get; }

    /// <summary>The first value of the header <paramref name="name"/>, compared case-insensitively.</summary>
    /// <param name="name">The header.</param>
    /// <returns>The value, or null when the answer has none or it is empty.</returns>
    public string? Header(string name)
    {
        if (!_headers.TryGetValue(name, out IReadOnlyList<string>? v) || v.Count == 0 || string.IsNullOrEmpty(v[0]))
        {
            return null;
        }
        return v[0];
    }

    /// <summary>The status, the body's length and the outcome of its read; never a header or the body.</summary>
    /// <returns>The text.</returns>
    public override string ToString() =>
        "HttpResponse[status=" + StatusCode + ", bodyBytes=" + (_body is null ? "none" : _body.Length.ToString(System.Globalization.CultureInfo.InvariantCulture))
        + ", truncated=" + Truncated + ", bodyError=" + (BodyError is null ? "none" : BodyError.ErrorType) + "]";
}
