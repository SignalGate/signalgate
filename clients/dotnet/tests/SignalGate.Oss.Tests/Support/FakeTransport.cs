using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace SignalGate.Oss.Tests;

/// <summary>An injected transport: each call is recorded and answered by the function, which gets the call's number (from 1).</summary>
public sealed class FakeTransport : ITransport
{
    public sealed record Call(string Url, byte[] Body, PostOptions Options, CancellationToken Token);

    private readonly Func<int, Call, Task<HttpResponse>> _answer;
    private readonly List<Call> _calls = [];

    public FakeTransport(Func<int, Call, Task<HttpResponse>> answer) => _answer = answer;

    public bool Disposed { get; private set; }

    public List<Call> Calls()
    {
        lock (_calls)
        {
            return [.. _calls];
        }
    }

    public int Count
    {
        get
        {
            lock (_calls)
            {
                return _calls.Count;
            }
        }
    }

    public Task<HttpResponse> PostAsync(string url, ReadOnlyMemory<byte> body, PostOptions options, CancellationToken cancellationToken)
    {
        Call c = new(url, body.ToArray(), options, cancellationToken);
        int n;
        lock (_calls)
        {
            _calls.Add(c);
            n = _calls.Count;
        }
        return _answer(n, c);
    }

    public void Dispose() => Disposed = true;

    public static HttpResponse Answer(int status, string body, string? requestId = "req-fake") =>
        new(status, requestId is null ? null : [new("X-Request-Id", [requestId])], System.Text.Encoding.UTF8.GetBytes(body), false, null);

    public static Task<HttpResponse> Verdict(string action, string? envelopeError = null) =>
        Task.FromResult(Answer(200, "{\"ok\":true,\"data\":{\"check_id\":\"" + Fixtures.TestCheckId + "\",\"action\":\"" + action + "\""
            + (envelopeError is null ? "" : ",\"envelope_error\":\"" + envelopeError + "\"") + "}}"));

    /// <summary>An attempt that ends only when its token is cancelled.</summary>
    public static async Task<HttpResponse> Held(Call c)
    {
        await Task.Delay(Timeout.Infinite, c.Token);
        throw new InvalidOperationException("unreachable");
    }
}
