using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using SignalGate.Oss.Internal;

namespace SignalGate.Oss;

/// <summary>
/// The production transport: one <see cref="SocketsHttpHandler"/> on HTTP/1.1
/// that follows no redirect (a 3xx is returned as the answer, so the API key
/// never reaches another host), keeps no cookie, sends no credential but the
/// bearer, inflates nothing (it asks for <c>Accept-Encoding: identity</c>),
/// sends no trace header, and reads at most
/// <see cref="Constants.MaxAnswerBytes"/> of an answer. It never logs.
/// </summary>
/// <remarks>
/// <para>Each attempt has one deadline, <see cref="PostOptions.Timeout"/>,
/// over the whole call: resolving the name, connecting (TLS and a proxy tunnel
/// included), the headers and the body. When it passes before the headers,
/// the attempt fails with a <see cref="CheckTimeoutException"/>; when it
/// passes while the body is read, the answer is returned with that exception
/// as its <see cref="HttpResponse.BodyError"/>. Either way the exchange is
/// aborted. Error messages name the server by <c>scheme://host:port</c>
/// only.</para>
/// <para>A name whose addresses span both families is connected to as Go's
/// dialer does: the other family starts 300 ms after the first, or at once
/// when the first has failed. The proxy is the runtime's default
/// (<see cref="HttpClient.DefaultProxy"/>: <c>HTTPS_PROXY</c>,
/// <c>HTTP_PROXY</c>, <c>ALL_PROXY</c> and <c>NO_PROXY</c>, or the system's
/// proxy settings when none is set), never for a loopback server, and in a
/// CGI process (<c>REQUEST_METHOD</c> set) never for an http server. Connections
/// are kept for 30 s of idleness (below the server's own idle timeout, so a
/// connection is retired before the server closes it), and a request is never
/// sent twice: an attempt on a connection the server had closed fails as a
/// <see cref="NetworkException"/>. A new connection that is not ready within
/// the connect timeout given here (and its lookup and TCP connect, 25 ms
/// after the deadline of the attempt that asked for it) is abandoned, even
/// when no attempt still waits for it.</para>
/// <para>An attempt is classed by its own deadline, as Go's transport is by
/// its context: any failure once that deadline has passed is a
/// <see cref="CheckTimeoutException"/>, whichever timer ended the call.</para>
/// </remarks>
public sealed class HttpTransport : ITransport
{
    private static readonly HttpRequestOptionsKey<long> DeadlineKey = new(typeof(HttpTransport).Namespace + ".AttemptDeadline");

    /// <summary>
    /// How long after its own deadlines a connection's set-up is abandoned:
    /// the deadline of the attempt that asked for it, for the lookup and the
    /// TCP connect, and the connect timeout, for the whole set-up. The
    /// attempt's own timer is therefore due first, so a set-up cut at the
    /// deadline ends the attempt as a timeout, not as a set-up failure (and
    /// should both timers fire together, the attempt's deadline has passed,
    /// which classes it as a timeout too). Well below the client's backstop.
    /// </summary>
    internal static readonly TimeSpan SetupGrace = TimeSpan.FromMilliseconds(25);

    [DebuggerBrowsable(DebuggerBrowsableState.Never)]
    private readonly string _authorization;

    private readonly string _userAgent;
    /// <summary>The connect timeout and <see cref="SetupGrace"/>, at most <see cref="int.MaxValue"/> ms.</summary>
    private readonly TimeSpan _setupTimeout;
    private readonly HttpClient _http;
    private int _disposed;

    /// <summary>The production transport for <paramref name="apiKey"/>, sending <paramref name="userAgent"/> on every request.</summary>
    /// <param name="apiKey">The bearer key, non-empty visible ASCII.</param>
    /// <param name="userAgent">The User-Agent, for example <see cref="Constants.UserAgent"/>.</param>
    /// <param name="connectTimeoutMs">
    /// How long a new connection (the name's lookup, TCP, TLS and a proxy
    /// tunnel) may take before it is abandoned (25 ms more are allowed, so an
    /// attempt with the same deadline ends first), at least 1 (default 3000,
    /// the default check timeout). A <see cref="Client"/> that builds its own
    /// transport passes its longest timeout.
    /// </param>
    /// <exception cref="ConfigException">For a key, a User-Agent or a connect timeout that cannot be used.</exception>
    public HttpTransport(string apiKey, string userAgent, int connectTimeoutMs = Constants.DefaultCheckTimeoutMs)
    {
        Client.CheckApiKey(apiKey);
        if (string.IsNullOrEmpty(userAgent) || !VisibleOrSpace(userAgent))
        {
            throw new ConfigException("the User-Agent must be non-empty visible ASCII");
        }
        if (connectTimeoutMs < 1)
        {
            throw new ConfigException("connect_timeout_ms must be at least 1, got " + connectTimeoutMs);
        }
        _authorization = "Bearer " + apiKey;
        _userAgent = userAgent;
        _setupTimeout = TimeSpan.FromMilliseconds(Math.Min(connectTimeoutMs + SetupGrace.TotalMilliseconds, int.MaxValue));
        SocketsHttpHandler handler = new()
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.None,
            UseProxy = true,
            Proxy = new LoopbackDirect(HttpClient.DefaultProxy),
            PreAuthenticate = false,
            Credentials = null,
            ActivityHeadersPropagator = null,
            ConnectTimeout = _setupTimeout,
            ConnectCallback = ConnectAsync,
            PooledConnectionIdleTimeout = TimeSpan.FromSeconds(30),
            MaxResponseHeadersLength = 64,
            // An answer left unread (one over the cap, or cut off) closes its
            // connection rather than being drained for reuse.
            MaxResponseDrainSize = 0,
            ResponseDrainTimeout = TimeSpan.Zero,
        };
        _http = new HttpClient(handler, disposeHandler: true) { Timeout = Timeout.InfiniteTimeSpan };
    }

    /// <summary>The name resolver of the dialer; a test sets its own.</summary>
    internal Dialer.Resolver Resolve { get; set; } = Dialer.SystemResolver;

    internal static bool VisibleOrSpace(string s)
    {
        foreach (char c in s)
        {
            if (c is < ' ' or > '~')
            {
                return false;
            }
        }
        return true;
    }

    /// <summary>Whether <paramref name="id"/> is 1 to 64 of <c>[A-Za-z0-9._-]</c>.</summary>
    private static bool IsRequestId(string? id)
    {
        if (string.IsNullOrEmpty(id) || id.Length > 64)
        {
            return false;
        }
        foreach (char c in id)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-'))
            {
                return false;
            }
        }
        return true;
    }

    private async ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext context, CancellationToken cancellationToken)
    {
        // The name's lookup and the connect end just after the attempt that
        // asked for this connection, or just after the connect timeout:
        // SetupGrace later, so the attempt's own deadline passes first.
        long deadline = Dialer.DeadlineAfter(_setupTimeout);
        if (context.InitialRequestMessage.Options.TryGetValue(DeadlineKey, out long attempt))
        {
            long cut = attempt + Dialer.Ticks(SetupGrace);
            if (cut < deadline)
            {
                deadline = cut;
            }
        }
        Socket s = await Dialer.ConnectAsync(context.DnsEndPoint.Host, context.DnsEndPoint.Port, deadline, Resolve,
            cancellationToken).ConfigureAwait(false);
        return new NetworkStream(s, ownsSocket: true);
    }

    /// <inheritdoc/>
    public async Task<HttpResponse> PostAsync(string url, ReadOnlyMemory<byte> body, PostOptions options,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(options);
        string server = BaseUrl.OriginOf(url);
        if (Volatile.Read(ref _disposed) != 0)
        {
            throw new NetworkException("the transport is closed; no request to " + server);
        }
        if (options.Timeout <= TimeSpan.Zero)
        {
            throw new NetworkException("an attempt needs a positive timeout; no request to " + server);
        }
        if (!IsRequestId(options.RequestId))
        {
            throw new NetworkException("the request id is not 1 to 64 of [A-Za-z0-9._-]; no request to " + server);
        }
        Uri? uri = url is null ? null : BaseUrl.ToUri(url);
        if (uri is null || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            throw new NetworkException("cannot build the request to " + server);
        }
        cancellationToken.ThrowIfCancellationRequested();
        TimeSpan timeout = TimeSpan.FromMilliseconds(Math.Min(options.Timeout.TotalMilliseconds, int.MaxValue));
        long attemptDeadline = Dialer.DeadlineAfter(timeout);
        using CancellationTokenSource deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(timeout);
        using HttpRequestMessage req = new(HttpMethod.Post, uri)
        {
            Version = HttpVersion.Version11,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
        req.Options.Set(DeadlineKey, attemptDeadline);
        _ = req.Headers.TryAddWithoutValidation("Authorization", _authorization);
        _ = req.Headers.TryAddWithoutValidation("Accept", "application/json");
        _ = req.Headers.TryAddWithoutValidation("Accept-Encoding", "identity");
        _ = req.Headers.TryAddWithoutValidation("User-Agent", _userAgent);
        _ = req.Headers.TryAddWithoutValidation("X-Request-Id", options.RequestId);
        req.Content = new ReadOnlyMemoryContent(body);
        _ = req.Content.Headers.TryAddWithoutValidation("Content-Type", "application/json");
        HttpResponseMessage resp;
        try
        {
            resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, deadline.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw new OperationCanceledException("cancelled calling " + server, cancellationToken);
        }
        catch (Exception e) when (IsCallFailure(e) && TimedOut(deadline, attemptDeadline, cancellationToken))
        {
            // A lookup or connect cut by its own timer at the deadline
            // surfaces as an HttpRequestException: the deadline classes it.
            throw new CheckTimeoutException("timed out calling " + server);
        }
        catch (Exception e) when (IsCallFailure(e))
        {
            throw new NetworkException("network error calling " + server + ": " + Describe(e));
        }
        using (resp)
        {
            int status = (int)resp.StatusCode;
            List<KeyValuePair<string, IEnumerable<string>>> headers = [];
            foreach (KeyValuePair<string, HeaderStringValues> h in resp.Headers.NonValidated)
            {
                headers.Add(new KeyValuePair<string, IEnumerable<string>>(h.Key, h.Value));
            }
            foreach (KeyValuePair<string, HeaderStringValues> h in resp.Content.Headers.NonValidated)
            {
                headers.Add(new KeyValuePair<string, IEnumerable<string>>(h.Key, h.Value));
            }
            byte[] buf = new byte[4096];
            int len = 0;
            try
            {
                Stream stream = await resp.Content.ReadAsStreamAsync(deadline.Token).ConfigureAwait(false);
                await using (stream.ConfigureAwait(false))
                {
                    while (true)
                    {
                        if (len == buf.Length)
                        {
                            Array.Resize(ref buf, Math.Min(Constants.MaxAnswerBytes + 1, buf.Length * 2));
                        }
                        int n = await stream.ReadAsync(buf.AsMemory(len, buf.Length - len), deadline.Token).ConfigureAwait(false);
                        if (n == 0)
                        {
                            break;
                        }
                        len += n;
                        if (len > Constants.MaxAnswerBytes)
                        {
                            return new HttpResponse(status, headers, null, true, null);
                        }
                    }
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return new HttpResponse(status, headers, null, false, new NetworkException("cancelled reading the answer of " + server));
            }
            catch (Exception e) when (IsCallFailure(e) && TimedOut(deadline, attemptDeadline, cancellationToken))
            {
                return new HttpResponse(status, headers, null, false, new CheckTimeoutException("timed out reading the answer of " + server));
            }
            catch (Exception e) when (IsCallFailure(e))
            {
                return new HttpResponse(status, headers, null, false,
                    new NetworkException("network error reading the answer of " + server + ": " + Describe(e)));
            }
            return new HttpResponse(status, headers, buf.AsSpan(0, len).ToArray(), false, null);
        }
    }

    /// <summary>Whether <paramref name="e"/> is a failure of the call itself (the runtime's or the connection's), not a defect.</summary>
    private static bool IsCallFailure(Exception e) =>
        e is HttpRequestException or IOException or ObjectDisposedException or InvalidOperationException or OperationCanceledException;

    /// <summary>
    /// Whether the attempt ended by its own deadline: its timer fired, or the
    /// deadline has passed (a set-up timer due at about the same moment may
    /// fire first), and the caller did not cancel it.
    /// </summary>
    private static bool TimedOut(CancellationTokenSource deadline, long attemptDeadline, CancellationToken caller) =>
        !caller.IsCancellationRequested && (deadline.IsCancellationRequested || Dialer.Remaining(attemptDeadline) == TimeSpan.Zero);

    /// <summary>The class names of an exception and its causes (with the kind of an HTTP or socket error), the only part of the runtime's error that is shown: its messages may hold the host and the path.</summary>
    internal static string Describe(Exception e)
    {
        StringBuilder b = new();
        int n = 0;
        for (Exception? c = e; c is not null && n < 4; c = c.InnerException, n++)
        {
            if (n > 0)
            {
                _ = b.Append(" caused by ");
            }
            _ = b.Append(c.GetType().Name);
            if (c is HttpRequestException h && h.HttpRequestError != HttpRequestError.Unknown)
            {
                _ = b.Append(" (").Append(h.HttpRequestError).Append(')');
            }
            else if (c is SocketException s)
            {
                _ = b.Append(" (").Append(s.SocketErrorCode).Append(')');
            }
        }
        return b.ToString();
    }

    /// <summary>Closes the transport: a later attempt fails at once, and the attempts still open are aborted.</summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _http.Dispose();
        }
    }

    /// <summary>Names the User-Agent only; never the API key.</summary>
    /// <returns>The text.</returns>
    public override string ToString() =>
        "HttpTransport[userAgent=" + _userAgent + ", closed=" + (Volatile.Read(ref _disposed) != 0) + "]";

    /// <summary>
    /// The runtime's proxy, but never for a loopback server (as Go's net/http
    /// and the Java client have it), and in a CGI process (REQUEST_METHOD set
    /// when the transport is built) never for an http URL, since a request's
    /// Proxy header becomes the process's HTTP_PROXY there (as the Java
    /// client has it; Go refuses such a request).
    /// </summary>
    private sealed class LoopbackDirect : IWebProxy
    {
        private readonly IWebProxy _inner;
        private readonly bool _cgi;
        private ICredentials? _credentials;

        internal LoopbackDirect(IWebProxy inner)
        {
            _inner = inner;
            _cgi = !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("REQUEST_METHOD"));
        }

        // A credential set here stays on this transport's proxy; the
        // process's default proxy is never changed.
        public ICredentials? Credentials
        {
            get => _credentials ?? _inner.Credentials;
            set => _credentials = value;
        }

        public Uri? GetProxy(Uri destination) => _inner.GetProxy(destination);

        public bool IsBypassed(Uri host) => host.IsLoopback || (_cgi && host.Scheme == Uri.UriSchemeHttp) || _inner.IsBypassed(host);
    }
}
