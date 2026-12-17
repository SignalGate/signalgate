using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace SignalGate.Oss.Tests;

/// <summary>
/// A stub HTTP/1.1 server on loopback, so every test drives the client's real
/// HTTP transport: a thread per connection, keep-alive, each request recorded
/// before the handler answers it. Dispose it at the test's end.
/// </summary>
public sealed class Stub : IDisposable
{
    /// <summary>One recorded request.</summary>
    public sealed record Request(string Method, string Path, IReadOnlyDictionary<string, IReadOnlyList<string>> Headers, byte[] Body)
    {
        public string? Header(string name) => Headers.TryGetValue(name, out IReadOnlyList<string>? v) && v.Count > 0 ? v[0] : null;

        public string Text => Encoding.UTF8.GetString(Body);
    }

    /// <summary>One answer: its status, headers and body; Close ends the connection after it.</summary>
    public sealed record Answer(int Status, IReadOnlyList<KeyValuePair<string, string>> Headers, byte[] Body, bool Close = false);

    /// <summary>Answers request number n (from 1); null closes the connection without an answer.</summary>
    public delegate Answer? Handler(Request r, int n);

    /// <summary>The server's bound on a data-plane request body (64 KiB).</summary>
    public const int ServerBodyCap = 64 * 1024;

    private readonly TcpListener _listener;
    private readonly Handler _handler;
    private readonly List<Socket> _sockets = [];
    private readonly List<Request> _requests = [];
    private int _connections;

    /// <summary>Set when the stub is disposed, so a handler that holds an answer ends.</summary>
    public ManualResetEventSlim Quit { get; } = new(false);

    public Stub(Handler handler)
    {
        _handler = handler;
        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start(64);
        Thread t = new(AcceptLoop) { IsBackground = true, Name = "test-stub-accept" };
        t.Start();
    }

    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    public string Url => "http://127.0.0.1:" + Port.ToString(CultureInfo.InvariantCulture);

    public int Connections => Volatile.Read(ref _connections);

    public int Count
    {
        get
        {
            lock (_requests)
            {
                return _requests.Count;
            }
        }
    }

    public List<Request> Requests()
    {
        lock (_requests)
        {
            return [.. _requests];
        }
    }

    /// <summary>Waits until the stub is disposed.</summary>
    public void Hold() => Quit.Wait();

    private void AcceptLoop()
    {
        while (true)
        {
            Socket s;
            try
            {
                s = _listener.AcceptSocket();
            }
            catch (Exception e) when (e is SocketException or ObjectDisposedException or InvalidOperationException)
            {
                return;
            }
            lock (_sockets)
            {
                _sockets.Add(s);
            }
            _ = Interlocked.Increment(ref _connections);
            Thread c = new(() => Serve(s)) { IsBackground = true, Name = "test-stub-conn" };
            c.Start();
        }
    }

    private void Serve(Socket s)
    {
        try
        {
            using NetworkStream stream = new(s, ownsSocket: true);
            Reader reader = new(stream);
            while (!Quit.IsSet)
            {
                Request? r = reader.ReadRequest();
                if (r is null)
                {
                    return;
                }
                int n;
                lock (_requests)
                {
                    _requests.Add(r);
                    n = _requests.Count;
                }
                Answer? a = _handler(r, n);
                if (a is null)
                {
                    return;
                }
                stream.Write(Encode(a));
                stream.Flush();
                if (a.Close)
                {
                    s.Shutdown(SocketShutdown.Both);
                    return;
                }
            }
        }
        catch (Exception e) when (e is IOException or SocketException or ObjectDisposedException)
        {
            // The client went away; nothing to answer.
        }
    }

    /// <summary>The bytes of an answer: the status line, the headers (with a Content-Length unless given) and the body.</summary>
    public static byte[] Encode(Answer a)
    {
        StringBuilder b = new();
        _ = b.Append("HTTP/1.1 ").Append(a.Status.ToString(CultureInfo.InvariantCulture)).Append(" Stub\r\n");
        bool length = false;
        foreach (KeyValuePair<string, string> h in a.Headers)
        {
            _ = b.Append(h.Key).Append(": ").Append(h.Value).Append("\r\n");
            length |= h.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase);
        }
        if (!length)
        {
            _ = b.Append("Content-Length: ").Append(a.Body.Length.ToString(CultureInfo.InvariantCulture)).Append("\r\n");
        }
        if (a.Close)
        {
            _ = b.Append("Connection: close\r\n");
        }
        _ = b.Append("\r\n");
        return [.. Encoding.Latin1.GetBytes(b.ToString()), .. a.Body];
    }

    public void Dispose()
    {
        Quit.Set();
        _listener.Stop();
        lock (_sockets)
        {
            foreach (Socket s in _sockets)
            {
                s.Dispose();
            }
        }
    }

    // Answers.

    public static Answer Raw(int status, IEnumerable<KeyValuePair<string, string>> headers, string body, bool close = false) =>
        new(status, [.. headers], Encoding.UTF8.GetBytes(body), close);

    public static List<KeyValuePair<string, string>> JsonHeaders(Request r)
    {
        List<KeyValuePair<string, string>> h = [new("Content-Type", "application/json; charset=utf-8")];
        if (r.Header("X-Request-Id") is string id)
        {
            h.Add(new("X-Request-Id", id));
        }
        return h;
    }

    /// <summary>Answers a check with action (and envelopeError when not null), echoing the X-Request-Id.</summary>
    public static Answer Verdict(Request r, string action, string? envelopeError = null)
    {
        string data = "\"check_id\":\"" + Fixtures.TestCheckId + "\",\"action\":\"" + action + "\",\"processing_time_us\":812";
        if (envelopeError is not null)
        {
            data += ",\"envelope_error\":\"" + envelopeError + "\"";
        }
        return Raw(200, JsonHeaders(r), "{\"ok\":true,\"data\":{" + data + "}}");
    }

    /// <summary>Answers a log with 202.</summary>
    public static Answer Accepted(Request r) => Raw(202, JsonHeaders(r), "{\"ok\":true}");

    /// <summary>Answers status with a SignalGate Open Source error body.</summary>
    public static Answer Error(Request r, int status, string code, string message) =>
        Raw(status, JsonHeaders(r), "{\"ok\":false,\"error\":{\"code\":\"" + code + "\",\"message\":\"" + message + "\",\"request_id\":\""
            + r.Header("X-Request-Id") + "\"}}");

    /// <summary>Answers a body over the server's cap with its 413, and hands any other request on.</summary>
    public static Handler WithBodyCap(Handler next) => (r, n) =>
        r.Body.Length > ServerBodyCap ? Error(r, 413, "PAYLOAD_TOO_LARGE", "the request body is larger than 64 KiB") : next(r, n);

    /// <summary>Answers a check with block and a log with 202.</summary>
    public static Answer CheckOrLog(Request r, int n) =>
        r.Path.EndsWith("/check", StringComparison.Ordinal) ? Verdict(r, "block") : Accepted(r);

    /// <summary>An http URL on loopback where nothing listens.</summary>
    public static string ClosedPortUrl()
    {
        TcpListener l = new(IPAddress.Loopback, 0);
        l.Start();
        int port = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        return "http://127.0.0.1:" + port.ToString(CultureInfo.InvariantCulture);
    }

    /// <summary>Reads HTTP/1.1 requests off one connection.</summary>
    private sealed class Reader(Stream stream)
    {
        private readonly byte[] _buf = new byte[64 * 1024];
        private int _start;
        private int _end;

        private int Fill()
        {
            if (_start > 0)
            {
                Buffer.BlockCopy(_buf, _start, _buf, 0, _end - _start);
                _end -= _start;
                _start = 0;
            }
            if (_end == _buf.Length)
            {
                throw new IOException("a request head over 64 KiB");
            }
            int n = stream.Read(_buf, _end, _buf.Length - _end);
            _end += n;
            return n;
        }

        private string? Line()
        {
            while (true)
            {
                int i = Array.IndexOf(_buf, (byte)'\n', _start, _end - _start);
                if (i >= 0)
                {
                    string line = Encoding.Latin1.GetString(_buf, _start, i - _start).TrimEnd('\r');
                    _start = i + 1;
                    return line;
                }
                if (Fill() == 0)
                {
                    return null;
                }
            }
        }

        private byte[] Bytes(int n)
        {
            byte[] output = new byte[n];
            int got = 0;
            while (got < n)
            {
                if (_start == _end && Fill() == 0)
                {
                    throw new IOException("the request body ended early");
                }
                int take = Math.Min(n - got, _end - _start);
                Buffer.BlockCopy(_buf, _start, output, got, take);
                _start += take;
                got += take;
            }
            return output;
        }

        internal Request? ReadRequest()
        {
            string? first = Line();
            if (first is null)
            {
                return null;
            }
            string[] parts = first.Split(' ');
            if (parts.Length != 3)
            {
                throw new IOException("a bad request line");
            }
            Dictionary<string, List<string>> headers = new(StringComparer.OrdinalIgnoreCase);
            while (true)
            {
                string? line = Line() ?? throw new IOException("the request head ended early");
                if (line.Length == 0)
                {
                    break;
                }
                int colon = line.IndexOf(':', StringComparison.Ordinal);
                string name = line[..colon];
                if (!headers.TryGetValue(name, out List<string>? v))
                {
                    headers[name] = v = [];
                }
                v.Add(line[(colon + 1)..].Trim());
            }
            byte[] body;
            if (headers.TryGetValue("Transfer-Encoding", out List<string>? te) && te.Any(x => x.Contains("chunked", StringComparison.OrdinalIgnoreCase)))
            {
                using MemoryStream m = new();
                while (true)
                {
                    string size = Line() ?? throw new IOException("a chunk ended early");
                    int n = int.Parse(size.Split(';')[0], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                    if (n == 0)
                    {
                        _ = Line();
                        break;
                    }
                    m.Write(Bytes(n));
                    _ = Line();
                }
                body = m.ToArray();
            }
            else
            {
                int length = headers.TryGetValue("Content-Length", out List<string>? cl) ? int.Parse(cl[0], CultureInfo.InvariantCulture) : 0;
                body = Bytes(length);
            }
            return new Request(parts[0], parts[1],
                headers.ToDictionary(e => e.Key, e => (IReadOnlyList<string>)e.Value, StringComparer.OrdinalIgnoreCase), body);
        }
    }
}
