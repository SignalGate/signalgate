using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace SignalGate.Oss.Tests;

/// <summary>
/// A raw TCP server on loopback that hands each accepted connection to a
/// handler on a thread of its own, for the answers no HTTP server would give.
/// </summary>
public sealed class Raw : IDisposable
{
    private readonly TcpListener _listener;
    private readonly Action<Socket> _handler;
    private readonly List<Socket> _sockets = [];

    public ManualResetEventSlim Quit { get; } = new(false);

    public Raw(Action<Socket> handler, IPAddress? address = null)
    {
        _handler = handler;
        _listener = new TcpListener(address ?? IPAddress.Loopback, 0);
        _listener.Start(64);
        Thread t = new(AcceptLoop) { IsBackground = true, Name = "test-raw-accept" };
        t.Start();
    }

    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    public string Url => "http://127.0.0.1:" + Port.ToString(CultureInfo.InvariantCulture);

    public List<Socket> Sockets()
    {
        lock (_sockets)
        {
            return [.. _sockets];
        }
    }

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
            Thread c = new(() =>
            {
                try
                {
                    _handler(s);
                }
                catch (Exception e) when (e is IOException or SocketException or ObjectDisposedException)
                {
                }
            })
            { IsBackground = true, Name = "test-raw-conn" };
            c.Start();
        }
    }

    /// <summary>Waits until the server is disposed.</summary>
    public void Hold() => Quit.Wait();

    /// <summary>Reads a request's head (up to the blank line) and its Content-Length body.</summary>
    public static string ReadRequest(Socket s)
    {
        byte[] buf = new byte[256 * 1024];
        int len = 0;
        while (true)
        {
            int n = s.Receive(buf, len, buf.Length - len, SocketFlags.None);
            if (n == 0)
            {
                return Encoding.Latin1.GetString(buf, 0, len);
            }
            len += n;
            string text = Encoding.Latin1.GetString(buf, 0, len);
            int end = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            if (end < 0)
            {
                continue;
            }
            int length = 0;
            foreach (string line in text[..end].Split("\r\n"))
            {
                if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
                {
                    length = int.Parse(line["Content-Length:".Length..].Trim(), CultureInfo.InvariantCulture);
                }
            }
            if (len >= end + 4 + length)
            {
                return text;
            }
        }
    }

    public static void Write(Socket s, string text) => _ = s.Send(Encoding.Latin1.GetBytes(text));

    /// <summary>Writes one byte of <paramref name="text"/> every <paramref name="gapMs"/> ms until it is written or the peer is gone.</summary>
    public static void Dribble(Socket s, string text, int gapMs)
    {
        foreach (byte b in Encoding.Latin1.GetBytes(text))
        {
            _ = s.Send([b]);
            Thread.Sleep(gapMs);
        }
    }

    /// <summary>Whether the peer has closed the connection (a read would return 0 or fail).</summary>
    public static bool PeerClosed(Socket s)
    {
        try
        {
            return s.Poll(0, SelectMode.SelectRead) && s.Available == 0;
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException)
        {
            return true;
        }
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
}
