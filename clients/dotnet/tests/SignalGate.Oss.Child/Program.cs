using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using SignalGate.Oss;

namespace SignalGate.Oss.Child;

/// <summary>
/// The child process of the client's tests. It prints one line per outcome.
/// <c>check URL [timeout ms]</c>: a client with the default options (so the
/// runtime's default proxy of this process's environment) makes one check and
/// prints its outcome and how long it took; an untimed check before it loads
/// the check path, so the time is a check's and not the process's first
/// loading. <c>unclosed URL</c>: a client logs an event and the process
/// returns from Main without closing it. <c>slowproxy URL [timeout ms]</c>: the process's default proxy
/// is one whose lookup takes 3 s (as a system proxy's auto-detection or PAC
/// script can), the thread pool keeps a thread free for the backstop, and a
/// client with the default options makes two checks, one line each (timeouts
/// counts the client's DEBUG lines of a check failed open as a TimeoutError
/// so far): the first request builds the runtime's handler, which can yield
/// before the lookup, and a later one cannot.
/// </summary>
internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        if (args.Length is < 2 or > 3)
        {
            await Console.Error.WriteLineAsync("usage: check|unclosed|slowproxy <base URL> [check timeout ms]").ConfigureAwait(false);
            return 2;
        }
        int timeout = args.Length == 3 ? int.Parse(args[2], System.Globalization.CultureInfo.InvariantCulture) : Constants.DefaultCheckTimeoutMs;
        ClientOptions quiet = new() { Logger = DiscardLogger.Instance, CheckTimeoutMs = timeout };
        switch (args[0])
        {
            case "check":
                {
                    Client client;
                    try
                    {
                        client = new Client(args[1], "sgk_test-placeholder", quiet);
                    }
                    catch (ClientException e)
                    {
                        Console.WriteLine("refused " + e.GetType().Name);
                        return 0;
                    }
                    await using (client.ConfigureAwait(false))
                    {
                        await LoadCheckPath().ConfigureAwait(false);
                        System.Diagnostics.Stopwatch sw = System.Diagnostics.Stopwatch.StartNew();
                        CheckResult r = await client.CheckAsync(new Event("u_child", "203.0.113.9", "child")).ConfigureAwait(false);
                        Console.WriteLine("check action=" + r.Action + " failedOpen=" + r.FailedOpen + " ms="
                            + sw.ElapsedMilliseconds.ToString(System.Globalization.CultureInfo.InvariantCulture));
                    }
                    return 0;
                }
            case "slowproxy":
                {
                    // Each lookup holds a pool thread for its 3 s (the first
                    // one's still runs during the second check) and the
                    // backstop's continuation needs another, which a pool
                    // of one thread (one processor) adds only after about a
                    // second: three threads more than the processors keep
                    // the bound the backstop's and not the pool's.
                    System.Threading.ThreadPool.GetMinThreads(out int workers, out int ports);
                    _ = System.Threading.ThreadPool.SetMinThreads(Math.Max(workers, Environment.ProcessorCount + 3), ports);
                    SlowProxy slow = new();
                    System.Net.Http.HttpClient.DefaultProxy = slow;
                    TimeoutLines debug = new();
                    await using Client client = new(args[1], "sgk_test-placeholder", new ClientOptions { Logger = debug, CheckTimeoutMs = timeout });
                    for (int i = 0; i < 2; i++)
                    {
                        System.Diagnostics.Stopwatch sw = System.Diagnostics.Stopwatch.StartNew();
                        CheckResult r = await client.CheckAsync(new Event("u_child", "203.0.113.9", "child")).ConfigureAwait(false);
                        long ms = sw.ElapsedMilliseconds;
                        Console.WriteLine("check action=" + r.Action + " failedOpen=" + r.FailedOpen + " timeouts="
                            + debug.Timeouts.ToString(System.Globalization.CultureInfo.InvariantCulture) + " lookups="
                            + slow.Calls.ToString(System.Globalization.CultureInfo.InvariantCulture) + " ms="
                            + ms.ToString(System.Globalization.CultureInfo.InvariantCulture));
                    }
                    return 0;
                }
            case "unclosed":
                {
                    Client client = new(args[1], "sgk_test-placeholder", new ClientOptions { Logger = DiscardLogger.Instance, LogTimeoutMs = 60000 });
                    client.Log(new Event("u_child", "203.0.113.9", "child") { Custom = new Dictionary<string, object?> { ["n"] = 1 } });
                    Console.WriteLine("logged; returning without close");
                    return 0;
                }
            default:
                await Console.Error.WriteLineAsync("unknown mode " + args[0]).ConfigureAwait(false);
                return 2;
        }
    }

    /// <summary>
    /// One untimed check, by a client of its own, to a loopback listener of
    /// this process that takes the connection and never answers: it fails
    /// open at its deadline, and loads the check path on the way. A loopback
    /// server is never called through a proxy, so the proxy under test sees
    /// nothing of it.
    /// </summary>
    private static async Task LoadCheckPath()
    {
        using System.Net.Sockets.TcpListener listener = new(System.Net.IPAddress.Loopback, 0);
        listener.Start();
        string url = "http://127.0.0.1:" + ((System.Net.IPEndPoint)listener.LocalEndpoint).Port.ToString(System.Globalization.CultureInfo.InvariantCulture);
        Client warm = new(url, "sgk_test-placeholder", new ClientOptions { Logger = DiscardLogger.Instance, CheckTimeoutMs = 100 });
        await using (warm.ConfigureAwait(false))
        {
            _ = await warm.CheckAsync(new Event("u_child", "203.0.113.9", "child")).ConfigureAwait(false);
        }
    }

    /// <summary>A logger that counts the DEBUG lines of a check failed open as a TimeoutError, and writes nothing.</summary>
    private sealed class TimeoutLines : IClientLogger
    {
        private int _timeouts;

        public int Timeouts => System.Threading.Volatile.Read(ref _timeouts);

        public void Debug(string message, IReadOnlyList<KeyValuePair<string, object?>> fields)
        {
            if (message == "signalgate-oss: check failed open" && fields.Any(f => f.Key == "error_type" && f.Value as string == "TimeoutError"))
            {
                _ = System.Threading.Interlocked.Increment(ref _timeouts);
            }
        }

        public void Info(string message, IReadOnlyList<KeyValuePair<string, object?>> fields)
        {
        }

        public void Warn(string message, IReadOnlyList<KeyValuePair<string, object?>> fields)
        {
        }

        public void Error(string message, IReadOnlyList<KeyValuePair<string, object?>> fields)
        {
        }
    }

    /// <summary>A proxy whose every lookup takes 3 s and then goes direct.</summary>
    private sealed class SlowProxy : System.Net.IWebProxy
    {
        private int _calls;

        public int Calls => System.Threading.Volatile.Read(ref _calls);

        public System.Net.ICredentials? Credentials { get; set; }

        public Uri? GetProxy(Uri destination)
        {
            _ = System.Threading.Interlocked.Increment(ref _calls);
            System.Threading.Thread.Sleep(3000);
            return null;
        }

        public bool IsBypassed(Uri host) => false;
    }
}
