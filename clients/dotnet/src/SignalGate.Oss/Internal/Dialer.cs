using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace SignalGate.Oss.Internal;

/// <summary>
/// Connects to a name whose addresses may span both families, as Go's dialer
/// and the Python client do: the addresses of the first address's family are
/// tried in turn, each with a share of the time left (at least 2 s, or all of
/// it when less is left); the other family starts 300 ms after the first
/// connect began, or at once when the first family has failed; the first
/// connection wins and the others are closed; when none connects, the first
/// family's first error is reported. A host whose IPv6 path drops packets is
/// therefore reached over IPv4 within any deadline above 300 ms.
/// </summary>
internal static class Dialer
{
    /// <summary>When the other family starts.</summary>
    internal static readonly TimeSpan FallbackDelay = TimeSpan.FromMilliseconds(300);

    /// <summary>The least share of the time left one address gets, unless less is left.</summary>
    private static readonly TimeSpan SaneMinimum = TimeSpan.FromSeconds(2);

    /// <summary>The longest wait a timer takes: <see cref="int.MaxValue"/> ms, about 24.8 days.</summary>
    internal static readonly TimeSpan MaxWait = TimeSpan.FromMilliseconds(int.MaxValue);

    /// <summary>Resolves a name to its addresses, in the resolver's order.</summary>
    internal delegate Task<IPAddress[]> Resolver(string host, CancellationToken cancellationToken);

    internal static Task<IPAddress[]> SystemResolver(string host, CancellationToken cancellationToken) =>
        Dns.GetHostAddressesAsync(host, AddressFamily.Unspecified, cancellationToken);

    /// <summary>
    /// A connected socket to <paramref name="host"/>:<paramref name="port"/>
    /// before <paramref name="deadline"/> (a <see cref="Stopwatch"/> timestamp),
    /// or the first family's first error.
    /// </summary>
    internal static async Task<Socket> ConnectAsync(string host, int port, long deadline, Resolver resolve,
        CancellationToken cancellationToken)
    {
        string h = host.StartsWith('[') && host.EndsWith(']') ? host[1..^1] : host;
        IPAddress[] addrs;
        if (IPAddress.TryParse(h, out IPAddress? literal))
        {
            addrs = [literal];
        }
        else
        {
            using CancellationTokenSource lookup = Linked(deadline, cancellationToken);
            addrs = await resolve(h, lookup.Token).ConfigureAwait(false);
        }
        addrs = [.. addrs.Where(a => a.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)];
        if (addrs.Length == 0)
        {
            throw new SocketException((int)SocketError.HostNotFound);
        }
        AddressFamily first = addrs[0].AddressFamily;
        IPAddress[] primaries = [.. addrs.Where(a => a.AddressFamily == first)];
        IPAddress[] fallbacks = [.. addrs.Where(a => a.AddressFamily != first)];
        using CancellationTokenSource race = Linked(deadline, cancellationToken);
        Task<Socket> primary = DialSerialAsync(primaries, port, deadline, race.Token);
        if (fallbacks.Length == 0)
        {
            return await primary.ConfigureAwait(false);
        }
        Task delay = Task.Delay(FallbackDelay, race.Token);
        _ = await Task.WhenAny(primary, delay).ConfigureAwait(false);
        if (primary.IsCompletedSuccessfully)
        {
            race.Cancel();
            return primary.Result;
        }
        Task<Socket> fallback = DialSerialAsync(fallbacks, port, deadline, race.Token);
        List<Task<Socket>> pending = [primary, fallback];
        while (pending.Count > 0)
        {
            Task<Socket> done = await Task.WhenAny(pending).ConfigureAwait(false);
            _ = pending.Remove(done);
            if (done.IsCompletedSuccessfully)
            {
                race.Cancel();
                foreach (Task<Socket> other in pending)
                {
                    CloseWhenConnected(other);
                }
                return done.Result;
            }
        }
        cancellationToken.ThrowIfCancellationRequested();
        // Both failed: the first family's first error.
        await primary.ConfigureAwait(false);
        throw new SocketException((int)SocketError.TimedOut);
    }

    /// <summary>The addresses of one family in turn, each with its share of the time left.</summary>
    private static async Task<Socket> DialSerialAsync(IPAddress[] addrs, int port, long deadline, CancellationToken cancellationToken)
    {
        Exception? firstError = null;
        for (int i = 0; i < addrs.Length; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            TimeSpan left = Remaining(deadline);
            if (left <= TimeSpan.Zero)
            {
                firstError ??= new SocketException((int)SocketError.TimedOut);
                break;
            }
            TimeSpan share = left / (addrs.Length - i);
            if (share < SaneMinimum)
            {
                share = left < SaneMinimum ? left : SaneMinimum;
            }
            Socket s = new(addrs[i].AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            using CancellationTokenSource attempt = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            attempt.CancelAfter(share);
            try
            {
                await s.ConnectAsync(new IPEndPoint(addrs[i], port), attempt.Token).ConfigureAwait(false);
                return s;
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                s.Dispose();
                firstError ??= new SocketException((int)SocketError.TimedOut);
            }
            catch (SocketException e)
            {
                s.Dispose();
                firstError ??= e;
            }
            catch
            {
                s.Dispose();
                throw;
            }
        }
        throw firstError ?? new SocketException((int)SocketError.HostNotFound);
    }

    /// <summary>Closes the socket of a losing connect should it still connect.</summary>
    private static void CloseWhenConnected(Task<Socket> t) =>
        _ = t.ContinueWith(static x =>
        {
            if (x.IsCompletedSuccessfully)
            {
                x.Result.Dispose();
            }
            _ = x.Exception;
        }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);

    /// <summary>
    /// The time until <paramref name="deadline"/> (a <see cref="Stopwatch"/>
    /// timestamp), never negative and at most <see cref="MaxWait"/>, exact
    /// however far away the deadline is.
    /// </summary>
    internal static TimeSpan Remaining(long deadline)
    {
        long now = Stopwatch.GetTimestamp();
        if (deadline <= now)
        {
            return TimeSpan.Zero;
        }
        long left = deadline - now;
        return left >= Ticks(MaxWait) ? MaxWait : Span(left);
    }

    /// <summary>The <see cref="Stopwatch"/> timestamp <paramref name="after"/> from now.</summary>
    internal static long DeadlineAfter(TimeSpan after) =>
        Stopwatch.GetTimestamp() + Ticks(after);

    /// <summary>
    /// <paramref name="stopwatchTicks"/> as a <see cref="TimeSpan"/>, the
    /// whole seconds and the rest scaled apart: the product of the ticks and
    /// <see cref="TimeSpan.TicksPerSecond"/> leaves a long past about 922 s
    /// at the 1 GHz Stopwatch of Linux and macOS (and past about 25.6 h at
    /// 10 MHz), while this sum stays within one for about 29,000 years.
    /// </summary>
    internal static TimeSpan Span(long stopwatchTicks) =>
        TimeSpan.FromTicks((stopwatchTicks / Stopwatch.Frequency * TimeSpan.TicksPerSecond)
            + (stopwatchTicks % Stopwatch.Frequency * TimeSpan.TicksPerSecond / Stopwatch.Frequency));

    /// <summary><paramref name="span"/> in <see cref="Stopwatch"/> ticks.</summary>
    internal static long Ticks(TimeSpan span) =>
        (long)(span.TotalSeconds * Stopwatch.Frequency);

    /// <summary>A token source cancelled with <paramref name="token"/> or at <paramref name="deadline"/>.</summary>
    private static CancellationTokenSource Linked(long deadline, CancellationToken token)
    {
        CancellationTokenSource cts = CancellationTokenSource.CreateLinkedTokenSource(token);
        cts.CancelAfter(Remaining(deadline));
        return cts;
    }
}
