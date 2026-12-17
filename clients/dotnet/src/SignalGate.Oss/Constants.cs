using System;
using System.Runtime.InteropServices;
using System.Text;

namespace SignalGate.Oss;

/// <summary>
/// The identifying constants and the defaults of this client, the same values
/// as the other SignalGate Open Source clients.
/// </summary>
/// <remarks>
/// There is no default host and no environment variable: the server URL is the
/// required base URL of <see cref="Client(string, string, ClientOptions?)"/>.
/// </remarks>
public static class Constants
{
    /// <summary>The client's name, the first product of its User-Agent.</summary>
    public const string SdkName = "signalgate-oss-dotnet";

    /// <summary>
    /// The release version of this client, the same for every component of a
    /// SignalGate Open Source release; the User-Agent embeds it, and the
    /// project's Version carries the same value.
    /// </summary>
    public const string SdkVersion = "0.1.0-rc.1"; // set by make set-version

    /// <summary>The data-plane version this client speaks: it calls <c>/v1/check</c> and <c>/v1/log</c> only.</summary>
    public const string ApiVersion = "v1";

    /// <summary>
    /// Added to every error for a 401, a 404 or a refused redirect: such an
    /// answer usually means the base URL points at something other than a
    /// SignalGate Open Source server of this version.
    /// </summary>
    public const string BaseUrlHint = "is base_url your SignalGate Open Source server?";

    /// <summary>
    /// The most of an answer body the client reads (64 KiB). A 2xx answer that
    /// is longer is malformed (a check fails open); a longer 5xx fails open (a
    /// check) or is retried (a log) like any 5xx; only a longer 3xx or 4xx
    /// gives a <see cref="ServerException"/> with an empty code.
    /// </summary>
    public const int MaxAnswerBytes = 64 * 1024;

    /// <summary>The default deadline of one check, the answer's body included.</summary>
    public const int DefaultCheckTimeoutMs = 3000;

    /// <summary>The default deadline of each log attempt, the answer's body included.</summary>
    public const int DefaultLogTimeoutMs = 1000;

    /// <summary>The default size of the bounded log queue.</summary>
    public const int DefaultLogQueueCapacity = 10000;

    /// <summary>The default number of retries after the first log attempt.</summary>
    public const int DefaultLogMaxRetries = 3;

    /// <summary>The default base of the exponential backoff between log attempts.</summary>
    public const int DefaultLogRetryBaseMs = 200;

    /// <summary>Whether a check fails open by default.</summary>
    public const bool DefaultFailOpen = true;

    /// <summary>The verdict allow.</summary>
    public const string ActionAllow = "allow";

    /// <summary>A shadow block: recorded but not enforced, so it does not block.</summary>
    public const string ActionDryRunBlock = "dry_run_block";

    /// <summary>The verdict block, the only action that blocks.</summary>
    public const string ActionBlock = "block";

    /// <summary>
    /// The longest envelope sent as given (48 KiB, the server's bound),
    /// measured as this client's JSON encoder writes the string's content:
    /// escapes included, quotes excluded, in UTF-8 bytes.
    /// </summary>
    internal const int MaxEnvelopeBytes = 48 * 1024;

    /// <summary>
    /// Sent in place of a longer envelope: <c>sgo1.</c> followed by <c>A</c>s,
    /// one byte over the bound. The server answers it as an envelope too long
    /// to open (public code <c>INVALID_PAYLOAD</c>): a verdict on a check and
    /// a stored event on a log, where the original could have made the body
    /// pass the server's 64 KiB cap and get a 413.
    /// </summary>
    internal static readonly string OversizedEnvelope = "sgo1." + new string('A', MaxEnvelopeBytes + 1 - "sgo1.".Length);

    /// <summary>
    /// The most distinct envelope_error codes and unknown actions a client
    /// remembers for its once-only warnings; past that no warning is
    /// written.
    /// </summary>
    internal const int MaxDistinct = 32;

    /// <summary>The longest wait between two log attempts, whatever the retry count and base.</summary>
    internal const long MaxBackoffMs = 60_000;

    /// <summary>How long a close waits, after its deadline halted the work in flight, for the log thread to finish the event in flight.</summary>
    internal const int CloseGraceMs = 100;

    /// <summary>How long past an attempt's deadline the client waits for a transport that does not end the attempt itself.</summary>
    internal const int BackstopMs = 100;

    /// <summary>The longest close deadline: a longer one is cut to it.</summary>
    internal const int MaxCloseDeadlineMs = int.MaxValue;

    /// <summary>The name of the thread that delivers the log queue.</summary>
    internal const string LogThreadName = "signalgate-oss-log";

    /// <summary>The prefix of every message the client logs.</summary>
    internal const string LogPrefix = "signalgate-oss: ";

    /// <summary>
    /// The User-Agent this client sends:
    /// <c>signalgate-oss-dotnet/&lt;version&gt; (dotnet/&lt;runtime version&gt;; &lt;os&gt;)</c>.
    /// The API key is never embedded here.
    /// </summary>
    /// <returns>The User-Agent header value.</returns>
    public static string UserAgent() =>
        SdkName + "/" + SdkVersion + " (dotnet/" + Token(Environment.Version.ToString()) + "; " + OsToken() + ")";

    /// <summary>The operating system as the other clients name it: darwin, linux, windows, freebsd or the runtime's own name.</summary>
    internal static string OsToken()
    {
        if (OperatingSystem.IsMacOS())
        {
            return "darwin";
        }
        if (OperatingSystem.IsWindows())
        {
            return "windows";
        }
        if (OperatingSystem.IsLinux())
        {
            return "linux";
        }
        if (OperatingSystem.IsFreeBSD())
        {
            return "freebsd";
        }
        return Token(RuntimeInformation.OSDescription);
    }

    /// <summary>
    /// <paramref name="s"/> in lower case with every character outside visible
    /// ASCII, and every space, parenthesis and semicolon, left out.
    /// </summary>
    private static string Token(string s)
    {
        StringBuilder b = new(s.Length);
        foreach (char c in s)
        {
            if (c > ' ' && c < 0x7f && c != '(' && c != ')' && c != ';')
            {
                _ = b.Append(c is >= 'A' and <= 'Z' ? (char)(c + ('a' - 'A')) : c);
            }
        }
        return b.Length == 0 ? "unknown" : b.ToString();
    }
}
