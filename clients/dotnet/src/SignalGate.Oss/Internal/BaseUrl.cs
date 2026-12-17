using System;
using System.Globalization;

namespace SignalGate.Oss.Internal;

/// <summary>
/// The base URL rule: the only two URLs a client calls, derived from the base
/// URL given to the <see cref="Client"/>, plus the server's origin
/// (<c>scheme://host:port</c>, the scheme's default port filled in), the only
/// form of the URL that log lines and error messages carry.
/// </summary>
/// <remarks>
/// <para>The base URL must be an absolute http or https URL with a host and
/// without user info, a query or a fragment. A path prefix is kept (a server
/// behind a reverse proxy at a sub-path) and sent as written; trailing slashes
/// are stripped.</para>
/// <para>No error message repeats the URL or any part of it, the scheme
/// included, so a password written into it is never printed. A URL that holds
/// an <c>@</c> anywhere is refused before it is parsed: either it carries user
/// info, or a password's unescaped <c>/</c>, <c>?</c> or <c>#</c> ended the
/// authority early (<c>http://admin:2024/secret@localhost:8080</c> would parse
/// as host <c>admin</c>, port <c>2024</c> and a path, with no user info, and a
/// check of the parsed URL alone would send the API key there). A space, a
/// control character, a backslash or a character outside ASCII is refused, so
/// the host found is the one written. The host and the port are
/// <see cref="Uri"/>'s, which refuses a <c>:</c> in a host name outside the
/// brackets of an IPv6 address and a port above 65535; a port of 0 is
/// accepted, as the other clients do.</para>
/// </remarks>
internal sealed class BaseUrl
{
    internal const string NotPrinted = "the URL is not printed, since it may hold a password";

    private static readonly UriCreationOptions AsWritten = new() { DangerousDisablePathAndQueryCanonicalization = true };

    private BaseUrl(string check, string log, string origin)
    {
        Check = check;
        Log = log;
        Origin = origin;
    }

    internal string Check { get; }

    internal string Log { get; }

    internal string Origin { get; }

    internal static BaseUrl Parse(string? baseUrl)
    {
        if (baseUrl is null || baseUrl.Trim().Length == 0)
        {
            throw new ConfigException("base_url must be a non-empty string");
        }
        string raw = baseUrl.Trim();
        if (raw.Contains('@', StringComparison.Ordinal))
        {
            throw new ConfigException("base_url holds an \"@\", the mark of user info (user:password@), which is not allowed: "
                + "the API key given to the client is the only credential. Write an \"@\" of a path as %40. "
                + "The URL is not printed, since it may hold a password.");
        }
        foreach (char c in raw)
        {
            if (c <= ' ' || c == 0x7f || c == '\\')
            {
                throw new ConfigException("base_url holds a space, a control character or a backslash, which is not allowed; "
                    + NotPrinted);
            }
            if (c > 0x7f)
            {
                throw new ConfigException("base_url holds a character outside ASCII: write an international host name in its "
                    + "xn-- form and percent-encode the path; " + NotPrinted);
            }
        }
        string scheme;
        if (raw.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
        {
            scheme = "http";
        }
        else if (raw.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            scheme = "https";
        }
        else
        {
            throw new ConfigException("base_url must be an absolute http or https URL: http://<host>[:<port>] or "
                + "https://<host>[:<port>], with an optional path");
        }
        if (!Uri.TryCreate(raw, in AsWritten, out Uri? parsed) || !parsed.IsAbsoluteUri || parsed.Host.Length == 0)
        {
            throw new ConfigException("base_url is not a valid URL; " + NotPrinted);
        }
        if (raw.Contains('?', StringComparison.Ordinal) || raw.Contains('#', StringComparison.Ordinal))
        {
            throw new ConfigException("base_url must not carry a query or fragment");
        }
        string b = raw.TrimEnd('/');
        string check = b + "/" + Constants.ApiVersion + "/check";
        if (!Uri.TryCreate(check, in AsWritten, out Uri? u) || !u.IsAbsoluteUri)
        {
            throw new ConfigException("base_url is not a valid URL; " + NotPrinted);
        }
        return new BaseUrl(check, b + "/" + Constants.ApiVersion + "/log",
            scheme + "://" + parsed.Host + ":" + parsed.Port.ToString(CultureInfo.InvariantCulture));
    }

    /// <summary>A URL the client calls, as the request takes it: its path and query exactly as written.</summary>
    internal static Uri? ToUri(string url) =>
        Uri.TryCreate(url, in AsWritten, out Uri? u) && u.IsAbsoluteUri ? u : null;

    /// <summary><c>scheme://host:port</c> of a URL the client calls, or a placeholder when it does not parse.</summary>
    internal static string OriginOf(string? url)
    {
        if (url is null || !Uri.TryCreate(url, UriKind.Absolute, out Uri? u) || (u.Scheme != "http" && u.Scheme != "https")
            || u.Host.Length == 0)
        {
            return "the server";
        }
        return u.Scheme + "://" + u.Host + ":" + u.Port.ToString(CultureInfo.InvariantCulture);
    }
}
