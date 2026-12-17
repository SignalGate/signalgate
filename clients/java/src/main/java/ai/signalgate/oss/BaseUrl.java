package ai.signalgate.oss;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * The base URL rule: the only two URLs a client calls, derived from the base URL
 * given to {@link Client#builder(String, String)}, plus the server's origin
 * ({@code scheme://host:port}, the scheme's default port filled in), the only
 * form of the URL that log lines and error messages carry.
 *
 * <p>The base URL must be an absolute http or https URL with a host and without
 * user info, a query or a fragment. A path prefix is kept (a server behind a
 * reverse proxy at a sub-path); trailing slashes are stripped.
 *
 * <p>No error message repeats the URL or any part of it, the scheme included, so
 * a password written into it is never printed:
 * <ul>
 *   <li>A URL that holds an {@code @} anywhere is refused before it is parsed.
 *       Either it carries user info, or a password's unescaped {@code /},
 *       {@code ?} or {@code #} ended the authority early:
 *       {@code http://admin:2024/secret@localhost:8080} parses as host
 *       {@code admin}, port {@code 2024} (the head of the password) and a path,
 *       with no user info, so a check of the parsed URL alone would accept it
 *       and send the API key there. An {@code @} of a path is written
 *       {@code %40}.</li>
 *   <li>A space, a control character, a backslash or a character outside ASCII
 *       is refused, so the host the parser finds is the one written.</li>
 *   <li>The text must start with {@code http://} or {@code https://}: a parser
 *       reads {@code localhost:8080} and {@code user:secret@host} as an opaque
 *       URL whose scheme is the host or the user name.</li>
 *   <li>The host and the port are {@code java.net.URI}'s, and a URL in which
 *       it finds no host is refused. It finds none when a host name holds a
 *       {@code :} outside the brackets of an IPv6 address, so
 *       {@code http://alice:s3cret:8080}, user info without its {@code @host},
 *       is never read with {@code alice:s3cret} as its host. A port above
 *       65535 is refused: {@code java.net.URI} reads one that fits an int as
 *       a port, and finds no host with a larger one, so that URL is refused
 *       as not valid. A port of 0 is accepted, as the other clients do.</li>
 *   <li>The parser's own error is never passed on: it quotes the URL.</li>
 * </ul>
 */
final class BaseUrl {
    static final String NOT_PRINTED = "the URL is not printed, since it may hold a password";

    private static final Pattern PREFIX = Pattern.compile("(?i)^https?://.*", Pattern.DOTALL);

    final String check;
    final String log;
    final String origin;

    private BaseUrl(String check, String log, String origin) {
        this.check = check;
        this.log = log;
        this.origin = origin;
    }

    static BaseUrl parse(String baseUrl) {
        if (baseUrl == null || baseUrl.strip().isEmpty()) {
            throw new ConfigException("base_url must be a non-empty string");
        }
        String raw = baseUrl.strip();
        if (raw.indexOf('@') >= 0) {
            throw new ConfigException("base_url holds an \"@\", the mark of user info (user:password@), which is not allowed: "
                    + "the API key given to the client is the only credential. Write an \"@\" of a path as %40. "
                    + "The URL is not printed, since it may hold a password.");
        }
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c <= ' ' || c == 0x7f || c == '\\') {
                throw new ConfigException("base_url holds a space, a control character or a backslash, which is not allowed; "
                        + NOT_PRINTED);
            }
            if (c > 0x7f) {
                throw new ConfigException("base_url holds a character outside ASCII: write an international host name in its "
                        + "xn-- form and percent-encode the path; " + NOT_PRINTED);
            }
        }
        if (!PREFIX.matcher(raw).matches()) {
            throw new ConfigException("base_url must be an absolute http or https URL: http://<host>[:<port>] or "
                    + "https://<host>[:<port>], with an optional path");
        }
        URI uri;
        try {
            uri = new URI(raw);
        } catch (URISyntaxException e) {
            // The exception's text quotes the URL.
            throw new ConfigException("base_url is not a valid URL; " + NOT_PRINTED);
        }
        String scheme = raw.substring(0, raw.indexOf(':')).toLowerCase(Locale.ROOT);
        String host = uri.getHost();
        if (host == null) {
            throw new ConfigException("base_url is not a valid URL; " + NOT_PRINTED);
        }
        int port = uri.getPort();
        if (port > 65535) {
            throw new ConfigException("base_url has a port above 65535; " + NOT_PRINTED);
        }
        if (uri.getRawQuery() != null || uri.getRawFragment() != null || raw.indexOf('?') >= 0 || raw.indexOf('#') >= 0) {
            throw new ConfigException("base_url must not carry a query or fragment");
        }
        if (port < 0) {
            port = scheme.equals("https") ? 443 : 80;
        }
        int end = raw.length();
        while (end > 0 && raw.charAt(end - 1) == '/') {
            end--;
        }
        String base = raw.substring(0, end);
        return new BaseUrl(base + "/" + Constants.API_VERSION + "/check", base + "/" + Constants.API_VERSION + "/log",
                scheme + "://" + host.toLowerCase(Locale.ROOT) + ":" + port);
    }

    /** {@code scheme://host:port} of a URL the client calls, or a placeholder when it does not parse. */
    static String originOf(String url) {
        try {
            URI u = new URI(url);
            String scheme = u.getScheme();
            String host = u.getHost();
            if (scheme == null || host == null) {
                return "the server";
            }
            scheme = scheme.toLowerCase(Locale.ROOT);
            int port = u.getPort();
            if (port < 0) {
                port = scheme.equals("https") ? 443 : 80;
            }
            return scheme + "://" + host.toLowerCase(Locale.ROOT) + ":" + port;
        } catch (URISyntaxException e) {
            return "the server";
        }
    }
}
