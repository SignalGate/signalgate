package ai.signalgate.oss;

import java.io.IOException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.SocketAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The proxy of the standard environment variables, which the JDK's HTTP client
 * never reads itself: {@code HTTPS_PROXY} for https URLs and {@code HTTP_PROXY}
 * for http ones (the upper-case name first, then the lower-case one; the http
 * one is ignored when {@code REQUEST_METHOD} says the process is a CGI script),
 * with the exceptions of {@code NO_PROXY}, read as Go's net/http reads them: a
 * comma-separated list of host names (each matching itself and its
 * subdomains; a leading {@code .} or {@code *.} matches subdomains only), IP
 * addresses, CIDR ranges, each with an optional {@code :port}, or {@code *} for
 * every host. localhost and loopback addresses are never proxied.
 *
 * <p>A proxy is an {@code http://host[:port]} URL (a value without a scheme is
 * read as one). This HTTP client sends no proxy credential and speaks to a
 * proxy in plain HTTP only, so a proxy URL with user info, of another scheme
 * ({@code https://}, {@code socks5://}), with a port above 65535 or that is
 * not a URL is one it cannot use. Such a value is refused only where it
 * applies: {@link #refusal(URI)}
 * names it for a URL that would go through it, and a URL it does not apply to
 * (the other scheme, loopback, a {@code NO_PROXY} match) never reads it. No
 * message prints the value.
 */
final class EnvProxy extends ProxySelector {
    private static final Pattern IPV4 = Pattern.compile("(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}");
    private static final Pattern IPV6_CHARS = Pattern.compile("[0-9a-f:.]+");
    private static final Pattern PORT_TAIL = Pattern.compile(".*:([0-9]+)");

    private final Target httpProxy;
    private final Target httpsProxy;
    private final boolean noProxyAll;
    private final List<Rule> rules;

    private EnvProxy(Target httpProxy, Target httpsProxy, boolean noProxyAll, List<Rule> rules) {
        this.httpProxy = httpProxy;
        this.httpsProxy = httpsProxy;
        this.noProxyAll = noProxyAll;
        this.rules = rules;
    }

    /** One scheme's proxy: its address, or why this client cannot use it. */
    private static final class Target {
        final InetSocketAddress address;
        final String refusal;

        private Target(InetSocketAddress address, String refusal) {
            this.address = address;
            this.refusal = refusal;
        }
    }

    /**
     * The selector of {@code env}, or null when it names no proxy (the JVM's own
     * selector then applies). It never throws: a proxy this client cannot use is
     * kept as its refusal, for the URLs it applies to.
     */
    static EnvProxy fromEnvironment(Map<String, String> env) {
        String http = first(env, "HTTP_PROXY", "http_proxy");
        String https = first(env, "HTTPS_PROXY", "https_proxy");
        String cgi = env.get("REQUEST_METHOD");
        if (cgi != null && !cgi.isEmpty()) {
            http = null;
        }
        if (http == null && https == null) {
            return null;
        }
        Target httpAddr = http == null ? null : target(http, "HTTP_PROXY");
        Target httpsAddr = https == null ? null : target(https, "HTTPS_PROXY");
        String noProxy = first(env, "NO_PROXY", "no_proxy");
        List<Rule> rules = new ArrayList<>();
        boolean all = false;
        if (noProxy != null) {
            for (String part : noProxy.split(",", -1)) {
                String p = part.strip().toLowerCase(Locale.ROOT);
                if (p.isEmpty()) {
                    continue;
                }
                if (p.equals("*")) {
                    all = true;
                    break;
                }
                Rule r = Rule.parse(p);
                if (r != null) {
                    rules.add(r);
                }
            }
        }
        return new EnvProxy(httpAddr, httpsAddr, all, List.copyOf(rules));
    }

    private static String first(Map<String, String> env, String upper, String lower) {
        String v = env.get(upper);
        if (v == null || v.isEmpty()) {
            v = env.get(lower);
        }
        return v == null || v.isEmpty() ? null : v;
    }

    private static Target target(String raw, String name) {
        String in = "the proxy URL in " + name + " (or its lower-case name) applies to this server and";
        String way = ". Fix it or name the server in NO_PROXY; the URL is not printed.";
        try {
            return parseTarget(raw, in, way);
        } catch (IllegalArgumentException e) {
            // A value the checks below did not foresee is still one this
            // client cannot use, never an exception out of the client's build.
            return refused(in + " is not a valid URL" + way);
        }
    }

    private static Target parseTarget(String raw, String in, String way) {
        String v = raw.strip();
        if (v.indexOf('@') >= 0) {
            return refused(in + " carries user info, which this client does not send (use a proxy that needs no "
                    + "credential)" + way);
        }
        if (!v.contains("://")) {
            v = "http://" + v;
        }
        // java.net.URI takes any run of digits that fits an int as a port; a
        // longer one leaves it with no host or, after an IPv6 literal, fails
        // the parse. The socket address takes no port above 65535.
        boolean bigPort = portAbove65535(authorityOf(v));
        URI u;
        try {
            u = new URI(v);
        } catch (URISyntaxException e) {
            return refused(in + (bigPort ? " has a port above 65535" : " is not a valid URL") + way);
        }
        String scheme = u.getScheme() == null ? "" : u.getScheme().toLowerCase(Locale.ROOT);
        if (!scheme.equals("http")) {
            return refused(in + " is not an http:// URL (this client speaks to a proxy in plain HTTP only, with no "
                    + "https:// or socks5:// proxy)" + way);
        }
        if (u.getPort() > 65535 || (u.getHost() == null && bigPort)) {
            return refused(in + " has a port above 65535" + way);
        }
        if (u.getHost() == null) {
            // java.net.URI reads a server-based authority only for a host name
            // of letters, digits, dots and dashes: a name with an "_" (which
            // Go and Python use) leaves it with no host.
            String hostPart = authorityOf(v).replaceFirst(":[0-9]*$", "");
            if (!hostPart.isEmpty()) {
                return refused(in + " has a host name java.net.URI cannot read (an \"_\", for example), which the JDK's "
                        + "HTTP client cannot use as a proxy" + way);
            }
            return refused(in + " has no host" + way);
        }
        int port = u.getPort() < 0 ? 80 : u.getPort();
        String host = u.getHost();
        if (host.startsWith("[") && host.endsWith("]")) {
            host = host.substring(1, host.length() - 1);
        }
        return new Target(InetSocketAddress.createUnresolved(host, port), null);
    }

    /** The text between {@code ://} and the path, query or fragment of {@code url}. */
    private static String authorityOf(String url) {
        int start = url.indexOf("://") + 3;
        int end = start;
        while (end < url.length() && "/?#".indexOf(url.charAt(end)) < 0) {
            end++;
        }
        return url.substring(start, end);
    }

    /** Whether {@code authority} ends in a decimal port above 65535. */
    private static boolean portAbove65535(String authority) {
        Matcher m = PORT_TAIL.matcher(authority);
        if (!m.matches()) {
            return false;
        }
        String digits = m.group(1);
        int lead = 0;
        while (lead < digits.length() - 1 && digits.charAt(lead) == '0') {
            lead++;
        }
        digits = digits.substring(lead);
        return digits.length() > 5 || Integer.parseInt(digits) > 65535;
    }

    private static Target refused(String why) {
        return new Target(null, why);
    }

    /** The proxy {@code uri} goes through, or null when it goes direct. */
    private Target targetFor(URI uri) {
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        Target t = scheme.equals("https") ? httpsProxy : scheme.equals("http") ? httpProxy : null;
        String host = uri.getHost();
        if (t == null || host == null) {
            return null;
        }
        int port = uri.getPort() >= 0 ? uri.getPort() : scheme.equals("https") ? 443 : 80;
        return useProxy(host, port) ? t : null;
    }

    /**
     * Why a request to {@code uri} cannot be made: the proxy it would go through
     * is one this client cannot use. Null when it goes direct or through a proxy
     * this client can use. The text names the variable, never its value.
     */
    String refusal(URI uri) {
        Target t = targetFor(uri);
        return t == null ? null : t.refusal;
    }

    @Override
    public List<Proxy> select(URI uri) {
        if (uri == null) {
            throw new IllegalArgumentException("no URI");
        }
        Target t = targetFor(uri);
        if (t == null) {
            return List.of(Proxy.NO_PROXY);
        }
        if (t.refusal != null) {
            // Never going direct in its place: the transport refuses such a
            // URL before it reaches the HTTP client.
            throw new IllegalArgumentException(t.refusal);
        }
        return List.of(new Proxy(Proxy.Type.HTTP, t.address));
    }

    @Override
    public void connectFailed(URI uri, SocketAddress sa, IOException ioe) {
        // Nothing to remember: there is one proxy per scheme.
    }

    /** Whether a request to host:port goes through the proxy. */
    boolean useProxy(String rawHost, int port) {
        String host = rawHost.toLowerCase(Locale.ROOT);
        if (host.startsWith("[") && host.endsWith("]")) {
            host = host.substring(1, host.length() - 1);
        }
        if (host.equals("localhost")) {
            return false;
        }
        byte[] ip = ipLiteral(host);
        if (ip != null && isLoopback(ip)) {
            return false;
        }
        if (noProxyAll) {
            return false;
        }
        String p = Integer.toString(port);
        for (Rule r : rules) {
            if (r.matches(host, p, ip)) {
                return false;
            }
        }
        return true;
    }

    private static boolean isLoopback(byte[] ip) {
        if (ip.length == 4) {
            return (ip[0] & 0xff) == 127;
        }
        for (int i = 0; i < 15; i++) {
            if (ip[i] != 0) {
                // An IPv4-mapped loopback address is loopback too.
                return isMapped(ip) && (ip[12] & 0xff) == 127;
            }
        }
        return ip[15] == 1;
    }

    private static boolean isMapped(byte[] ip) {
        for (int i = 0; i < 10; i++) {
            if (ip[i] != 0) {
                return false;
            }
        }
        return (ip[10] & 0xff) == 0xff && (ip[11] & 0xff) == 0xff;
    }

    /** The bytes of an IPv4 or IPv6 literal (no zone), or null for anything else; never a DNS lookup. */
    static byte[] ipLiteral(String s) {
        if (IPV4.matcher(s).matches()) {
            String[] parts = s.split("\\.");
            byte[] b = new byte[4];
            for (int i = 0; i < 4; i++) {
                b[i] = (byte) Integer.parseInt(parts[i]);
            }
            return b;
        }
        String l = s.toLowerCase(Locale.ROOT);
        if (!IPV6_CHARS.matcher(l).matches() || l.indexOf(':') < 0 || l.indexOf(':') == l.lastIndexOf(':')) {
            return null;
        }
        try {
            InetAddress a = InetAddress.getByName("[" + l + "]");
            if (a instanceof Inet6Address) {
                return a.getAddress();
            }
            // ::ffff:a.b.c.d reads back as IPv4; keep it as its IPv6 form.
            byte[] v4 = a.getAddress();
            byte[] b = new byte[16];
            b[10] = (byte) 0xff;
            b[11] = (byte) 0xff;
            System.arraycopy(v4, 0, b, 12, 4);
            return b;
        } catch (UnknownHostException e) {
            return null;
        }
    }

    /** One NO_PROXY entry. */
    private static final class Rule {
        private final String domain; // ".example.com", or null for an IP rule
        private final boolean matchHost;
        private final byte[] ip;
        private final int prefix; // CIDR prefix length, or -1 for one address
        private final String port; // "" for any port

        private Rule(String domain, boolean matchHost, byte[] ip, int prefix, String port) {
            this.domain = domain;
            this.matchHost = matchHost;
            this.ip = ip;
            this.prefix = prefix;
            this.port = port;
        }

        static Rule parse(String p) {
            int slash = p.indexOf('/');
            if (slash >= 0) {
                byte[] net = ipLiteral(p.substring(0, slash));
                String bits = p.substring(slash + 1);
                if (net == null || !bits.matches("[0-9]{1,3}") || Integer.parseInt(bits) > net.length * 8) {
                    return null;
                }
                return new Rule(null, false, net, Integer.parseInt(bits), "");
            }
            String host = p;
            String port = "";
            if (p.startsWith("[")) {
                int close = p.indexOf(']');
                if (close < 0) {
                    return null;
                }
                host = p.substring(1, close);
                String rest = p.substring(close + 1);
                if (rest.startsWith(":")) {
                    port = rest.substring(1);
                } else if (!rest.isEmpty()) {
                    return null;
                }
            } else if (p.indexOf(':') >= 0 && p.indexOf(':') == p.lastIndexOf(':')) {
                host = p.substring(0, p.indexOf(':'));
                port = p.substring(p.indexOf(':') + 1);
            }
            if (host.isEmpty()) {
                return null;
            }
            byte[] ip = ipLiteral(host);
            if (ip != null) {
                return new Rule(null, false, ip, -1, port);
            }
            if (host.indexOf(':') >= 0) {
                return null;
            }
            if (host.startsWith("*.")) {
                host = host.substring(1);
            }
            boolean matchHost = false;
            if (!host.startsWith(".")) {
                matchHost = true;
                host = "." + host;
            }
            return new Rule(host, matchHost, null, -1, port);
        }

        boolean matches(String host, String reqPort, byte[] hostIp) {
            if (domain != null) {
                boolean hit = host.endsWith(domain) || (matchHost && host.equals(domain.substring(1)));
                return hit && (port.isEmpty() || port.equals(reqPort));
            }
            if (hostIp == null) {
                return false;
            }
            byte[] a = normalise(hostIp, ip.length);
            if (a == null) {
                return false;
            }
            if (prefix < 0) {
                return java.util.Arrays.equals(a, ip) && (port.isEmpty() || port.equals(reqPort));
            }
            int full = prefix / 8;
            for (int i = 0; i < full; i++) {
                if (a[i] != ip[i]) {
                    return false;
                }
            }
            int rest = prefix % 8;
            if (rest == 0) {
                return true;
            }
            int mask = (0xff << (8 - rest)) & 0xff;
            return (a[full] & mask) == (ip[full] & mask);
        }

        /** {@code b} in the length of the rule's address: an IPv4-mapped address compares as IPv4. */
        private static byte[] normalise(byte[] b, int len) {
            if (b.length == len) {
                return b;
            }
            if (len == 4 && b.length == 16 && isMapped(b)) {
                return java.util.Arrays.copyOfRange(b, 12, 16);
            }
            if (len == 16 && b.length == 4) {
                byte[] m = new byte[16];
                m[10] = (byte) 0xff;
                m[11] = (byte) 0xff;
                System.arraycopy(b, 0, m, 12, 4);
                return m;
            }
            return null;
        }
    }
}
