package signalgate

import (
	"net"
	"net/url"
	"strconv"
	"strings"
)

// endpoints are the only two URLs a Client calls, derived from the base URL
// passed to New, plus the server's origin, the only form of the URL that log
// lines and error messages carry.
type endpoints struct {
	check  string
	log    string
	origin string
}

// parseBaseURL validates the base URL passed to New. There is no default host
// and no environment variable: the caller names the server explicitly.
//
// The base URL must be an absolute http or https URL with a host and without
// user info, a query or a fragment. A path prefix is kept (for a server
// behind a reverse proxy at a sub-path); trailing slashes are stripped.
//
// No error message repeats the URL or any part of it, the scheme included,
// so a password written into it is never printed:
//   - A URL that holds an "@" anywhere is refused before it is parsed. Either
//     it carries user info, or a password's unescaped "/", "?" or "#" ended
//     the authority early: "http://admin:2024/secret@localhost:8080" parses
//     as host "admin", port "2024" (the head of the password) and path
//     "/secret@localhost:8080", with no user info, so a check after the
//     parse alone would accept it, log "http://admin:2024" and send the API
//     key there. An "@" of a path is written %40.
//   - url.Parse's error is never passed on: it quotes the URL.
//   - The scheme is never echoed: "user:secret@host" and "host:port" parse
//     as an opaque URL whose scheme is the user name (which may be a token)
//     or the host.
//   - A host name holding a ":" outside the brackets of an IP address is
//     refused, and so is a port above 65535: url.Parse checks only that the
//     text after the last ":" is digits, so "http://alice:s3cret:8080" (user
//     info whose "@host" was left off) would parse with "alice:s3cret" as the
//     host, be logged as the server and be looked up. Python's urlsplit and
//     the WHATWG URL parser refuse the same URLs; a port of 0 is accepted, as
//     they do.
func parseBaseURL(baseURL string) (endpoints, error) {
	raw := strings.TrimSpace(baseURL)
	if raw == "" {
		return endpoints{}, &ConfigError{Message: "base_url must be a non-empty string"}
	}
	if strings.Contains(raw, "@") {
		return endpoints{}, &ConfigError{Message: `base_url holds an "@", the mark of user info (user:password@), which is not allowed: the API key passed to New is the only credential. Write an "@" of a path as %40. The URL is not printed, since it may hold a password.`}
	}
	u, err := url.Parse(raw)
	if err != nil {
		// url.Parse's error quotes the whole URL.
		return endpoints{}, &ConfigError{Message: "base_url is not a valid URL; the URL is not printed, since it may hold a password"}
	}
	if u.User != nil {
		// Unreachable after the "@" refusal; kept as a second guard.
		return endpoints{}, &ConfigError{Message: "base_url must not carry user info (user:password@); the API key passed to New is the only credential"}
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		// u.Scheme is not printed: for an opaque URL it is a user name or a host.
		return endpoints{}, &ConfigError{Message: "base_url must be an absolute http or https URL: http://<host>[:<port>] or https://<host>[:<port>], with an optional path"}
	}
	if u.Host == "" || u.Hostname() == "" {
		return endpoints{}, &ConfigError{Message: "base_url must include a host"}
	}
	if msg := hostFault(u); msg != "" {
		return endpoints{}, &ConfigError{Message: msg}
	}
	if u.RawQuery != "" || u.Fragment != "" || u.ForceQuery || strings.Contains(raw, "#") {
		return endpoints{}, &ConfigError{Message: "base_url must not carry a query or fragment"}
	}
	base := strings.TrimRight(raw, "/")
	return endpoints{
		check:  base + "/" + APIVersion + "/check",
		log:    base + "/" + APIVersion + "/log",
		origin: originOf(u),
	}, nil
}

// hostFault names what makes the parsed authority unusable, or "" when it is
// fine: a ":" in a host name (outside the brackets of an IP address) or a
// port above 65535. The message names no part of the URL.
func hostFault(u *url.URL) string {
	const hidden = "; the URL is not printed, since it may hold a password"
	if !strings.HasPrefix(u.Host, "[") && strings.Contains(u.Hostname(), ":") {
		return `base_url has a ":" in its host name, which only an IPv6 address in brackets may hold (user info without its "@host"?)` + hidden
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n > 65535 {
			return "base_url has a port above 65535" + hidden
		}
	}
	return ""
}

// originOf renders scheme://host:port, with the scheme's default port when
// the URL names none: no user info, path, query or fragment.
func originOf(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	return u.Scheme + "://" + net.JoinHostPort(u.Hostname(), port)
}

// originOfString is originOf for a URL string; a string that does not parse
// gives a placeholder rather than the string itself.
func originOfString(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "the server"
	}
	return originOf(u)
}
