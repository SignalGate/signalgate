package browser

import (
	"cmp"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// ScriptPathPrefix is the path under which the server serves the versioned
// collector builds: ScriptPathPrefix + "<X.Y.Z>.js".
const ScriptPathPrefix = "/v1/collector/"

var (
	// ErrNotReleaseVersion: a version that is not X.Y.Z (optionally with a
	// leading "v" and a pre-release part), such as the default "dev".
	ErrNotReleaseVersion = errors.New("not a release version (X.Y.Z)")
	// ErrBadBaseURL: a server base URL that cannot prefix the script URL.
	// Its text is fixed: it never quotes the URL, which may hold a
	// password.
	ErrBadBaseURL = errors.New(`the base URL must be an absolute http or https URL with a host name or bracketed IP address and a port from 1 to 65535 (when it has one), without an "@", an sga_ or sgk_ credential, a query or a fragment; the URL is not printed, since it may hold a password`)
)

// Integrity returns the Subresource Integrity value of a script: "sha384-"
// followed by the standard base64 of its SHA-384 digest, the form of the
// integrity attribute and of the sha384 a release publishes.
func Integrity(script []byte) string {
	sum := sha512.Sum384(script)
	return "sha384-" + base64.StdEncoding.EncodeToString(sum[:])
}

// releasePattern is a semantic version with an optional leading "v" and an
// optional pre-release part; build metadata ("+…") is not accepted, since
// the version becomes part of a URL path.
var releasePattern = regexp.MustCompile(`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)

// maxVersionLength bounds a version string before it is matched.
const maxVersionLength = 64

type semver struct {
	major, minor, patch uint64
	pre                 string
}

func (v semver) String() string {
	s := fmt.Sprintf("%d.%d.%d", v.major, v.minor, v.patch)
	if v.pre != "" {
		s += "-" + v.pre
	}
	return s
}

func parseVersion(v string) (semver, error) {
	if len(v) > maxVersionLength {
		return semver{}, fmt.Errorf("%w: longer than %d characters", ErrNotReleaseVersion, maxVersionLength)
	}
	m := releasePattern.FindStringSubmatch(v)
	if m == nil {
		return semver{}, fmt.Errorf("%w: %q", ErrNotReleaseVersion, v)
	}
	var parts [3]uint64
	for i := range parts {
		n, err := strconv.ParseUint(m[i+1], 10, 64)
		if err != nil {
			return semver{}, fmt.Errorf("%w: %q", ErrNotReleaseVersion, v)
		}
		parts[i] = n
	}
	pre := strings.TrimPrefix(m[4], "-")
	if pre != "" {
		// A numeric identifier has no leading zero (semver), so a version
		// has one spelling and one precedence.
		for _, id := range strings.Split(pre, ".") {
			if len(id) > 1 && id[0] == '0' && isNumeric(id) {
				return semver{}, fmt.Errorf("%w: %q", ErrNotReleaseVersion, v)
			}
		}
	}
	return semver{major: parts[0], minor: parts[1], patch: parts[2], pre: pre}, nil
}

func isNumeric(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

// compareVersions orders two versions by semantic-version precedence: by
// major, minor and patch, then a pre-release before its release, and two
// pre-releases by their dot-separated identifiers (numeric ones by value
// and before alphanumeric ones, the others in ASCII order, and a shorter
// list first when one is a prefix of the other). It returns -1, 0 or 1.
func compareVersions(a, b semver) int {
	for _, d := range [][2]uint64{{a.major, b.major}, {a.minor, b.minor}, {a.patch, b.patch}} {
		if c := cmp.Compare(d[0], d[1]); c != 0 {
			return c
		}
	}
	switch {
	case a.pre == b.pre:
		return 0
	case a.pre == "":
		return 1
	case b.pre == "":
		return -1
	}
	ai, bi := strings.Split(a.pre, "."), strings.Split(b.pre, ".")
	for i := 0; i < len(ai) && i < len(bi); i++ {
		x, y := ai[i], bi[i]
		xn, yn := isNumeric(x), isNumeric(y)
		var c int
		switch {
		case xn && yn:
			// no leading zeros: a longer number is larger
			c = cmp.Or(cmp.Compare(len(x), len(y)), strings.Compare(x, y))
		case xn:
			c = -1
		case yn:
			c = 1
		default:
			c = strings.Compare(x, y)
		}
		if c != 0 {
			return c
		}
	}
	return cmp.Compare(len(ai), len(bi))
}

// ReleaseVersion returns the canonical spelling of a release version, the
// one the script URL carries: "v0.1.0" and "0.1.0" give "0.1.0",
// "v0.2.0-rc.1" gives "0.2.0-rc.1". Anything else, such as "dev", is
// ErrNotReleaseVersion.
func ReleaseVersion(v string) (string, error) {
	sv, err := parseVersion(v)
	if err != nil {
		return "", err
	}
	return sv.String(), nil
}

// ScriptPath returns the path of the versioned build of a release:
// "/v1/collector/0.1.0.js" for "v0.1.0".
func ScriptPath(version string) (string, error) {
	v, err := ReleaseVersion(version)
	if err != nil {
		return "", err
	}
	return ScriptPathPrefix + v + ".js", nil
}

// ScriptURL returns the absolute URL of the versioned build of a release on
// a server reachable at baseURL. The base URL may carry a path (a server
// behind a path prefix); a trailing slash is dropped.
//
// A base URL that holds an "@" anywhere is ErrBadBaseURL: user info, or a
// password whose unescaped "/" ended the host early ("http://u:77777/x@h"
// parses as host "u:77777" and path "/x@h"). So is a host name holding a
// ":" outside brackets (a password whose "@host" was left off,
// "http://u:secret:1"), a bracketed host that is not an IP address (or has
// a zone), and a port outside 1 to 65535: such a URL is never a server's, and it would be
// logged at boot and served in the collector tag. So is a base URL that
// holds "sga_" or "sgk_" anywhere: an admin token or an API key set where
// the URL goes (a host name never holds a "_").
func ScriptURL(baseURL, version string) (string, error) {
	path, err := ScriptPath(version)
	if err != nil {
		return "", err
	}
	if strings.ContainsAny(baseURL, "@?#") || strings.Contains(baseURL, "sga_") || strings.Contains(baseURL, "sgk_") {
		return "", ErrBadBaseURL
	}
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") ||
		u.Host == "" || u.Opaque != "" || u.User != nil || !validHost(u.Host) {
		return "", ErrBadBaseURL
	}
	return u.Scheme + "://" + u.Host + strings.TrimRight(u.EscapedPath(), "/") + path, nil
}

// validHost reports whether host (url.URL.Host, as the parser split it) is
// a host name without a ":" or a bracketed IP address without a zone,
// followed by an optional port of 1 to 65535. net/url never checks the
// range of a port, and it accepts a ":" in a host name under a go line
// before 1.26 or with GODEBUG=urlstrictcolons=0.
func validHost(host string) bool {
	hostname, port, hasPort := host, "", false
	if strings.HasPrefix(host, "[") {
		end := strings.LastIndex(host, "]")
		if end < 0 {
			return false
		}
		// No zone: a browser cannot load a script from a link-local
		// address's zone.
		hostname = host[1:end]
		if addr, err := netip.ParseAddr(hostname); err != nil || addr.Zone() != "" {
			return false
		}
		port, hasPort = strings.CutPrefix(host[end+1:], ":")
		if !hasPort && host[end+1:] != "" {
			return false
		}
	} else if i := strings.LastIndex(host, ":"); i >= 0 {
		hostname, port, hasPort = host[:i], host[i+1:], true
		if strings.Contains(hostname, ":") {
			return false
		}
	}
	if hostname == "" {
		return false
	}
	if hasPort {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strings.TrimLeft(port, "0123456789") != "" {
			return false
		}
	}
	return true
}

// ScriptTag returns a script element that loads src pinned to integrity,
// with crossorigin="anonymous" (which SRI needs for a cross-origin script).
// Both attribute values are HTML-escaped.
func ScriptTag(src, integrity string) string {
	return `<script src="` + html.EscapeString(src) + `" integrity="` + html.EscapeString(integrity) +
		`" crossorigin="anonymous"></script>`
}
