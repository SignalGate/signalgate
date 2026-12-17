package browser

import (
	"cmp"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

// TestIntegrity_KnownValues: the SRI value is "sha384-" and the padded
// standard base64 of the SHA-384. The first value is the example of the
// W3C Subresource Integrity recommendation; all three were computed
// independently with `openssl dgst -sha384 -binary | base64`.
func TestIntegrity_KnownValues(t *testing.T) {
	for in, want := range map[string]string{
		"alert('Hello, world.');": "sha384-H8BRh8j48O9oYatfu5AZzq6A9RINhZO5H16dQZngK7T62em8MUt1FLm52t+eX6xO",
		"":                        "sha384-OLBgp1GsljhM2TJ+sbHjaiH9txEUvgdDTAzHv2P24donTt6/529l+9Ua0vFImLlb",
		"var SignalGateOSS=1;":    "sha384-5lfcpbraYi7tDbp7jQGRQrTXhr3xLiqHWWzrUPmP3eA/4IQYqhGJ8cs1w63bJQA+",
	} {
		if got := Integrity([]byte(in)); got != want {
			t.Errorf("Integrity(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestReleaseVersion: release versions with or without "v" and with a
// pre-release part are accepted and lose the "v"; everything else,
// including the default "dev" and build metadata, is ErrNotReleaseVersion.
func TestReleaseVersion(t *testing.T) {
	for in, want := range map[string]string{
		"0.1.0":           "0.1.0",
		"v0.1.0":          "0.1.0",
		"v1.20.3":         "1.20.3",
		"0.2.0-rc.1":      "0.2.0-rc.1",
		"v0.2.0-beta-2.x": "0.2.0-beta-2.x",
		"10.0.0":          "10.0.0",
		"0.2.0-rc.0":      "0.2.0-rc.0",
		"0.2.0-0a.10":     "0.2.0-0a.10",
	} {
		got, err := ReleaseVersion(in)
		if err != nil || got != want {
			t.Errorf("ReleaseVersion(%q) = (%q, %v), want %q", in, got, err, want)
		}
	}
	for _, in := range []string{
		"", "dev", "v", "1", "0.1", "0.1.0.rc1", "V0.1.0", "vv0.1.0", " 0.1.0", "0.1.0 ", "01.0.0", "0.01.0",
		"0.1.00", "0.1.0+build.5", "0.1.0-", "0.1.0-rc..1", "0.1.0-rc/1", "0.1.0/../x", "-0.1.0",
		"99999999999999999999.0.0", "0.1.0-" + strings.Repeat("a", 64), "0.2.0-rc.01", "0.2.0-00", "v0.2.0-01.x",
	} {
		if got, err := ReleaseVersion(in); !errors.Is(err, ErrNotReleaseVersion) {
			t.Errorf("ReleaseVersion(%q) = (%q, %v), want ErrNotReleaseVersion", in, got, err)
		}
	}
}

// TestCompareVersions: semantic-version precedence, the order of the
// semver specification's own example and the release and patch rules.
func TestCompareVersions(t *testing.T) {
	// ascending, each strictly above the one before
	ordered := []string{
		"0.1.9", "0.2.0-0", "0.2.0-2", "0.2.0-10", "0.2.0-alpha", "0.2.0-alpha.1", "0.2.0-alpha.beta",
		"0.2.0-beta", "0.2.0-beta.2", "0.2.0-beta.11", "0.2.0-rc.1", "0.2.0", "0.2.1-rc.1", "0.2.1", "0.2.10",
		"0.10.0", "1.0.0-rc.1", "1.0.0",
	}
	parse := func(v string) semver {
		t.Helper()
		sv, err := parseVersion(v)
		if err != nil {
			t.Fatalf("parseVersion(%q): %v", v, err)
		}
		return sv
	}
	for i, a := range ordered {
		for j, b := range ordered {
			want := cmp.Compare(i, j)
			if got := compareVersions(parse(a), parse(b)); got != want {
				t.Errorf("compareVersions(%s, %s) = %d, want %d", a, b, got, want)
			}
		}
	}
	if got := compareVersions(parse("v0.2.0"), parse("0.2.0")); got != 0 {
		t.Errorf("v0.2.0 vs 0.2.0 = %d, want 0", got)
	}
}

// TestScriptPath: the versioned path the server serves and the tag names.
func TestScriptPath(t *testing.T) {
	for in, want := range map[string]string{
		"v0.1.0":     "/v1/collector/0.1.0.js",
		"0.2.0-rc.1": "/v1/collector/0.2.0-rc.1.js",
	} {
		got, err := ScriptPath(in)
		if err != nil || got != want {
			t.Errorf("ScriptPath(%q) = (%q, %v), want %q", in, got, err, want)
		}
		if !strings.HasPrefix(got, ScriptPathPrefix) {
			t.Errorf("ScriptPath(%q) = %q lacks the prefix %q", in, got, ScriptPathPrefix)
		}
	}
	if got, err := ScriptPath("dev"); !errors.Is(err, ErrNotReleaseVersion) {
		t.Errorf("ScriptPath(dev) = (%q, %v), want ErrNotReleaseVersion", got, err)
	}
}

// TestScriptTag_EscapesAttributes: ScriptTag writes both values as
// HTML-escaped attributes and adds crossorigin="anonymous".
func TestScriptTag_EscapesAttributes(t *testing.T) {
	got := ScriptTag(`https://example.com/x.js?a=1&b="2"<`, `sha384-a+b/c=`)
	want := `<script src="https://example.com/x.js?a=1&amp;b=&#34;2&#34;&lt;" integrity="sha384-a+b/c=" crossorigin="anonymous"></script>`
	if got != want {
		t.Errorf("ScriptTag = %q, want %q", got, want)
	}
}

// TestScriptURL: an absolute http or https base URL, with an optional
// path prefix (its trailing slash dropped), prefixes the versioned path. A
// base URL that holds an "@" anywhere, a host name with a ":" outside
// brackets, a bracketed host that is not an IP address (or has a zone) or
// a port outside 1 to 65535 is ErrBadBaseURL, whose text quotes nothing of
// the URL: such a value is a password whose "/" ended the host early, or
// whose "@host" was left off, and serve would log it at boot and serve it
// in the tag. So is a base URL that holds an sga_ or sgk_ credential
// (as its host, with a port, or in its path).
func TestScriptURL(t *testing.T) {
	for base, want := range map[string]string{
		"http://localhost:8080":           "http://localhost:8080/v1/collector/0.1.0.js",
		"https://fraud.example.com/sg/":   "https://fraud.example.com/sg/v1/collector/0.1.0.js",
		"http://[::1]:8080":               "http://[::1]:8080/v1/collector/0.1.0.js",
		"http://admin:8081":               "http://admin:8081/v1/collector/0.1.0.js",
		"http://h:65535":                  "http://h:65535/v1/collector/0.1.0.js",
		"http://example.com/%40team":      "http://example.com/%40team/v1/collector/0.1.0.js",
		"http://192.0.2.1":                "http://192.0.2.1/v1/collector/0.1.0.js",
		"http://example.com/a%2Fb/":       "http://example.com/a%2Fb/v1/collector/0.1.0.js",
		"https://Example.com:443/prefix/": "https://Example.com:443/prefix/v1/collector/0.1.0.js",
	} {
		got, err := ScriptURL(base, "v0.1.0")
		if err != nil || got != want {
			t.Errorf("ScriptURL(%q) = (%q, %v), want %q", base, got, err, want)
		}
	}
	for _, base := range []string{
		"http://u:77777/PROBE@h", "http://u:PROBE@h", "http://u:PROBEab/cd@h", "http://PROBE@h",
		"http://u:PROBE:1", "http://u:PROBEa:PROBEb:8080", "http://u:77777", "http://u:77777/PROBE",
		"http://h:0", "http://h:65536", "http://h:", "http://[PROBE]:1", "http://[::1]:77777", "http://[::1]x", "http://[fe80::1%25en0]:8080",
		"http://h/?PROBE", "http://h/#PROBE", "ftp://u:PROBE:1",
		"http://sgk_PROBE", "http://sga_PROBE:8080", "http://sgk_PROBE.example.com", "http://h/sgk_PROBE",
	} {
		got, err := ScriptURL(base, "0.1.0")
		if !errors.Is(err, ErrBadBaseURL) {
			t.Errorf("ScriptURL(%q) = (%q, %v), want ErrBadBaseURL", base, got, err)
			continue
		}
		if strings.Contains(err.Error(), "PROBE") || strings.Contains(err.Error(), "77777") {
			t.Errorf("ScriptURL(%q): the error quotes the URL: %v", base, err)
		}
	}
	// A runtime-generated key as the host, with a port, and in the path.
	key := testAPIKey(t)
	for _, base := range []string{"http://" + key, "http://" + key + ":8080", "http://127.0.0.1:1/" + key} {
		got, err := ScriptURL(base, "0.1.0")
		if !errors.Is(err, ErrBadBaseURL) {
			t.Errorf("ScriptURL(<key URL>) = (%d bytes, %v), want ErrBadBaseURL", len(got), err)
		} else if strings.Contains(err.Error(), key[4:20]) {
			t.Errorf("ScriptURL(<key URL>): the error holds a part of the key")
		}
	}
}

// testAPIKey draws an sgk_ key of the credential format (the prefix and
// 48 base64url characters) at test time; ScriptURL refuses it by its
// prefix alone, so its checksum does not matter here.
func testAPIKey(t *testing.T) string {
	t.Helper()
	b := make([]byte, 36)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "sgk_" + base64.RawURLEncoding.EncodeToString(b)
}
