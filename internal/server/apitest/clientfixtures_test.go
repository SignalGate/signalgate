package apitest

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestCheck_RefusesAnUndocumentedRedirect: kin-openapi passes 301, 304,
// 307 and 308 unread, so Check refuses each of them on an operation that
// does not list it, and still passes the collector alias's documented 304.
func TestCheck_RefusesAnUndocumentedRedirect(t *testing.T) {
	for _, status := range []int{http.StatusMovedPermanently, http.StatusNotModified, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		rec := httptest.NewRecorder()
		rec.Header().Set("X-Request-Id", "r")
		rec.Header().Set("Location", "/elsewhere")
		rec.WriteHeader(status)
		if err := Check(httptest.NewRequest(http.MethodPost, "/v1/check", nil), rec); err == nil {
			t.Errorf("POST /v1/check answered %d: Check passed it", status)
		}
	}
	rec := httptest.NewRecorder()
	rec.Header().Set("X-Request-Id", "r")
	rec.WriteHeader(http.StatusNotModified)
	if err := Check(httptest.NewRequest(http.MethodGet, "/v1/collector.js", nil), rec); err != nil {
		t.Errorf("the documented 304 of /v1/collector.js: %v", err)
	}
}

// TestClientFixtures_LoadInPlace: the three client fixtures load from the
// module root's testdata/contract/clients with the strict loaders.
func TestClientFixtures_LoadInPlace(t *testing.T) {
	if got, want := ClientFixtureDir(), filepath.Join(moduleRoot(), "testdata", "contract", "clients"); got != want {
		t.Errorf("ClientFixtureDir = %s, want %s", got, want)
	}
	if n := len(LoadClientRequests(t).Cases); n == 0 {
		t.Error("no request case")
	}
	if n := len(LoadClientResponses(t).Cases); n == 0 {
		t.Error("no response case")
	}
	if n := len(LoadClientT1(t).Scenarios); n == 0 {
		t.Error("no T1 scenario")
	}
}

// TestDecodeClientFixture_IsStrict: an unknown member at any depth, a
// second value after the object or a body that is no object fails.
func TestDecodeClientFixture_IsStrict(t *testing.T) {
	good, err := os.ReadFile(filepath.Join(ClientFixtureDir(), ClientResponsesFile))
	if err != nil {
		t.Fatal(err)
	}
	var f ClientResponses
	if err := DecodeClientFixture(good, &f); err != nil {
		t.Fatalf("the fixture itself: %v", err)
	}
	for name, data := range map[string]string{
		"unknown top member":    strings.Replace(string(good), `"version": 1,`, `"version": 1, "extra": true,`, 1),
		"unknown nested member": strings.Replace(string(good), `"route": "check",`, `"route": "check", "retries": 2,`, 1),
		"unknown result member": strings.Replace(string(good), `"failed_open": false`, `"failed_open": false, "future": 1`, 1),
		"data after":            string(good) + "{}",
		"not an object":         `[]`,
	} {
		var f ClientResponses
		if err := DecodeClientFixture([]byte(data), &f); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
}

// TestResolveFill: "$fill:<length>:<prefix>:<char>" is prefix and char
// repeated to length characters; any other string is no directive.
func TestResolveFill(t *testing.T) {
	for in, want := range map[string]string{
		"$fill:8:sgo1.:A": "sgo1.AAA",
		"$fill:3::\x00":   "\x00\x00\x00",
		"$fill:2::é":      "éé",
		"$fill:5:sgo1.:A": "sgo1.",
		"$fill:4:a:b::":   "", // the char is everything after the second ":"
	} {
		got, ok, err := ResolveFill(in)
		if in == "$fill:4:a:b::" {
			if !ok || err == nil {
				t.Errorf("%q: (%q, %v, %v), want a refusal", in, got, ok, err)
			}
			continue
		}
		if !ok || err != nil || got != want {
			t.Errorf("%q: (%q, %v, %v), want %q", in, got, ok, err, want)
		}
	}
	if _, ok, _ := ResolveFill("sgo1.$fill:3::A"); ok {
		t.Error("a string that does not start with the directive was resolved")
	}
	if s, _, _ := ResolveFill("$fill:49152:sgo1.:A"); len(s) != ClientMaxEnvelopeBytes {
		t.Errorf("the 48 KiB fill is %d bytes", len(s))
	}
}

// TestClientLangs_AreTheClientDirectories: ClientLangs names every client
// under clients/, in the order of the clients' documentation (Go, Node,
// Python, then Java, PHP and .NET), so neither a new client nor a dropped
// language goes unseen by the T1 harness, which runs one runner per
// language.
func TestClientLangs_AreTheClientDirectories(t *testing.T) {
	entries, err := os.ReadDir(filepath.Join(moduleRoot(), "clients"))
	if err != nil {
		t.Fatal(err)
	}
	var dirs []string
	for _, e := range entries {
		if e.IsDir() {
			dirs = append(dirs, e.Name())
		}
	}
	got := slices.Sorted(slices.Values(ClientLangs))
	if !slices.Equal(got, dirs) {
		t.Errorf("ClientLangs %v, but the client directories are %v", ClientLangs, dirs)
	}
	if want := []string{"go", "node", "python", "java", "php", "dotnet"}; !slices.Equal(ClientLangs, want) {
		t.Errorf("ClientLangs %v, want %v", ClientLangs, want)
	}
}
