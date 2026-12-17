package cli

import (
	"bytes"
	"crypto/rsa"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/envelope/envelopetest"
)

func runKeys(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = Keys(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

var (
	poolOnce sync.Once
	pool     []*rsa.PrivateKey
)

// withKeyPool makes `keys rotate` hand out pre-drawn keys (drawing RSA keys
// is slow under -race), in order.
func withKeyPool(t *testing.T) {
	t.Helper()
	poolOnce.Do(func() {
		for i := 0; i < 3; i++ {
			k, err := envelope.GenerateKey()
			if err != nil {
				panic(err)
			}
			pool = append(pool, k)
		}
	})
	next := 0
	prev := generateKey
	generateKey = func() (*rsa.PrivateKey, error) {
		if next == len(pool) {
			return nil, errors.New("the key pool is empty")
		}
		next++
		return pool[next-1], nil
	}
	t.Cleanup(func() { generateKey = prev })
}

var addedKID = regexp.MustCompile(`^added key ([0-9a-f]{16}) \(`)

// rotate runs `keys rotate --dir dir` and returns the new kid.
func rotate(t *testing.T, dir string) string {
	t.Helper()
	code, out, errOut := runKeys("rotate", "--dir", dir)
	m := addedKID.FindStringSubmatch(out)
	if code != 0 || m == nil {
		t.Fatalf("keys rotate: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if !strings.HasSuffix(out, "docker compose kill -s HUP server\n") {
		t.Errorf("rotate does not end with the reload hint: %q", out)
	}
	return m[1]
}

// TestKeys_RotateListRetire: rotate adds a key that becomes the newest and
// leaves the older ones; list shows each with its status; retire removes
// an older key, refuses the newest and an unknown kid; the server loads
// what is left.
func TestKeys_RotateListRetire(t *testing.T) {
	withKeyPool(t)
	dir := filepath.Join(t.TempDir(), "keyring")
	first := rotate(t, dir)
	second := rotate(t, dir)
	ring, err := envelope.LoadDir(dir)
	if err != nil || ring.Len() != 2 || ring.Newest().KID.String() != second {
		t.Fatalf("after two rotations: (%v, %v)", ring, err)
	}
	info, _ := os.Stat(filepath.Join(dir, second+".pem"))
	if info == nil || info.Mode().Perm() != 0o400 {
		t.Errorf("the rotated key file has mode %v, want 0400", info)
	}

	code, out, errOut := runKeys("list", "--dir", dir)
	if code != 0 || errOut != "" {
		t.Fatalf("list: exit %d, stderr %q", code, errOut)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "KID") ||
		!strings.HasPrefix(lines[1], second) || !strings.Contains(lines[1], "newest") ||
		!strings.HasPrefix(lines[2], first) || strings.Contains(lines[2], "newest") {
		t.Errorf("list:\n%s", out)
	}

	code, _, errOut = runKeys("retire", "--dir", dir, second)
	if code != 1 || !strings.Contains(errOut, "newest key") {
		t.Errorf("retire the newest: exit %d, stderr %q", code, errOut)
	}
	code, _, errOut = runKeys("retire", "--dir", dir, "0011223344556677")
	if code != 1 || !strings.Contains(errOut, "no key file 0011223344556677.pem") {
		t.Errorf("retire an unknown kid: exit %d, stderr %q", code, errOut)
	}
	// The server holds both keys and has never opened an envelope with
	// the older one.
	f := newFakeAdmin(t)
	f.On("GET", "/admin/v1/keys", okData(`{"items":[`+keyItem(second, true, false, "null", 0)+`,`+keyItem(first, false, false, "null", 0)+`]}`))
	code, out, errOut = runKeys("retire", first, "--dir", dir) // flags after the kid work too
	if code != 0 || !strings.HasPrefix(out, "key "+first+": the server holds it but never opened an envelope with it\nremoved key "+first) ||
		!strings.HasSuffix(out, "docker compose kill -s HUP server\n") {
		t.Fatalf("retire: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if ring, err := envelope.LoadDir(dir); err != nil || ring.Len() != 1 || ring.Newest().KID.String() != second {
		t.Errorf("after retire: (%v, %v)", ring, err)
	}
}

// keyItem is one key of GET /admin/v1/keys; lastOpened is a JSON value.
func keyItem(kid string, newest, retired bool, lastOpened string, sinceBoot int) string {
	created := `"2026-11-01T10:00:00Z"`
	if retired {
		created = "null"
	}
	return fmt.Sprintf(`{"kid":%q,"created_at":%s,"newest":%t,"retired":%t,"last_opened_at":%s,"opened_since_boot":%d}`,
		kid, created, newest, retired, lastOpened, sinceBoot)
}

// TestKeys_RetireGuard: retire asks GET /admin/v1/keys with the admin
// token and refuses a key that opened an envelope less than 7 days ago
// (also one the server no longer loads, and any use since boot), one the
// server still names as its newest, and any key when the server cannot be
// asked or the token is missing or malformed; an older use, a key the
// server holds unused or has no record of is removed; --force removes
// without asking; the file stays whenever retire refuses.
func TestKeys_RetireGuard(t *testing.T) {
	withKeyPool(t)
	now := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
	prev := retireNow
	retireNow = func() time.Time { return now }
	t.Cleanup(func() { retireNow = prev })
	at := func(d time.Duration) string { return `"` + now.Add(-d).Format(time.RFC3339Nano) + `"` }

	f := newFakeAdmin(t)
	for name, tc := range map[string]struct {
		item    func(kid string) string
		removed bool
		want    string
	}{
		"opened an hour ago":     {func(k string) string { return keyItem(k, false, false, at(time.Hour), 3) }, false, "opened an envelope at 2026-11-23T11:00:00Z (1h0m0s ago, 3 since the server started)"},
		"opened 6 days ago":      {func(k string) string { return keyItem(k, false, false, at(6*24*time.Hour), 0) }, false, "pages still seal for it; wait until it has been unused for 7 days (signalgate admin keys shows its use)"},
		"retired but recent":     {func(k string) string { return keyItem(k, false, true, at(2*24*time.Hour), 0) }, false, "opened an envelope at"},
		"used since boot":        {func(k string) string { return keyItem(k, false, false, "null", 2) }, false, "opened 2 envelopes with it since it started"},
		"the server's newest":    {func(k string) string { return keyItem(k, true, false, "null", 0) }, false, "still names it in collector configs"},
		"opened 8 days ago":      {func(k string) string { return keyItem(k, false, false, at(8*24*time.Hour), 0) }, true, "last opened an envelope at 2026-11-15T12:00:00Z, more than 7 days ago"},
		"retired long ago":       {func(k string) string { return keyItem(k, false, true, at(30*24*time.Hour), 0) }, true, "more than 7 days ago"},
		"no record":              {func(string) string { return keyItem("0011223344556677", false, false, "null", 0) }, true, "the server has no record of it"},
		"held, never opened":     {func(k string) string { return keyItem(k, false, false, "null", 0) }, true, "never opened an envelope with it"},
		"just under seven days":  {func(k string) string { return keyItem(k, false, false, at(RetireUnusedFor-time.Second), 0) }, false, "pages still seal for it"},
		"exactly seven days ago": {func(k string) string { return keyItem(k, false, false, at(RetireUnusedFor), 0) }, true, "more than 7 days ago"},
	} {
		t.Run(name, func(t *testing.T) {
			withKeyPool(t)
			dir := t.TempDir()
			old := rotate(t, dir)
			newest := rotate(t, dir)
			f.On("GET", "/admin/v1/keys", okData(`{"items":[`+keyItem(newest, false, false, "null", 0)+`,`+tc.item(old)+`]}`))
			n := len(f.Requests())
			code, out, errOut := runKeys("retire", old, "--dir", dir)
			_, statErr := os.Stat(filepath.Join(dir, old+".pem"))
			if tc.removed {
				if code != 0 || !strings.Contains(out, tc.want) || !strings.Contains(out, "removed key "+old) || statErr == nil {
					t.Errorf("exit %d, stdout %q, stderr %q, file %v", code, out, errOut, statErr)
				}
			} else if code != 1 || !strings.Contains(errOut, tc.want) || !strings.Contains(errOut, "refusing to retire "+old) || statErr != nil {
				t.Errorf("exit %d, stdout %q, stderr %q, file %v", code, out, errOut, statErr)
			}
			reqs := f.Requests()[n:]
			if len(reqs) != 1 || reqs[0].Method != "GET" || reqs[0].Path != "/admin/v1/keys" || reqs[0].Auth != "Bearer "+os.Getenv("SIGNALGATE_ADMIN_TOKEN") {
				t.Errorf("requests %+v", reqs)
			}
		})
	}

	// Under compose (SIGNALGATE_CLI_COMMAND set for the keys service) the
	// refusal names the admin keys command of the cli service.
	t.Run("hint under compose", func(t *testing.T) {
		t.Setenv("SIGNALGATE_CLI_COMMAND", "docker compose run --rm cli")
		withKeyPool(t)
		dir := t.TempDir()
		old := rotate(t, dir)
		newest := rotate(t, dir)
		f.On("GET", "/admin/v1/keys", okData(`{"items":[`+keyItem(newest, false, false, "null", 0)+`,`+keyItem(old, false, false, at(time.Hour), 3)+`]}`))
		code, out, errOut := runKeys("retire", old, "--dir", dir)
		if code != 1 || !strings.Contains(errOut, "wait until it has been unused for 7 days (docker compose run --rm cli keys shows its use)") ||
			strings.Contains(errOut, "signalgate admin") {
			t.Errorf("exit %d, stdout %q, stderr %q", code, out, errOut)
		}
	})

	withKeyPool(t)
	dir := t.TempDir()
	old := rotate(t, dir)
	rotate(t, dir)
	refusedWith := func(t *testing.T, want string, args ...string) {
		t.Helper()
		code, _, errOut := runKeys(append([]string{"retire", old, "--dir", dir}, args...)...)
		if _, err := os.Stat(filepath.Join(dir, old+".pem")); code != 1 || !strings.Contains(errOut, want) || !strings.Contains(errOut, "pass --force") || err != nil {
			t.Errorf("exit %d, stderr %q, file %v", code, errOut, err)
		}
	}
	t.Run("server down", func(t *testing.T) { refusedWith(t, "127.0.0.1:1", "--admin-url", "http://127.0.0.1:1") })
	t.Run("server error", func(t *testing.T) {
		f.On("GET", "/admin/v1/keys", apiErr(http.StatusInternalServerError, "INTERNAL_ERROR", "internal error (see the server log for this request id)"))
		refusedWith(t, "500 INTERNAL_ERROR")
	})
	t.Run("no token", func(t *testing.T) {
		t.Setenv("SIGNALGATE_ADMIN_TOKEN", "")
		refusedWith(t, "set SIGNALGATE_ADMIN_TOKEN")
	})
	t.Run("bad token", func(t *testing.T) {
		t.Setenv("SIGNALGATE_ADMIN_TOKEN", "sga_short")
		refusedWith(t, "not a usable admin token")
	})
	t.Run("bad token file", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "admin_token")
		os.WriteFile(file, []byte("sga_short\n"), 0o600)
		t.Setenv("SIGNALGATE_ADMIN_TOKEN", "")
		t.Setenv("SIGNALGATE_ADMIN_TOKEN_FILE", file)
		refusedWith(t, "SIGNALGATE_ADMIN_TOKEN_FILE ("+file+") is not a usable admin token")
	})
	// A 2xx whose data is no keyring (no items list, or a null one) is not
	// an answer the guard relies on: refused, the file kept. The document
	// requires items, so these answers are marked undocumented.
	for name, data := range map[string]string{"empty object": `{}`, "null data": `null`, "null items": `{"items":null}`} {
		t.Run(name, func(t *testing.T) {
			a := okData(data)
			a.Undocumented = true
			f.On("GET", "/admin/v1/keys", a)
			refusedWith(t, "cannot read the server's keyring: the answer has no items list")
		})
	}
	t.Run("bad url", func(t *testing.T) { refusedWith(t, "scheme must be http or https", "--admin-url", "server:8081") })
	t.Run("force", func(t *testing.T) {
		n := len(f.Requests())
		code, out, errOut := runKeys("retire", old, "--dir", dir, "--force", "--admin-url", "http://127.0.0.1:1")
		if _, err := os.Stat(filepath.Join(dir, old+".pem")); code != 0 || !strings.HasPrefix(out, "removed key "+old) || !strings.Contains(errOut, "--force: not asking the server") || err == nil {
			t.Errorf("exit %d, stdout %q, stderr %q", code, out, errOut)
		}
		if len(f.Requests()) != n {
			t.Error("--force still asked the server")
		}
	})
	t.Run("force never removes the newest", func(t *testing.T) {
		withKeyPool(t)
		d := t.TempDir()
		rotate(t, d)
		newest := rotate(t, d)
		if code, _, errOut := runKeys("retire", newest, "--dir", d, "--force"); code != 1 || !strings.Contains(errOut, "newest key") {
			t.Errorf("exit %d, stderr %q", code, errOut)
		}
	})
}

// TestKeys_DirFromTheEnvironment: without --dir the directory is
// SIGNALGATE_RSA_KEYS_DIR, and with neither it is a usage error.
func TestKeys_DirFromTheEnvironment(t *testing.T) {
	withKeyPool(t)
	dir := t.TempDir()
	t.Setenv("SIGNALGATE_RSA_KEYS_DIR", dir)
	kid := rotateNoDir(t)
	if _, err := os.Stat(filepath.Join(dir, kid+".pem")); err != nil {
		t.Errorf("the key went elsewhere: %v", err)
	}
	t.Setenv("SIGNALGATE_RSA_KEYS_DIR", "")
	if code, _, errOut := runKeys("list"); code != 2 || !strings.Contains(errOut, "set SIGNALGATE_RSA_KEYS_DIR or pass --dir") {
		t.Errorf("no directory: exit %d, stderr %q", code, errOut)
	}
}

func rotateNoDir(t *testing.T) string {
	t.Helper()
	code, out, errOut := runKeys("rotate")
	m := addedKID.FindStringSubmatch(out)
	if code != 0 || m == nil {
		t.Fatalf("keys rotate: exit %d, stderr %q", code, errOut)
	}
	return m[1]
}

// TestKeys_ListReportsWhatTheServerRefuses: list shows a bad file and the
// test-only key with their status and exits 1, saying the server would
// refuse the directory; an empty directory exits 1 too.
func TestKeys_ListReportsWhatTheServerRefuses(t *testing.T) {
	withKeyPool(t)
	dir := t.TempDir()
	if code, _, errOut := runKeys("list", "--dir", dir); code != 1 || !strings.Contains(errOut, "holds no RSA key") {
		t.Errorf("empty: exit %d, stderr %q", code, errOut)
	}
	real := rotate(t, dir)
	data, err := os.ReadFile(envelopetest.KeyFile())
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, envelope.TestOnlyKID+".pem"), data, 0o400)
	code, out, errOut := runKeys("list", "--dir", dir)
	if code != 1 || !strings.Contains(errOut, "test-only key") {
		t.Errorf("with the test key: exit %d, stderr %q", code, errOut)
	}
	if !regexp.MustCompile(`(?m)^`+envelope.TestOnlyKID+`\s.*test-only key, refused by the server`).MatchString(out) ||
		!regexp.MustCompile(`(?m)^`+real+`\s.*newest`).MatchString(out) {
		t.Errorf("list:\n%s", out)
	}
	// The test-only key is never the newest, so it can always be retired.
	os.Chtimes(filepath.Join(dir, envelope.TestOnlyKID+".pem"), time.Now().Add(time.Hour), time.Now().Add(time.Hour))
	if code, _, errOut := runKeys("retire", "--dir", dir, envelope.TestOnlyKID); code != 0 {
		t.Errorf("retire the test-only key: exit %d, stderr %q", code, errOut)
	}
	os.WriteFile(filepath.Join(dir, "backup.pem"), []byte("not a key"), 0o600)
	code, out, errOut = runKeys("list", "--dir", dir)
	if code != 1 || !regexp.MustCompile(`(?m)^-\s.*not a key: not a PEM file\s+backup\.pem$`).MatchString(out) || !strings.Contains(errOut, "would refuse") {
		t.Errorf("with a bad file: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if code, _, _ := runKeys("list", "--dir", filepath.Join(dir, "absent")); code != 1 {
		t.Errorf("a missing directory: exit %d", code)
	}
}

// TestKeys_UsageErrors: exit 2 with the usage on stderr and nothing on
// stdout; --help prints the usage on stdout.
func TestKeys_UsageErrors(t *testing.T) {
	dir := t.TempDir()
	for name, args := range map[string][]string{
		"no subcommand":       {},
		"unknown subcommand":  {"remove", "--dir", dir},
		"list with arguments": {"list", "--dir", dir, "x"},
		"rotate with a kid":   {"rotate", "--dir", dir, "0011223344556677"},
		"retire without kid":  {"retire", "--dir", dir},
		"retire two kids":     {"retire", "--dir", dir, "0011223344556677", "8899aabbccddeeff"},
		"retire a bad kid":    {"retire", "--dir", dir, "0011223344556677.pem"},
		"retire upper case":   {"retire", "--dir", dir, "00112233445566FF"},
		"unknown flag":        {"list", "--dir", dir, "--verbose"},
		"force with list":     {"list", "--dir", dir, "--force"},
		"admin-url on rotate": {"rotate", "--dir", dir, "--admin-url", "http://127.0.0.1:8081"},
	} {
		code, out, errOut := runKeys(args...)
		if code != 2 || out != "" || !strings.Contains(errOut, "usage: signalgate keys") {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", name, code, out, errOut)
		}
	}
	for _, args := range [][]string{{"--help"}, {"list", "--help"}} {
		if code, out, _ := runKeys(args...); code != 0 || out != KeysUsage {
			t.Errorf("%v: exit %d", args, code)
		}
	}
}

// TestKeys_RotateFailures: a failing key source or an unwritable directory
// is exit 1 and writes no key.
func TestKeys_RotateFailures(t *testing.T) {
	prev := generateKey
	generateKey = func() (*rsa.PrivateKey, error) { return nil, errors.New("no entropy") }
	dir := t.TempDir()
	code, _, errOut := runKeys("rotate", "--dir", dir)
	generateKey = prev
	if code != 1 || !strings.Contains(errOut, "no entropy") {
		t.Errorf("a failing source: exit %d, stderr %q", code, errOut)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("a failed rotate left %d files", len(entries))
	}
	withKeyPool(t)
	file := filepath.Join(t.TempDir(), "a-file")
	os.WriteFile(file, nil, 0o600)
	if code, _, _ := runKeys("rotate", "--dir", filepath.Join(file, "keys")); code != 1 {
		t.Errorf("an unwritable directory: exit %d", code)
	}
}
