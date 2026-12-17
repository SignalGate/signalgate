package cli

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/SignalGate/signalgate/internal/core/tenant"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/envelope/envelopetest"
)

func runSeal(stdin io.Reader, args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = Seal(args, stdin, &out, &errOut)
	return code, out.String(), errOut.String()
}

// sealFixture is a collector config of the test-only key and an opener for
// it.
type sealFixture struct {
	config string
	cid    string
	opener *envelope.Opener
}

func newSealFixture(t *testing.T) sealFixture {
	t.Helper()
	cid, err := tenant.NewCollectorID()
	if err != nil {
		t.Fatal(err)
	}
	g, err := envelope.NewReplayGuard(nil, envelope.ReplayConfig{MaxAge: 5 * time.Minute, ClockSkew: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return sealFixture{config: envelopetest.Config(t, cid).String(), cid: cid, opener: envelope.NewOpener(envelopetest.Ring(t), g)}
}

func (f sealFixture) open(t *testing.T, out string) *envelope.Opened {
	t.Helper()
	if !strings.HasSuffix(out, "\n") || strings.Count(out, "\n") != 1 {
		t.Fatalf("stdout %q is not one line", out)
	}
	op, err := f.opener.Open(context.Background(), strings.TrimSuffix(out, "\n"), envelope.Tenant{ID: "acme", CollectorID: f.cid})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return op
}

// TestSeal_PrintsAnEnvelopeTheServerOpens: the printed line is one sgo1
// envelope for the config's key and collector_id, with the fingerprint from
// --fp, --fp-file or stdin, gzip unless --raw, and the given ts and nonce.
func TestSeal_PrintsAnEnvelopeTheServerOpens(t *testing.T) {
	f := newSealFixture(t)
	code, out, errOut := runSeal(nil, "--config", f.config)
	if code != 0 || errOut != "" {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	if op := f.open(t, out); len(op.Fields) != 0 || !op.Gzip || op.KID.String() != envelope.TestOnlyKID {
		t.Errorf("default seal opened to %+v", op)
	}

	now := time.Now().UnixMilli()
	code, out, _ = runSeal(nil, "--config", f.config, "--fp", `{"gpu_vendor":"Example Vendor","languages":["en"]}`, "--raw", "--ts", strconv.FormatInt(now, 10), "--nonce", "aZ19bCde3fGhCli1")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	op := f.open(t, out)
	if op.Gzip || op.TS != now || op.Nonce != "aZ19bCde3fGhCli1" || op.Fields["gpu_vendor"] != "Example Vendor" {
		t.Errorf("opened %+v", op)
	}

	file := filepath.Join(t.TempDir(), "fp.json")
	os.WriteFile(file, []byte(`{"screen_width":1280}`), 0o600)
	if code, out, _ = runSeal(nil, "--config", f.config, "--fp-file", file); code != 0 || f.open(t, out).Fields["screen_width"] != int64(1280) {
		t.Errorf("--fp-file: exit %d", code)
	}
	if code, out, _ = runSeal(strings.NewReader(`{"screen_width":800}`), "--config", f.config, "--fp-file", "-"); code != 0 || f.open(t, out).Fields["screen_width"] != int64(800) {
		t.Errorf("--fp-file -: exit %d", code)
	}
}

// TestSeal_ReportsDroppedNames: names the server would drop are sealed as
// given and reported on stderr, by kind.
func TestSeal_ReportsDroppedNames(t *testing.T) {
	f := newSealFixture(t)
	code, out, errOut := runSeal(nil, "--config", f.config, "--fp", `{"screen_width":1,"verdict":"allow","ip":"198.51.100.1","nextgen":1}`)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	if !strings.Contains(errOut, "drops 1 fingerprint name(s) that are not in the field table") || !strings.Contains(errOut, "drops 2 fingerprint name(s) that only the request or the server sets") {
		t.Errorf("stderr %q", errOut)
	}
	if op := f.open(t, out); op.Dropped[envelope.DropServerSet] != 2 || op.Dropped[envelope.DropUnknown] != 1 {
		t.Errorf("the server dropped %v", op.Dropped)
	}
}

// TestSeal_UsageErrors: exit 2, the reason and the usage on stderr, nothing
// on stdout; --help prints the usage on stdout.
func TestSeal_UsageErrors(t *testing.T) {
	f := newSealFixture(t)
	for name, args := range map[string][]string{
		"no config":         {},
		"bad config":        {"--config", "sgc1_AAAA"},
		"unknown flag":      {"--config", f.config, "--gzip"},
		"extra argument":    {"--config", f.config, "x"},
		"both fp sources":   {"--config", f.config, "--fp", "{}", "--fp-file", "-"},
		"fp not an object":  {"--config", f.config, "--fp", "[1]"},
		"fp not JSON":       {"--config", f.config, "--fp", "{"},
		"fp wrong type":     {"--config", f.config, "--fp", `{"screen_width":"1920"}`},
		"fp file missing":   {"--config", f.config, "--fp-file", filepath.Join(t.TempDir(), "absent.json")},
		"negative ts":       {"--config", f.config, "--ts", "-5"},
		"bad nonce":         {"--config", f.config, "--nonce", "short"},
		"ts not a number":   {"--config", f.config, "--ts", "soon"},
		"fp over the bound": {"--config", f.config, "--fp", `{"gpu_vendor":"` + strings.Repeat("v", envelope.MaxInnerLength) + `"}`},
	} {
		code, out, errOut := runSeal(strings.NewReader("{}"), args...)
		if code != 2 || out != "" || !strings.Contains(errOut, "usage: signalgate seal") {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", name, code, out, errOut)
		}
		if strings.Contains(errOut, f.config) {
			t.Errorf("%s: stderr echoes the config", name)
		}
	}
	if code, out, _ := runSeal(nil, "--help"); code != 0 || out != SealUsage {
		t.Errorf("--help: exit %d", code)
	}
	if code, _, errOut := runSeal(iotest.ErrReader(io.ErrUnexpectedEOF), "--config", f.config, "--fp-file", "-"); code != 1 || !strings.Contains(errOut, "read stdin") {
		t.Errorf("a failing stdin: exit %d, stderr %q", code, errOut)
	}
}
