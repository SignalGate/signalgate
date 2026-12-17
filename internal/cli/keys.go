package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/SignalGate/signalgate/internal/adminclient"
	"github.com/SignalGate/signalgate/internal/cli/redact"
	"github.com/SignalGate/signalgate/internal/config"
	"github.com/SignalGate/signalgate/internal/core/collectorconfig"
	"github.com/SignalGate/signalgate/internal/envelope"
)

// KeysUsage is the help text of `signalgate keys`.
const KeysUsage = `usage: signalgate keys list | rotate | retire <kid> [--force] [--admin-url URL]   [--dir DIR]

Manages the RSA keyring directory, SIGNALGATE_RSA_KEYS_DIR (or --dir): one
<kid>.pem file per key (RSA-2048, PKCS#8), where kid is the first 8 bytes of
SHA-256 over the public key, in hex.
  list          print each key file with its kid, time and status; exits 1
                when the server would refuse the directory
  rotate        add a fresh key; it becomes the newest key, the one new
                collector configs name (the older keys keep opening envelopes)
  retire <kid>  remove a key; the newest key is never removed. It first asks
                the running server (GET /admin/v1/keys on --admin-url, else
                SIGNALGATE_ADMIN_URL, else http://127.0.0.1:8081, with
                SIGNALGATE_ADMIN_TOKEN or SIGNALGATE_ADMIN_TOKEN_FILE) and
                refuses a key that opened an envelope in the last 7 days, one
                the server still names in collector configs, and any key when
                it cannot ask; --force removes the key without asking

The server reads the directory at start and on SIGHUP: after rotate or
retire, reload it, for example with
  docker compose kill -s HUP server
`

// hupHint ends the output of rotate and retire.
const hupHint = "reload the server's keyring (it reads the directory on SIGHUP), for example:\n  docker compose kill -s HUP server\n"

// generateKey draws the key of `keys rotate` (a test seam).
var generateKey = envelope.GenerateKey

// Keys runs `signalgate keys <args>`: 0 on success, 2 for a usage error, 1
// when the command fails or refuses.
func Keys(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, KeysUsage)
		return 2
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "-h", "-help", "--help":
		fmt.Fprint(stdout, KeysUsage)
		return 0
	case "list", "rotate", "retire":
	default:
		fmt.Fprintf(stderr, "signalgate keys: unknown subcommand %s\n\n%s", redact.Quote(sub), KeysUsage)
		return 2
	}
	fs := flag.NewFlagSet("signalgate keys "+sub, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dirFlag := fs.String("dir", "", "keyring directory")
	force := fs.Bool("force", false, "retire without asking the server")
	adminURL := fs.String("admin-url", "", "the admin listener the retire guard asks")
	usage := func(format string, a ...any) int {
		return printUsage(stderr, "signalgate keys "+sub, KeysUsage, format, a...)
	}
	positional, err := parseInterspersed(fs, rest)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, KeysUsage)
			return 0
		}
		return usage("%v", err)
	}
	if sub != "retire" {
		set := false
		fs.Visit(func(f *flag.Flag) { set = set || f.Name == "force" || f.Name == "admin-url" })
		if set {
			return usage("--force and --admin-url are flags of retire")
		}
	}
	dir := *dirFlag
	if dir == "" {
		dir = config.LoadKeys().RSAKeysDir
	}
	if dir == "" {
		return usage("set %s or pass --dir", config.EnvRSAKeysDir)
	}
	// The messages below print the directory and the paths in it: a
	// sensitive one (a key or a URL given to --dir) prints as <redacted>.
	stdout, stderr = redact.Writer(stdout, dir), redact.Writer(stderr, dir)
	switch sub {
	case "list":
		if len(positional) != 0 {
			return usage("unexpected arguments %q", positional)
		}
		return keysList(dir, stdout, stderr)
	case "rotate":
		if len(positional) != 0 {
			return usage("unexpected arguments %q", positional)
		}
		return keysRotate(dir, stdout, stderr)
	default:
		if len(positional) != 1 {
			return usage("name exactly one kid to retire")
		}
		kid, err := collectorconfig.ParseKID(positional[0])
		if err != nil {
			return usage("%q is not a kid (16 lower-case hex characters)", positional[0])
		}
		return keysRetire(dir, kid, retireOptions{force: *force, adminURL: *adminURL}, stdout, stderr)
	}
}

// parseInterspersed parses flags that may come before or after the
// positional arguments (`keys retire <kid> --dir d`). A flag error is
// rewritten by redact.FlagError, so it holds no value of the command line.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, redact.FlagError(err)
		}
		args = fs.Args()
		if len(args) == 0 {
			return positional, nil
		}
		if args[0] == "--" {
			return append(positional, args[1:]...), nil
		}
		positional = append(positional, args[0])
		args = args[1:]
	}
}

// newestKey is the file name of the newest key of a scan, the one the
// server names in collector configs ("" when there is none). The test-only
// key never counts: the server refuses it, and retiring it is always
// allowed.
func newestKey(files []envelope.KeyFile) string {
	for _, f := range files { // ScanDir lists the valid keys first, newest first
		if f.Key != nil && !f.TestOnly() {
			return f.Name
		}
	}
	return ""
}

func keysList(dir string, stdout, stderr io.Writer) int {
	files, err := envelope.ScanDir(dir)
	if err != nil {
		fmt.Fprintf(stderr, "signalgate keys list: %v\n", err)
		return 1
	}
	newest := newestKey(files)
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "KID\tMODIFIED\tSTATUS\tFILE")
	for _, f := range files {
		kid, status := "-", ""
		switch {
		case f.Err != nil:
			status = "not a key: " + strings.TrimPrefix(f.Err.Error(), envelope.ErrBadKeyFile.Error()+" "+f.Name+": ")
		case f.TestOnly():
			kid, status = f.Key.KID.String(), "test-only key, refused by the server"
		case f.Name == newest:
			kid, status = f.Key.KID.String(), "newest"
		default:
			kid, status = f.Key.KID.String(), "-"
		}
		mod := "-"
		if !f.ModTime.IsZero() {
			mod = f.ModTime.UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", kid, mod, status, f.Name)
	}
	if err := tw.Flush(); err != nil {
		fmt.Fprintf(stderr, "signalgate keys list: write: %v\n", err)
		return 1
	}
	if _, err := envelope.LoadDir(dir); err != nil {
		fmt.Fprintf(stderr, "signalgate keys list: the server would refuse this keyring: %v\n", err)
		return 1
	}
	return 0
}

func keysRotate(dir string, stdout, stderr io.Writer) int {
	priv, err := generateKey()
	if err != nil {
		fmt.Fprintf(stderr, "signalgate keys rotate: draw a key: %v\n", err)
		return 1
	}
	k, err := envelope.WriteKeyFile(dir, priv)
	if err != nil {
		fmt.Fprintf(stderr, "signalgate keys rotate: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "added key %s (%s); it is now the newest key\n%s", k.KID, k.File, hupHint)
	return 0
}

// retireOptions are the retire guard's flags.
type retireOptions struct {
	force    bool
	adminURL string
}

func keysRetire(dir string, kid collectorconfig.KID, opts retireOptions, stdout, stderr io.Writer) int {
	files, err := envelope.ScanDir(dir)
	if err != nil {
		fmt.Fprintf(stderr, "signalgate keys retire: %v\n", err)
		return 1
	}
	name := envelope.KeyFileName(kid)
	var target *envelope.KeyFile
	for i := range files {
		if files[i].Name == name {
			target = &files[i]
		}
	}
	if target == nil {
		fmt.Fprintf(stderr, "signalgate keys retire: no key file %s in %s\n", name, dir)
		return 1
	}
	if newest := newestKey(files); newest != "" && newest == name {
		fmt.Fprintf(stderr, "signalgate keys retire: refusing to retire %s: it is the newest key, the one collector configs name (rotate first, then retire it once pages use the new config)\n", kid)
		return 1
	}
	switch {
	case target.TestOnly():
		// The server refuses the test-only key, so it never opens an
		// envelope with it: nothing to ask.
	case opts.force:
		fmt.Fprintf(stderr, "signalgate keys retire: --force: not asking the server whether key %s is still in use\n", kid)
	default:
		finding, err := retireGuard(kid.String(), opts.adminURL)
		if err != nil {
			fmt.Fprintf(stderr, "signalgate keys retire: refusing to retire %s: %v\n", kid, err)
			return 1
		}
		fmt.Fprintf(stdout, "key %s: %s\n", kid, finding)
	}
	if err := os.Remove(target.Path); err != nil {
		fmt.Fprintf(stderr, "signalgate keys retire: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "removed key %s (%s)\n%s", kid, target.Path, hupHint)
	return 0
}

// at is " at <URL>" for a message naming the server at base, or "" when
// adminclient.Display does not print it.
func at(base *url.URL) string {
	if s := adminclient.Display(base); s != "" {
		return " at " + s
	}
	return ""
}

// RetireUnusedFor is how long a key must have opened no envelope before
// `keys retire` removes it without --force.
const RetireUnusedFor = 7 * 24 * time.Hour

// retireTimeout bounds the retire guard's request.
const retireTimeout = 10 * time.Second

// retireNow is the retire guard's clock (a test seam).
var retireNow = time.Now

// keyUse is one key of GET /admin/v1/keys, as the retire guard reads it.
type keyUse struct {
	KID             string     `json:"kid"`
	Newest          bool       `json:"newest"`
	Retired         bool       `json:"retired"`
	LastOpenedAt    *time.Time `json:"last_opened_at"`
	OpenedSinceBoot uint64     `json:"opened_since_boot"`
}

// retireGuard asks the running server whether kid is still in use. It
// returns what it found when the key may go, and an error that says why
// not otherwise: the server names the kid in its collector configs (it has
// not reloaded the keyring since the rotate), the key opened an envelope in
// the last RetireUnusedFor (last_opened_at: the later of the use every
// server process flushed and the answering process's memory, so also for a
// kid that process no longer loads; or any use since its boot), or the
// server could not be asked (no admin token, a malformed one, no answer,
// an error answer, or a body that is no keyring: data without an items
// list).
func retireGuard(kid, adminURL string) (string, error) {
	hint := "; pass --force to retire it without asking the server"
	raw := adminURL
	if raw == "" {
		raw = config.LoadCLI().AdminURL
	}
	base, err := adminclient.ParseBaseURL("the admin URL", raw)
	if err != nil {
		return "", fmt.Errorf("cannot ask the server whether it is still in use: %v (--admin-url or %s)%s", err, config.EnvAdminURL, hint)
	}
	token, err := adminToken()
	if err != nil {
		return "", fmt.Errorf("cannot ask the server whether it is still in use: %v%s", err, hint)
	}
	c := adminclient.New(base, token, retireTimeout)
	ctx, cancel := context.WithTimeout(context.Background(), retireTimeout)
	defer cancel()
	_, data, err := c.Call(ctx, "GET", "/admin/v1/keys", nil, nil)
	if err != nil {
		return "", fmt.Errorf("cannot ask the server whether it is still in use: %v%s", err, hint)
	}
	// A keyring is an object with an items list: a 2xx whose data has no
	// items, or null ones, is not an answer the guard can rely on.
	var keys struct {
		Items *[]keyUse `json:"items"`
	}
	if err := json.Unmarshal(data, &keys); err != nil {
		return "", fmt.Errorf("cannot read the server's keyring: %v%s", err, hint)
	}
	if keys.Items == nil {
		return "", fmt.Errorf("cannot read the server's keyring: the answer has no items list%s", hint)
	}
	for _, k := range *keys.Items {
		if k.KID != kid {
			continue
		}
		if k.Newest {
			return "", fmt.Errorf("the server%s still names it in collector configs: reload its keyring (SIGHUP) after the rotate, re-copy the collector config into your apps, then retire", at(base))
		}
		if k.LastOpenedAt != nil {
			// Also for a kid this server no longer loads: last_opened_at
			// merges the use every server process flushed.
			ago := retireNow().Sub(*k.LastOpenedAt)
			if ago < RetireUnusedFor {
				return "", fmt.Errorf("it opened an envelope at %s (%s ago, %d since the server started): pages still seal for it; wait until it has been unused for 7 days (%s keys shows its use)%s",
					k.LastOpenedAt.UTC().Format(time.RFC3339), ago.Round(time.Second), k.OpenedSinceBoot, cliCommand(), hint)
			}
		}
		if k.OpenedSinceBoot > 0 && k.LastOpenedAt == nil {
			return "", fmt.Errorf("the server opened %d envelopes with it since it started%s", k.OpenedSinceBoot, hint)
		}
		switch {
		case k.LastOpenedAt != nil:
			return fmt.Sprintf("last opened an envelope at %s, more than 7 days ago", k.LastOpenedAt.UTC().Format(time.RFC3339)), nil
		case k.Retired:
			return "the server no longer loads it", nil
		default:
			return "the server holds it but never opened an envelope with it", nil
		}
	}
	return "the server has no record of it", nil
}
