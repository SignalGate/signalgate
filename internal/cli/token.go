// Package cli holds the operator subcommands of the signalgate binary that
// are not a long-running role: each command takes its arguments and the
// two output streams and returns the process exit status (0 success, 1
// failure, 2 usage error).
package cli

import (
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/SignalGate/signalgate/internal/cli/redact"
	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/fsperm"
)

// TokenUsage is the help text of `signalgate token`.
const TokenUsage = `usage: signalgate token new --admin | --api-key [--out FILE]

Prints a fresh, checksummed credential on stdout, offline:
  --admin     an sga_ admin token
  --api-key   an sgk_ API key
  --out FILE  write it to FILE instead, with a newline, and print nothing
              on stdout. FILE must be new and its directory must exist;
              only you can read it (mode 0400; on Windows, an access list
              for you, SYSTEM and Administrators). It works in every
              shell, where > may write another encoding: Windows
              PowerShell 5.1's writes UTF-16.

Without --out the value is printed once and stored nowhere; keep it in a
secret store.
`

// tokenRandom is the random source of `token new` (a test seam).
var tokenRandom io.Reader = rand.Reader

// Token runs `signalgate token <args>`. The only subcommand is
// `new --admin | --api-key [--out FILE]`, which prints one fresh credential
// of that kind followed by a newline, or writes it to a new file. Exactly
// one of the two kind flags is required.
func Token(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, TokenUsage)
		return 2
	}
	switch sub, rest := args[0], args[1:]; sub {
	case "new":
		return tokenNew(rest, stdout, stderr)
	case "-h", "-help", "--help":
		fmt.Fprint(stdout, TokenUsage)
		return 0
	default:
		fmt.Fprintf(stderr, "signalgate token: unknown subcommand %s\n\n%s", redact.Quote(sub), TokenUsage)
		return 2
	}
}

func tokenNew(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("signalgate token new", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	admin := fs.Bool("admin", false, "print an sga_ admin token")
	apiKey := fs.Bool("api-key", false, "print an sgk_ API key")
	out := fs.String("out", "", "write the credential to this new file instead of stdout")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, TokenUsage)
			return 0
		}
		fmt.Fprintf(stderr, "signalgate token new: %v\n\n%s", redact.FlagError(err), TokenUsage)
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "signalgate token new: unexpected arguments %s\n\n%s", redact.Quotes(fs.Args()), TokenUsage)
		return 2
	}
	// An empty --out is most often a variable that is not set (--out
	// "$SIGNALGATE_ADMIN_TOKEN_FILE"): refuse it rather than print the
	// credential on stdout, into a terminal or a provisioning log.
	outGiven := false
	fs.Visit(func(f *flag.Flag) { outGiven = outGiven || f.Name == "out" })
	if outGiven && *out == "" {
		fmt.Fprintf(stderr, "signalgate token new: --out is empty: give the path of the file to write\n\n%s", TokenUsage)
		return 2
	}
	var kind credential.Kind
	switch {
	case *admin && *apiKey:
		fmt.Fprintf(stderr, "signalgate token new: --admin and --api-key exclude each other\n\n%s", TokenUsage)
		return 2
	case *admin:
		kind = credential.AdminToken
	case *apiKey:
		kind = credential.APIKey
	default:
		fmt.Fprintf(stderr, "signalgate token new: choose --admin or --api-key\n\n%s", TokenUsage)
		return 2
	}
	// NewFrom never returns a value credential.Check refuses.
	value, err := credential.NewFrom(kind, tokenRandom)
	if err != nil {
		fmt.Fprintf(stderr, "signalgate token new: %v\n", err)
		return 1
	}
	if *out != "" {
		if err := writeNewSecret(*out, value+"\n"); err != nil {
			fmt.Fprintf(stderr, "signalgate token new: --out: %v\n", err)
			return 1
		}
		what := "an admin token"
		if kind == credential.APIKey {
			what = "an API key"
		}
		fmt.Fprintf(stderr, "wrote %s to %s\n", what, redact.Plain(*out))
		return 0
	}
	if _, err := fmt.Fprintln(stdout, value); err != nil {
		fmt.Fprintf(stderr, "signalgate token new: write: %v\n", err)
		return 1
	}
	return 0
}

// writeNewSecret writes data to path, a new file of mode 0400 that on
// Windows lets no broad group read it (fsperm.CreatePrivate, which creates
// it with its access list in place). It never replaces a file and never
// creates a directory, and it leaves nothing behind when it fails. Its
// errors print path through redact (a credential typed as the file name).
func writeNewSecret(path, data string) error {
	dir := filepath.Dir(path)
	if info, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("the directory %s does not exist: create it first (token new writes only the file)", redact.Plain(dir))
	} else if err != nil {
		return redact.Error(err)
	} else if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", redact.Plain(dir))
	}
	f, err := fsperm.CreatePrivate(path)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%s exists: token new never replaces a file", redact.Plain(path))
	}
	if err != nil {
		return redact.Error(err)
	}
	fail := func(err error) error {
		_ = f.Close()
		_ = os.Remove(path)
		return redact.Error(err)
	}
	if _, err := io.WriteString(f, data); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return redact.Error(err)
	}
	if err := os.Chmod(path, 0o400); err != nil {
		_ = os.Remove(path)
		return redact.Error(err)
	}
	return nil
}
