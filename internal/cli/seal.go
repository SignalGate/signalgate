package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/SignalGate/signalgate/internal/cli/redact"
	"github.com/SignalGate/signalgate/internal/envelope"
)

// SealUsage is the help text of `signalgate seal`.
const SealUsage = `usage: signalgate seal --config sgc1_... [--fp JSON | --fp-file PATH] [--raw] [--ts MS] [--nonce NONCE]

Prints one sgo1 envelope on stdout, sealed offline with the public key of a
collector config, the way the browser collector seals one:
  --config   the tenant's collector config (sgc1_...); it holds only a public key
  --fp       the fingerprint: a JSON object of field-table names (default {})
  --fp-file  read the fingerprint from a file, or from stdin with -
  --raw      write the inner JSON raw instead of gzip-compressed
  --ts       the inner timestamp in Unix milliseconds (default now)
  --nonce    the inner nonce (default a fresh 16-character one)

A server holding the config's key opens it once, for the config's tenant,
within the replay windows. A value of the wrong type is refused here; names
the server would drop are reported on stderr.
`

// sealFlags are the flags `seal` and `send` share.
type sealFlags struct {
	config, fp, fpFile, nonce *string
	raw                       *bool
	ts                        *int64
}

func addSealFlags(fs *flag.FlagSet) *sealFlags {
	return &sealFlags{
		config: fs.String("config", "", "collector config (sgc1_...)"),
		fp:     fs.String("fp", "", "fingerprint JSON object"),
		fpFile: fs.String("fp-file", "", "fingerprint file, - for stdin"),
		raw:    fs.Bool("raw", false, "raw body instead of gzip"),
		ts:     fs.Int64("ts", 0, "inner ts, Unix milliseconds"),
		nonce:  fs.String("nonce", "", "inner nonce"),
	}
}

// errReadStdin wraps a failed read of the fingerprint from stdin: exit 1,
// not a usage error.
type errReadStdin struct{ err error }

func (e *errReadStdin) Error() string { return "read stdin: " + e.err.Error() }

// seal checks the flags and the fingerprint and seals one envelope. A
// mistake in the flags or the fingerprint is a *usageError; a failing
// stdin an *errReadStdin; a failing seal any other error. Names the server
// would drop are reported on stderr after prefix.
func (f *sealFlags) seal(stdin io.Reader, stderr io.Writer, prefix string) (string, error) {
	if *f.config == "" {
		return "", usagef("--config is required")
	}
	sealer, err := envelope.NewSealer(*f.config)
	if err != nil {
		return "", usagef("--config: %v", redact.Quoted(err))
	}
	if *f.fp != "" && *f.fpFile != "" {
		return "", usagef("--fp and --fp-file exclude each other")
	}
	fpJSON := []byte(`{}`)
	switch {
	case *f.fp != "":
		fpJSON = []byte(*f.fp)
	case *f.fpFile == "-":
		if fpJSON, err = io.ReadAll(io.LimitReader(stdin, envelope.MaxInnerLength+1)); err != nil {
			return "", &errReadStdin{err: err}
		}
	case *f.fpFile != "":
		if fpJSON, err = os.ReadFile(*f.fpFile); err != nil {
			return "", usagef("--fp-file: %v", redact.Error(err))
		}
	}
	if len(fpJSON) > envelope.MaxInnerLength {
		return "", usagef("the fingerprint is longer than %d bytes", envelope.MaxInnerLength)
	}
	_, dropped, err := envelope.DecodeFields(fpJSON)
	if err != nil {
		return "", usagef("the fingerprint: %v", redact.Quoted(err))
	}
	if *f.ts < 0 {
		return "", usagef("--ts must be Unix milliseconds >= 0")
	}
	if *f.nonce != "" && !envelope.NoncePattern.MatchString(*f.nonce) {
		return "", usagef("--nonce must match %s", envelope.NoncePattern)
	}
	if n := dropped[envelope.DropUnknown]; n > 0 {
		fmt.Fprintf(stderr, "%s: the server drops %d fingerprint name(s) that are not in the field table\n", prefix, n)
	}
	if n := dropped[envelope.DropServerSet]; n > 0 {
		fmt.Fprintf(stderr, "%s: the server drops %d fingerprint name(s) that only the request or the server sets\n", prefix, n)
	}
	return sealer.Seal(fpJSON, envelope.SealOptions{Raw: *f.raw, TS: *f.ts, Nonce: *f.nonce})
}

// Seal runs `signalgate seal <args>`: 0 when an envelope was printed, 2 for
// a usage error (flags, config, fingerprint), 1 when sealing or writing
// fails.
func Seal(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("signalgate seal", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	sf := addSealFlags(fs)
	usage := func(format string, a ...any) int {
		return printUsage(stderr, "signalgate seal", SealUsage, format, a...)
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, SealUsage)
			return 0
		}
		return usage("%v", redact.FlagError(err))
	}
	if fs.NArg() != 0 {
		return usage("unexpected arguments %q", fs.Args())
	}
	env, err := sf.seal(stdin, stderr, "signalgate seal")
	var ue *usageError
	switch {
	case errors.As(err, &ue):
		return usage("%v", err)
	case err != nil:
		fmt.Fprintf(stderr, "signalgate seal: %v\n", err)
		return 1
	}
	if _, err := fmt.Fprintln(stdout, env); err != nil {
		fmt.Fprintf(stderr, "signalgate seal: write: %v\n", err)
		return 1
	}
	return 0
}
