package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/SignalGate/signalgate/internal/adminclient"
	"github.com/SignalGate/signalgate/internal/cli/redact"
	"github.com/SignalGate/signalgate/internal/config"
	"github.com/SignalGate/signalgate/internal/core/credential"
)

// SendUsage is the help text of `signalgate send`.
const SendUsage = `usage: signalgate send --config sgc1_... [--api-key-file PATH | --api-key sgk_...] --method M
                       [--user-id U] [--ip IP] [--custom JSON] [--log] [--url URL] [--timeout D]
                       [--fp JSON | --fp-file PATH] [--raw] [--ts MS] [--nonce NONCE]

Seals an sgo1 envelope like signalgate seal and sends it to the data plane
the way your backend would: POST /v1/check (or /v1/log with --log) with the
API key as the bearer, the request fields and the envelope. Prints the
verdict (check) or that the event was accepted (log).
  --url           the data listener (default: SIGNALGATE_URL, else
                  http://127.0.0.1:8080)
  --api-key-file  a file holding the tenant's sgk_ API key (prefer it to
                  --api-key, which other users of the host can see);
                  without either flag the key is SIGNALGATE_API_KEY_FILE's
                  file, else SIGNALGATE_API_KEY
  --method        the request's method, such as login
  --user-id       the request's user id (default send-test)
  --ip            the request's IP address (default 192.0.2.1)
  --custom        the request's custom JSON object
  --log           POST /v1/log instead of /v1/check
  --timeout       the request's timeout (default 10s)
The other flags are signalgate seal's. The API key is checked offline
(format and checksum) before anything is sent.
`

// Defaults of `signalgate send`.
const (
	defaultSendUser    = "send-test"
	defaultSendIP      = "192.0.2.1"
	defaultSendTimeout = 10 * time.Second
)

// sendNow is the request timestamp of `signalgate send` (a test seam).
var sendNow = time.Now

// Send runs `signalgate send <args>`: 0 when the data plane accepted the
// request (whatever the verdict), 1 when it refused it or could not be
// reached, 2 for a usage error (flags, the config, the fingerprint, the
// API key).
func Send(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("signalgate send", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	sf := addSealFlags(fs)
	target := fs.String("url", "", "data listener URL")
	keyFlag := fs.String("api-key", "", "sgk_ API key")
	keyFile := fs.String("api-key-file", "", "file holding the API key")
	method := fs.String("method", "", "request method")
	user := fs.String("user-id", defaultSendUser, "request user id")
	ip := fs.String("ip", defaultSendIP, "request IP")
	custom := fs.String("custom", "", "request custom object")
	toLog := fs.Bool("log", false, "POST /v1/log")
	timeout := fs.Duration("timeout", defaultSendTimeout, "request timeout")
	usage := func(format string, a ...any) int {
		return printUsage(stderr, "signalgate send", SendUsage, format, a...)
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, SendUsage)
			return 0
		}
		return usage("%v", redact.FlagError(err))
	}
	if fs.NArg() != 0 {
		return usage("unexpected arguments %q", fs.Args())
	}
	if *method == "" {
		return usage("--method is required")
	}
	if *timeout <= 0 {
		return usage("--timeout must be positive")
	}
	apiKey, err := sendAPIKey(*keyFlag, *keyFile)
	if err != nil {
		return usage("%v", err)
	}
	raw := *target
	if raw == "" {
		raw = config.LoadCLI().URL
	}
	base, err := adminclient.ParseBaseURL("the data-plane URL", raw)
	if err != nil {
		return usage("%v (--url or %s)", err, config.EnvURL)
	}
	body := map[string]any{"user_id": *user, "ip": *ip, "method": *method}
	if *custom != "" {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal([]byte(*custom), &obj); err != nil || obj == nil {
			return usage("--custom must be a JSON object")
		}
		body["custom"] = json.RawMessage(*custom)
	}
	env, err := sf.seal(stdin, stderr, "signalgate send")
	var ue *usageError
	switch {
	case errors.As(err, &ue):
		return usage("%v", err)
	case err != nil:
		fmt.Fprintf(stderr, "signalgate send: %v\n", err)
		return 1
	}
	body["envelope"] = env
	body["timestamp"] = sendNow().UTC().Format(time.RFC3339Nano)

	path := "/v1/check"
	if *toLog {
		path = "/v1/log"
	}
	c := adminclient.New(base, apiKey, *timeout) // the same client, with the API key as the bearer
	status, data, err := c.Call(context.Background(), "POST", path, nil, body)
	if err != nil {
		fmt.Fprintf(stderr, "signalgate send: %v\n", err)
		return 1
	}
	if *toLog {
		fmt.Fprintf(stdout, "accepted (%d): the event goes to the events table\n", status)
		return 0
	}
	if err := writeJSON(stdout, data); err != nil {
		fmt.Fprintf(stderr, "signalgate send: %v\n", err)
		return 1
	}
	return 0
}

// sendAPIKey reads the API key of `send` and checks it offline: --api-key-file
// (read as config.SecretFileValue reads a _FILE variable's file) or
// --api-key (one of them), else SIGNALGATE_API_KEY or
// SIGNALGATE_API_KEY_FILE (config.LoadAPIKey). A refusal names where the
// value came from. No error holds the value.
func sendAPIKey(inline, file string) (string, error) {
	var key, from string
	switch {
	case inline != "" && file != "":
		return "", errors.New("--api-key and --api-key-file exclude each other")
	case inline != "":
		key, from = inline, "--api-key"
	case file != "":
		data, err := os.ReadFile(file)
		if err != nil {
			return "", fmt.Errorf("--api-key-file: %w", redact.Error(err))
		}
		from = "--api-key-file (" + redact.Plain(file) + ")"
		// As the _FILE variables are read: no UTF-8 byte-order mark, no
		// trailing line break, and a UTF-16 file refused with its cause.
		if key, err = config.SecretFileValue(from, data); err != nil {
			return "", err
		}
	default:
		var err error
		if key, from, err = config.LoadAPIKey(); err != nil {
			return "", err
		}
		if key == "" {
			return "", fmt.Errorf("give the tenant's API key with --api-key-file, or set %s (or %s)", config.EnvAPIKeyFile, config.EnvAPIKey)
		}
	}
	if err := credential.Check(credential.APIKey, key); err != nil {
		return "", fmt.Errorf("%s is not a usable API key: %v", from, err)
	}
	return key, nil
}
