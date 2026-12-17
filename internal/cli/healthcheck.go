package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/SignalGate/signalgate/internal/adminclient"
	"github.com/SignalGate/signalgate/internal/cli/redact"
	"github.com/SignalGate/signalgate/internal/config"
)

// HealthcheckUsage is the help text of `signalgate healthcheck`.
const HealthcheckUsage = `usage: signalgate healthcheck [server | worker] [--url URL] [--timeout D]

The probe of a container healthcheck (the image has no shell tools):
  server  GET /readyz of the data listener: healthy while it answers 200
          (ok or degraded). The URL is --url, else the listener of
          SIGNALGATE_ADDR on this host, else http://127.0.0.1:8080.
  worker  GET /healthz of the worker's ops listener: healthy while it
          answers 200 (the reconcile loop is alive). The URL is --url, else
          the listener of OPS_ADDR on this host, else http://127.0.0.1:9090.
The default is server, and the timeout 5s. Exit 0 when healthy, 1 when not
or when the probe fails, 2 for a usage error.
`

// defaultHealthTimeout bounds a healthcheck probe (the server's /readyz
// answers within 2s).
const defaultHealthTimeout = 5 * time.Second

// Default probe targets when no address is configured.
const (
	defaultServerProbe = "http://127.0.0.1:8080"
	defaultWorkerProbe = "http://127.0.0.1:9090"
)

// Healthcheck runs `signalgate healthcheck <args>`.
func Healthcheck(args []string, stdout, stderr io.Writer) int {
	role := "server"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		role, args = args[0], args[1:]
	}
	usage := func(format string, a ...any) int {
		return printUsage(stderr, "signalgate healthcheck", HealthcheckUsage, format, a...)
	}
	if role != "server" && role != "worker" {
		return usage("unknown role %q (server or worker)", role)
	}
	fs := flag.NewFlagSet("signalgate healthcheck", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	target := fs.String("url", "", "the listener to probe")
	timeout := fs.Duration("timeout", defaultHealthTimeout, "probe timeout")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, HealthcheckUsage)
			return 0
		}
		return usage("%v", redact.FlagError(err))
	}
	if fs.NArg() != 0 {
		return usage("unexpected arguments %q", fs.Args())
	}
	if *timeout <= 0 {
		return usage("--timeout must be positive")
	}
	raw := *target
	if raw == "" {
		cfg := config.LoadCLI()
		var err error
		if role == "server" {
			raw, err = probeURL("SIGNALGATE_ADDR", cfg.Addr, defaultServerProbe)
		} else {
			raw, err = probeURL("OPS_ADDR", cfg.OpsAddr, defaultWorkerProbe)
		}
		if err != nil {
			return usage("%v", err)
		}
	}
	base, err := adminclient.ParseBaseURL("the probe URL", raw)
	if err != nil {
		return usage("%v", err)
	}
	path := "/readyz"
	if role == "worker" {
		path = "/healthz"
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base.String()+path, nil)
	if err != nil {
		return usage("%v", adminclient.ErrorWithoutURL(err))
	}
	req.Header.Set("User-Agent", adminclient.UserAgent)
	resp, err := adminclient.NewHTTPClient(*timeout).Do(req)
	if err != nil {
		fmt.Fprintf(stderr, "signalgate healthcheck: %s %s: %v\n", role, adminclient.Display(base)+path, adminclient.ErrorWithoutURL(err))
		return 1
	}
	defer func() { _ = resp.Body.Close() }()
	raw2, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	var body struct {
		Status string `json:"status"`
		Reason string `json:"reason"`
	}
	_ = json.Unmarshal(raw2, &body)
	if resp.StatusCode != http.StatusOK {
		detail := body.Status
		if body.Reason != "" {
			detail += ": " + body.Reason
		}
		if detail == "" {
			detail = "no status in the answer"
		}
		fmt.Fprintf(stderr, "signalgate healthcheck: %s %s: %d (%s)\n", role, adminclient.Display(base)+path, resp.StatusCode, detail)
		return 1
	}
	state := body.Status
	if state == "" {
		state = "ok"
	}
	fmt.Fprintf(stdout, "%s %s\n", role, state)
	return 0
}

// probeURL is the URL to probe a listener of this host at: the listen
// address with a wildcard or empty host replaced by the loopback address
// of its family, or fallback when the variable is unset.
func probeURL(name, addr, fallback string) (string, error) {
	if addr == "" {
		return fallback, nil
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return "", fmt.Errorf("%s %s is not host:port; pass --url", name, redact.Quote(addr))
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	return "http://" + net.JoinHostPort(host, port), nil
}
