# SignalGate Open Source — Go client

[![Go 1.22+](https://img.shields.io/badge/go-1.22+-blue.svg)](https://golang.org/dl/)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

Thin HTTP client for a SignalGate Open Source server. Embed it in your backend
to call the data plane of the server you run: `POST /v1/check` (a synchronous
verdict) and `POST /v1/log` (asynchronous telemetry). The client does **no
crypto**: the envelope is the opaque `sgo1.…` string the browser collector
(`collector/browser` in this repository, `@signalgate/oss-browser`) produces,
and the client forwards it verbatim.

The client calls only the base URL you pass to `New`. There is no default host,
the library reads no SignalGate environment variable, and it follows no
redirect, so the API key is never sent anywhere else.

The [integration guide](../../docs/integration.md) covers the two calls,
verdicts and fail-open, the browser collector and all six clients;
[troubleshooting](../../docs/troubleshooting.md) maps each error to its fix.

## Install

```bash
go get github.com/SignalGate/signalgate/clients/go
```

The module needs Go 1.22 or later and has no third-party dependencies. It
declares package `signalgate`. Its version is the SignalGate Open Source
release version (`signalgate.Version`); until the first release it is `0.0.0`,
so use it from a checkout of this repository (a `replace` directive pointing
at `clients/go`).

## Quickstart

`Check` and `Log` are **two calls at two points in your funnel**, not two ways
to send one event:

- **`Check` — before the action you are gating.** Synchronous; returns a
  verdict you act on. The server records the check.
- **`Log` — after the action completes.** Fire-and-forget telemetry; no
  verdict. These are the events the worker mines rules from.

```go
package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	signalgate "github.com/SignalGate/signalgate/clients/go"
)

var errBlocked = errors.New("blocked")

func main() {
	client, err := signalgate.New(
		os.Getenv("SIGNALGATE_OSS_URL"),     // e.g. http://localhost:8080
		os.Getenv("SIGNALGATE_OSS_API_KEY"), // an sgk_ key issued by your server
	)
	if err != nil {
		panic(err)
	}

	http.HandleFunc("/signup", func(w http.ResponseWriter, r *http.Request) {
		if err := signup(client, r); err != nil {
			http.Error(w, "signup refused", http.StatusForbidden)
		}
	})

	// Serve until Ctrl-C (SIGINT) or a service manager's SIGTERM. Left to
	// their default action, both end the process at once and skip deferred
	// calls, so the close is called here.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	srv := &http.Server{Addr: ":3000"}
	served := make(chan error, 1)
	go func() { served <- srv.ListenAndServe() }()
	select {
	case err = <-served: // it could not listen
	case <-ctx.Done():
		stop()                                   // a second signal ends the process at once
		err = srv.Shutdown(context.Background()) // lets the requests in flight finish
	}
	client.Close(5 * time.Second) // drains the log queue
	if err != nil {
		panic(err)
	}
}

func signup(client *signalgate.Client, r *http.Request) error {
	ev := signalgate.Event{
		UserID:   r.FormValue("email"),
		IP:       clientIP(r), // from your framework's trusted-proxy setting
		Method:   "signup",
		Envelope: r.FormValue("sg_envelope"), // the collector's sgo1 string; "" if it could not run
		Custom:   map[string]any{"plan": "free"},
	}

	// 1. Before the gated action: get a verdict and act on it.
	verdict, err := client.CheckContext(r.Context(), ev)
	if err != nil {
		// A *ServerError is a broken integration (a bad API key, a base URL
		// that is not your server, a bad event): surface it, do not treat it
		// as an allow.
		return err
	}
	if verdict.IsBlock() {
		return errBlocked
	}

	createTheAccount(r) // your protected action

	// 2. After the action completes: log it, with its own envelope. The
	// success event, signup_verified, is logged by the later step that
	// confirms the account.
	ev.Envelope = r.FormValue("sg_envelope_done")
	client.Log(ev)
	return nil
}
```

The example reads the server URL and API key from environment variables in
application code; the library itself never does. You can call `Log` on its own
for actions you are not gating.

> **One envelope per call.** The server's replay guard accepts an envelope
> once: a second check with the same envelope gets `envelope_error`
> `REQUEST_REJECTED`, and a second log is answered 202 but not stored. Give
> each call an envelope the collector made for it.

## The event

The rules every client shares are in the integration guide's
[The event](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#the-event) and, for the envelope's size,
[Passing the envelope through](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#passing-the-envelope-through).

| Field | Type | Rule |
|---|---|---|
| `UserID` | `string` | required |
| `IP` | `string` | required |
| `Method` | `string` | required |
| `Timestamp` | `time.Time` | optional; the zero time is now |
| `Envelope` | `string` | optional; empty is left out |
| `Custom` | `map[string]any` | optional; `nil` is left out, an empty map is sent as `{}` |

Integers in `Custom` keep every digit (`int64`, `uint64`, `json.Number`). An
empty `UserID`, `IP` or `Method`, text that is not UTF-8, or a `Custom` value
`encoding/json` cannot encode (a channel, a function, `NaN`) makes `Check`
return a `*ConfigError` without a request, and `Log` drop the event.

The client measures the envelope as the body carries it: the JSON string's
content as `encoding/json` writes it, escapes included (a NUL is six bytes,
and so is U+2028).

## The verdict

The rules every client shares are in the integration guide's
[Verdicts](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#verdicts).

```go
type CheckResult struct {
	CheckID          string // the server's UUIDv7 id of the check (for the admin plane's explain route)
	Action           Action // allow, dry_run_block or block
	EnvelopeError    string // the server's code for an envelope it could not use, else ""
	ProcessingTimeUS int64
	RequestID        string // the answer's X-Request-Id
	FailedOpen       bool   // the client made this allow up because the server gave no verdict
}
```

Only `block` blocks: use `verdict.IsBlock()`. The constants are
`signalgate.ActionAllow`, `ActionDryRunBlock` and `ActionBlock`.

## Fail-open and errors

The rules every client shares are in the integration guide's
[Errors and fail-open](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#errors-and-fail-open) and, for the check's one attempt,
[Shared behaviour](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#shared-behaviour).

`Check` makes one attempt within 3000 ms (or the context's deadline, if
earlier). With fail-open on (the default), an outage returns
`CheckResult{Action: ActionAllow, FailedOpen: true}` and a nil error.
`WithFailOpen(false)` returns the error instead.

```go
verdict, err := client.Check(ev)
var se *signalgate.ServerError
if errors.As(err, &se) {
	// se.StatusCode, se.Code, se.Message, se.RequestID, se.Details, se.Hint
	return fmt.Errorf("signalgate refused the check: %w", err)
}
```

A 401, a 404 and a refused redirect carry the hint
*"is base_url your SignalGate Open Source server?"*, appended to `Error()`.
`Details` lists the fields a 400 names (`[]Detail{{Field: "ip", Issue:
"invalid"}}`).

The errors are `ConfigError` (bad configuration, an event that cannot be sent,
or a closed client), `TimeoutError`, `NetworkError` and `ServerError`, all
satisfying `signalgate.Error`.

`CheckContext(ctx, ev)` stops when `ctx` ends: it returns at once with a
`*TimeoutError` (deadline) or `*NetworkError` (cancel) that wraps `ctx.Err()`,
never a failed-open allow, because the caller stopped waiting rather than the
server failing. `Check(ev)` is `CheckContext(context.Background(), ev)`.

## The log queue

The rules every client shares are in the integration guide's
[Shared behaviour](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#shared-behaviour), under `log` and `close`.

`Log` never blocks, never panics and never returns an error. One goroutine
delivers the queue.

After `Close(deadline)`, `Check` returns a `*ConfigError`.

## Configuration

`New(baseURL, apiKey, options...)`. `baseURL` must be an absolute `http` or
`https` URL with a host and without user info, query or fragment; a path
prefix is kept (for a server behind a reverse proxy at a sub-path) and trailing
slashes are stripped. A `baseURL` that holds an `@` anywhere is refused, since
a password whose `/`, `?` or `#` is not escaped ends the host early and would
leave the user name as the host; write an `@` of a path as `%40`. A host name
with a `:` outside the brackets of an IP address and a port above 65535 are
refused as well (`net/url` takes them, so `http://alice:s3cret:8080`, user
info without its `@host`, would otherwise be logged and looked up as the
host); the other clients refuse the same. `apiKey` must be non-empty visible
ASCII. No error message repeats the URL, any part of it (the scheme included)
or the key.

```go
client, err := signalgate.New(
	"http://localhost:8080",
	apiKey,
	signalgate.WithCheckTimeoutMS(3000),
	signalgate.WithLogTimeoutMS(1000),
	signalgate.WithLogQueueCapacity(10000),
	signalgate.WithLogMaxRetries(3),
	signalgate.WithLogRetryBaseMS(200),
	signalgate.WithFailOpen(true),
)
```

| Option | Default | Meaning |
|---|---|---|
| `WithCheckTimeoutMS` | `3000` | the deadline of one check, the answer's body included (at least 1) |
| `WithLogTimeoutMS` | `1000` | the deadline of each log attempt, the answer's body included (at least 1) |
| `WithLogQueueCapacity` | `10000` | the bounded log queue (at least 1) |
| `WithLogMaxRetries` | `3` | retries after the first attempt (so 4 attempts) |
| `WithLogRetryBaseMS` | `200` | the backoff base (200, 400, 800 ms) |
| `WithFailOpen` | `true` | on an outage `Check` returns an allow marked `FailedOpen` |
| `WithTransport` | real HTTP | inject a `Transport` (tests) |
| `WithLogger` | `slog.Default()` | the `*slog.Logger` the client writes to |

The client reads at most 64 KiB of an answer (`signalgate.MaxAnswerBytes`): a
longer 2xx is malformed and fails open, a longer 5xx fails open on `Check` and
is retried on `Log` like any 5xx, and a longer 4xx gives a `*ServerError`
with an empty code. A 3xx of any length is a `*ServerError` with the code
`REDIRECT_REFUSED`. It honours the standard `HTTP_PROXY`,
`HTTPS_PROXY` and `NO_PROXY` variables.

## Logging

The rules every client shares are in the integration guide's
[Shared behaviour](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#shared-behaviour), under Logging.

The client writes to `log/slog`: the logger given to `WithLogger`, else
`slog.Default()` at the time of each line. To silence the client, pass
`signalgate.WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil)))`.

## Metrics

The counters, with their labels and when each is counted, are in the
integration guide's [Shared behaviour](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#shared-behaviour), under Counters.

```go
m := client.Metrics()
m.Get("check_failed_open_total", nil)
m.Get("log_dropped_total", map[string]string{"reason": "queue_full"})
snapshot := m.Snapshot() // every counter, e.g. `log_dropped_total{reason="closed"}`
```

## User-Agent

The headers every client sends are in the integration guide's
[Shared behaviour](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#shared-behaviour), under Headers.
Every request carries `User-Agent: signalgate-oss-go/<version> (go/<go_version>; <os>)`.

## Tests

The Go client's row of CONTRIBUTING's [Build and test](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/CONTRIBUTING.md#build-and-test) says what to install and how to run its tests.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
