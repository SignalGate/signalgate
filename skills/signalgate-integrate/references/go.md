# Go

The Go client of SignalGate Open Source, for Step 4 of
[SKILL.md](../SKILL.md), whose rules this sketch follows. The reference is
the client's
[README](https://github.com/SignalGate/signalgate/blob/main/clients/go/README.md).

## Install

The module is `github.com/SignalGate/signalgate/clients/go` and declares
package `signalgate`. It needs Go 1.22 or later and has no third-party
dependency.

Install it with `go get github.com/SignalGate/signalgate/clients/go`.

Only if the user wants a change that no release holds yet, use a
checkout of the repository instead, in the app's `go.mod`:

```
require github.com/SignalGate/signalgate/clients/go v0.0.0

replace github.com/SignalGate/signalgate/clients/go => ../signalgate/clients/go
```

## The gate

```go
import signalgate "github.com/SignalGate/signalgate/clients/go"

func main() {
	// One client per process.
	client, err := signalgate.New(os.Getenv("SIGNALGATE_OSS_URL"), os.Getenv("SIGNALGATE_OSS_API_KEY"))
	if err != nil {
		log.Fatal(err) // a missing or malformed URL or API key
	}
	http.HandleFunc("POST /signup", signup(client))
	// Serve; at shutdown, after srv.Shutdown: client.Close(5 * time.Second).
}

func signup(client *signalgate.Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ev := signalgate.Event{
			UserID:   r.FormValue("email"),
			IP:       clientIP(r), // from the trusted-proxy setting
			Method:   "signup",
			Envelope: r.FormValue("sg_envelope"),
		}
		verdict, err := client.CheckContext(r.Context(), ev)
		if err != nil { // a bad API key, base URL or event: never an allow
			http.Error(w, "unavailable", http.StatusInternalServerError)
			return
		}
		log.Printf("signup check %s: %s (failed open: %t)", verdict.CheckID, verdict.Action, verdict.FailedOpen)
		if verdict.IsBlock() {
			http.Error(w, "refused", http.StatusForbidden)
			return
		}
		createAccount(r)
		ev.Envelope = r.FormValue("sg_envelope_done")
		client.Log(ev)
		w.WriteHeader(http.StatusCreated)
	}
}
```

`signalgate.Event{UserID, IP, Method, Timestamp, Envelope, Custom}`: an
empty `Envelope` is left out. `CheckContext` returns a `CheckResult` with
`CheckID`, `Action`, `EnvelopeError`, `FailedOpen` and `IsBlock()`. With
fail-open on (the default) an outage returns an allow and a nil error; an
error is a `*signalgate.ServerError` (a 4xx or a refused redirect), a
`*signalgate.ConfigError`, or the request's context ending.

## The target

```go
client.Log(signalgate.Event{UserID: r.FormValue("phone"), IP: clientIP(r), Method: "otp_verified", Envelope: r.FormValue("sg_envelope")})
```

## Notes

- Without a proxy, the address is the connection's:
  `ip, _, _ := net.SplitHostPort(r.RemoteAddr)`. Behind one, take it from
  your trusted-proxy setting.
- SIGINT and SIGTERM end a process without running deferred calls, so catch
  them (`signal.NotifyContext`), stop the server with `srv.Shutdown`, then
  call `client.Close(5 * time.Second)`, which delivers the queued log events.
