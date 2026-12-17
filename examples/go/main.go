// Command example shows SignalGate Open Source in a Go backend: a signup
// handler and a one-time-code (OTP) sender, each gated by Check before the
// action and recorded by Log after it, and the code check, which logs the
// step's success. Run it after the steps in ../README.md:
//
//	SIGNALGATE_OSS_URL=http://localhost:8080 SIGNALGATE_OSS_API_KEY=sgk_... go run .
package main

import (
	"context"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	signalgate "github.com/SignalGate/signalgate/clients/go"
)

func main() {
	client, err := signalgate.New(os.Getenv("SIGNALGATE_OSS_URL"), os.Getenv("SIGNALGATE_OSS_API_KEY"))
	if err != nil {
		log.Fatal(err) // a missing or malformed URL or API key
	}

	http.HandleFunc("POST /signup", gated(client, "signup", "email", createAccount))
	http.HandleFunc("POST /otp/send", gated(client, "otp_send", "phone", sendCode)) // the SMS you pay for
	http.HandleFunc("POST /otp/verify", func(w http.ResponseWriter, r *http.Request) {
		if !codeMatches(r.FormValue("phone"), r.FormValue("code")) {
			http.Error(w, "wrong code", http.StatusUnprocessableEntity)
			return
		}
		// The step succeeded: the event the flows' target_method names.
		client.Log(event(r, r.FormValue("phone"), "otp_verified", r.FormValue("sg_envelope")))
		w.WriteHeader(http.StatusNoContent)
	})

	// Serve until Ctrl-C (SIGINT) or a service manager's SIGTERM. Left to
	// their default action, both end the process at once and skip deferred
	// calls, as log.Fatal does, so the close is called here.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	srv := &http.Server{Addr: "127.0.0.1:3000"}
	served := make(chan error, 1)
	go func() { served <- srv.ListenAndServe() }()
	select {
	case err = <-served: // it could not listen
	case <-ctx.Done():
		stop()                                   // a second signal ends the process at once
		err = srv.Shutdown(context.Background()) // lets the requests in flight finish
	}
	client.Close(5 * time.Second) // delivers the queued log events
	if err != nil {
		log.Fatal(err)
	}
}

// gated checks a request before its action runs and logs the step after it.
func gated(client *signalgate.Client, method, userField string, action func(*http.Request) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := r.FormValue(userField)
		verdict, err := client.CheckContext(r.Context(), event(r, user, method, r.FormValue("sg_envelope")))
		if err != nil { // an error: a bad API key, base URL or event; never an allow
			http.Error(w, "unavailable", http.StatusInternalServerError)
			return
		}
		// Keep the check's id in your logs: explain reads the check back by it.
		log.Printf("%s check %s: %s", method, verdict.CheckID, verdict.Action)
		if verdict.IsBlock() {
			http.Error(w, "refused", http.StatusForbidden)
			return
		}
		if err := action(r); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		// After the action, with a second envelope: each one is single-use.
		client.Log(event(r, user, method, r.FormValue("sg_envelope_done")))
		w.WriteHeader(http.StatusAccepted)
	}
}

// event is the request's event. The browser's envelope is passed through
// unparsed; "" (the collector could not run) is sent without one.
func event(r *http.Request, user, method, envelope string) signalgate.Event {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr) // behind a proxy: take it from your trusted-proxy setting
	return signalgate.Event{UserID: user, IP: ip, Method: method, Envelope: envelope}
}

// Your application's own steps.
func createAccount(r *http.Request) error { return nil }
func sendCode(r *http.Request) error      { return nil }
func codeMatches(phone, code string) bool { return code != "" }
