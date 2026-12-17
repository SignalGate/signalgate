// Package signalgate is the Go client for a SignalGate Open Source server. It
// forwards the browser collector's envelope from your backend to the server
// you run, on the data plane's two calls: POST /v1/check and POST /v1/log.
//
// There are two calls, made at two points in your funnel. Check is synchronous
// and returns a verdict you can gate on, so you call it before the action you
// are protecting. Log is fire-and-forget telemetry, so you call it after the
// action completes. A typical flow uses both.
//
//	client, err := signalgate.New("http://localhost:8080", apiKey)
//	if err != nil {
//		return err
//	}
//	defer client.Close(5 * time.Second)
//
//	verdict, err := client.CheckContext(r.Context(), signalgate.Event{
//		UserID:   userID,
//		IP:       clientIP, // from your framework's trusted-proxy setting
//		Method:   "signup",
//		Envelope: envelope, // the "sgo1.…" string from the browser collector
//	})
//	if err != nil {
//		return err // the integration is broken: a bad key, base URL or event
//	}
//	if verdict.IsBlock() {
//		return errBlocked
//	}
//
// The base URL is required: the client has no default host and reads no
// SignalGate environment variable, so it only ever calls the server you name.
// It follows no redirect, so the API key never reaches another host, and it
// honours the standard HTTP_PROXY, HTTPS_PROXY and NO_PROXY variables.
//
// By default the client fails open: if a check times out, cannot reach the
// server, gets a 5xx or a malformed answer, Check returns an allow with
// FailedOpen set and a nil error, so an outage cannot block your traffic. See
// WithFailOpen to change it.
//
// The client performs no cryptography: the envelope is forwarded verbatim,
// unless it is longer than the server accepts (48 KiB as encoded), when a
// fixed oversized envelope is sent in its place, so the server still answers
// a verdict (see Event.Envelope). The module has no third-party dependencies.
package signalgate

import (
	"fmt"
	"runtime"
	"strings"
)

// Identifying constants for this client. Version is the release version of
// this module, the same for every component of a SignalGate Open Source
// release; the User-Agent embeds it.
const (
	SDKName    = "signalgate-oss-go"
	Version    = "0.1.0-rc.1" // set by make set-version
	APIVersion = "v1"
)

// BaseURLHint is added to every error for a 401, a 404 or a refused redirect:
// such an answer usually means base_url points at something other than a
// SignalGate Open Source server of this version.
const BaseURLHint = "is base_url your SignalGate Open Source server?"

// MaxAnswerBytes is the most of an answer body the client reads (64 KiB). A
// 2xx answer that is longer is malformed (Check fails open); a longer 5xx
// fails open (Check) or is retried (Log) like any 5xx; only a longer 3xx or
// 4xx answer gives a *ServerError with an empty Code.
const MaxAnswerBytes = 64 << 10

// maxEnvelopeBytes is the longest envelope sent as given (48 KiB, the
// server's bound), measured as this client's JSON encoder writes the
// string's content: escapes included, quotes excluded, in UTF-8 bytes.
const maxEnvelopeBytes = 48 << 10

// oversizedEnvelope is sent in place of a longer envelope: "sgo1." followed
// by "A"s, one byte over the bound. The server answers it as an envelope too
// long to open (ENVELOPE_TOO_LARGE, public INVALID_PAYLOAD): a verdict on
// /v1/check and a stored event on /v1/log, where the original could have
// made the body pass the server's 64 KiB cap and get a 413, so the event
// would escape both its verdict and its cohort.
var oversizedEnvelope = "sgo1." + strings.Repeat("A", maxEnvelopeBytes+1-len("sgo1."))

// UserAgent returns the User-Agent this client sends:
//
//	signalgate-oss-go/<version> (go/<go_version>; <os>)
//
// The API key is never embedded here.
func UserAgent() string {
	goVersion := strings.TrimPrefix(runtime.Version(), "go")
	return fmt.Sprintf("%s/%s (go/%s; %s)", SDKName, Version, goVersion, strings.ToLower(runtime.GOOS))
}
