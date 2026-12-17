//go:build t1

package signalgate_test

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	signalgate "github.com/SignalGate/signalgate/clients/go"
)

// The T1 runner of this client: every scenario of t1-scenarios.v1.json
// against a real signalgate serve. The repository's T1 harness (the Go test
// TestClients_T1, run by `make test-clients-t1`) boots the server, makes the
// scenarios' tenant, key and rule, resolves each scenario for this client
// (the server's base URL, the API keys, freshly sealed envelopes, the
// user_id t1-go-<scenario>) into a file, and runs this test with
// SIGNALGATE_T1_SCENARIOS naming it; afterwards it checks the rows the
// server stored. The expectations are read here, from the fixture in place.
//
// The build tag keeps the runner out of the default suite. Run without the
// harness's file it fails rather than skips.

// t1ScenariosVar names the file of resolved scenarios.
const t1ScenariosVar = "SIGNALGATE_T1_SCENARIOS"

// t1ResultsVar names the file this runner appends the name of each
// completed scenario to (one per line, once every check of the scenario
// passed); the harness requires every scenario of the fixture there, in its
// order, so a scenario skipped or left out fails the run.
const t1ResultsVar = "SIGNALGATE_T1_RESULTS"

// t1Resolved is the harness's file: for each scenario of the fixture, in
// its order, the client's base URL and API key and the event, every
// directive replaced by its value.
type t1Resolved struct {
	Contract  string `json:"contract"`
	Version   int    `json:"version"`
	Lang      string `json:"lang"`
	Scenarios []struct {
		Name    string          `json:"name"`
		BaseURL string          `json:"base_url"`
		APIKey  string          `json:"api_key"`
		Event   json.RawMessage `json:"event"`
	} `json:"scenarios"`
}

func TestT1_Scenarios(t *testing.T) {
	path := os.Getenv(t1ScenariosVar)
	if path == "" {
		t.Fatalf("%s is not set: this runner is started by the T1 harness (make test-clients-t1), which boots a real signalgate serve and resolves the scenarios for it", t1ScenariosVar)
	}
	results := os.Getenv(t1ResultsVar)
	if results == "" {
		t.Fatalf("%s is not set: the T1 harness names the file of completed scenarios", t1ResultsVar)
	}
	out, err := os.OpenFile(results, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("the results file: %v", err)
	}
	defer out.Close()
	f := loadT1(t)
	var r t1Resolved
	decodeStrict(t, path, &r)
	if r.Contract != "client-t1-resolved" || r.Version != 1 || r.Lang != "go" {
		t.Fatalf("%s: contract %q version %d for %q, want client-t1-resolved 1 for go", path, r.Contract, r.Version, r.Lang)
	}
	if len(r.Scenarios) != len(f.Scenarios) {
		t.Fatalf("%d resolved scenarios, the fixture has %d", len(r.Scenarios), len(f.Scenarios))
	}
	for i, sc := range f.Scenarios {
		in := r.Scenarios[i]
		if in.Name != sc.Name {
			t.Fatalf("resolved scenario %d is %q, the fixture's is %q", i, in.Name, sc.Name)
		}
		t.Run(sc.Name, func(t *testing.T) {
			runT1Scenario(t, sc, in.BaseURL, in.APIKey, in.Event)
			// Not reached after t.Skip or t.Fatal.
			if !t.Failed() {
				if _, err := fmt.Fprintln(out, sc.Name); err != nil {
					t.Fatalf("the results file: %v", err)
				}
			}
		})
	}
}

// runT1Scenario makes the scenario's calls on a fresh client, closes it with
// a 2 s deadline at once (so a log is delivered by Close's drain, not by a
// wait before it), and compares each outcome, the WARN lines and the two
// counters after Close, summed over the calls, with the fixture's
// expectation. A log expected sent must show no drop; the harness checks
// what the server stored.
func runT1Scenario(t *testing.T, sc t1Scenario, baseURL, apiKey string, event json.RawMessage) {
	ev := fixtureEvent(t, event, time.Now(), func(s string) string { return s })
	for _, s := range []string{ev.UserID, ev.Envelope} {
		if strings.HasPrefix(s, "$") || strings.Contains(s, "$lang") {
			t.Fatalf("the harness left the directive %q unresolved", s)
		}
	}
	if !strings.HasPrefix(ev.UserID, "t1-go-") {
		t.Fatalf("user_id %q is not this client's", ev.UserID)
	}
	logger, logs := newCapture()
	client, err := signalgate.New(baseURL, apiKey, signalgate.WithLogger(logger))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer client.Close(time.Second)

	calls := max(sc.Calls, 1)
	var errs []string
	first := -1
	for i := 0; i < calls; i++ {
		switch sc.Call {
		case "check":
			res, err := client.Check(ev)
			for _, e := range checkResultOutcome(sc.Expect, signalgate.BaseURLHint, res, err) {
				errs = append(errs, fmt.Sprintf("call %d: %s", i+1, e))
			}
		case "log":
			client.Log(ev)
		default:
			t.Fatalf("call %q", sc.Call)
		}
		if first < 0 {
			first = logs.count(slog.LevelWarn)
		}
	}
	m := client.Metrics()
	if err := client.Close(2 * time.Second); err != nil {
		t.Fatal(err)
	}
	if sc.Call == "log" {
		errs = append(errs, logOutcome(sc.Expect, int64(calls), m)...)
	} else {
		errs = append(errs, failedOpenOutcome(sc.Expect, int64(calls), m)...)
	}
	n := logs.count(slog.LevelWarn)
	if sc.Call == "log" {
		first = n
	}
	errs = append(errs, warnOutcome(sc.Expect.Warn, first, n)...)
	for _, e := range errs {
		t.Error(e)
	}
}
