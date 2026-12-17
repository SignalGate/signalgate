package dataplane

import (
	"bytes"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/server/apitest"
)

// The rows of ARCHITECTURE 10.2 and 10.3, and the 415 row the server adds
// for a body not sent as JSON: one fixture file each.
var fixtureFiles = []string{
	"errors-400-validation-failed.v1.json",
	"errors-401-unauthorized.v1.json",
	"errors-404-api-version-unsupported.v1.json",
	"errors-413-payload-too-large.v1.json",
	"errors-415-unsupported-media-type.v1.json",
	"errors-422-timestamp-out-of-window.v1.json",
	"errors-500-internal-error.v1.json",
	"errors-200-envelope-public-codes.v1.json",
	"errors-200-invalid-payload.v1.json",
	"errors-200-request-rejected.v1.json",
	"integration-v0-path.v1.json",
	"integration-bearer-not-sgk.v1.json",
	"integration-envelope-not-sgo1.v1.json",
	"integration-kid-unknown.v1.json",
	"integration-cid-mismatch-or-missing.v1.json",
}

// TestFixtures_OnePerRow: testdata/contract/dataplane holds exactly one
// file per row of the two tables, each a dataplane-error v1 contract with
// cases and an example answer that the API document accepts.
func TestFixtures_OnePerRow(t *testing.T) {
	var got []string
	for _, f := range apitest.Fixtures(t) {
		got = append(got, f.File)
		if f.Contract != "dataplane-error" || f.Version != 1 || f.Row == "" || f.Description == "" || len(f.Cases) == 0 {
			t.Errorf("%s: contract %q v%d, row %q, %d cases", f.File, f.Contract, f.Version, f.Row, len(f.Cases))
		}
		if f.Table != "data-plane errors" && f.Table != "integration errors" {
			t.Errorf("%s: table %q", f.File, f.Table)
		}
		path, method := "/v1/check", http.MethodPost
		if strings.Contains(string(f.Example.Body), "API_VERSION_UNSUPPORTED") {
			path = "/v0/check"
		}
		req, _ := http.NewRequest(method, path, nil)
		if err := apitest.Check(req, f.ExampleRecorder()); err != nil {
			t.Errorf("%s: the example answer: %v", f.File, err)
		}
	}
	want := slices.Clone(fixtureFiles)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("fixture files:\n got  %v\n want %v", got, want)
	}
}

// TestFixtures_Handler runs every fixture case the handler harness runs
// (all but the nonce-reuse ones, which need Valkey and run against a real
// server in internal/app) through the data plane: the answer is the case's
// and the document's, and a verdict's row keeps the raw code (a /v1/log
// replay-guard refusal stores none).
func TestFixtures_Handler(t *testing.T) {
	ran := 0
	for _, f := range apitest.Fixtures(t) {
		for _, c := range f.Cases {
			if !c.RunsOnHarness(apitest.Handler) {
				continue
			}
			ran++
			t.Run(f.File+"/"+c.Name, func(t *testing.T) {
				hs := newHarness(t)
				acme := hs.tenants["acme"]
				// A rule that would block every fixture request whose
				// envelope failed (it has no gpu_renderer): it also tests a
				// fingerprint field, so an envelope verdict must not reach
				// it.
				hs.engine.Reload(rule.PartitionKey("acme", "signup"), []rule.Rule{{
					ID: "r-fixture-user", TenantID: "acme", Method: "signup", Action: rule.ActionBlock, Priority: 1, Enabled: true,
					Predicates: map[string]rule.Predicate{
						"user_id":      {Operator: rule.OpEqual, Value: "u_fixture"},
						"gpu_renderer": {Operator: rule.OpMissing},
					}}})
				p := c.Prepare(t, "", hs.sealers(acme), apitest.Keys{
					Valid: acme.key, Unknown: testKey("nobody"), LookupFailure: hs.keys.lookupFailure,
				}, time.Now())
				if p.Prime != nil {
					t.Fatal("a priming case on the handler harness")
				}
				rec := hs.serve(p.Req, true)
				body, _ := io.ReadAll(bytes.NewReader(rec.Body.Bytes()))
				if err := c.Expect(rec.Code, body, string(acme.invalidAction)); err != nil {
					t.Fatal(err)
				}
				if c.Response.Raw == "" {
					return
				}
				checks, events := hs.sink.rows()
				switch {
				case rec.Code == http.StatusOK:
					if len(checks) != 1 || checks[0].EnvelopeError != c.Response.Raw || len(checks[0].Rules) != 0 {
						t.Errorf("check rows %d, want one with %s and no rule", len(checks), c.Response.Raw)
					}
				case strings.HasPrefix(c.Response.Raw, "REPLAY_"):
					if len(events) != 0 {
						t.Errorf("a replay-guard refusal on /v1/log was stored")
					}
				default:
					if len(events) != 1 || events[0].EnvelopeError != c.Response.Raw {
						t.Errorf("event rows %d, want one with %s", len(events), c.Response.Raw)
					}
				}
			})
		}
	}
	if ran < 40 {
		t.Errorf("ran %d fixture cases, want every handler case", ran)
	}
}
