package app

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/core/tenant"
	"github.com/SignalGate/signalgate/internal/envelope/envelopetest"
	"github.com/SignalGate/signalgate/internal/server/apitest"
)

// TestRunServe_DataPlaneFixtures runs every case of the data-plane contract
// fixtures (testdata/contract/dataplane) that the server harness runs
// against a real signalgate serve with Postgres and Valkey, the nonce-reuse
// cases included: each answer is the case's and the API document's.
func TestRunServe_DataPlaneFixtures(t *testing.T) {
	serveEnv(t, nil)
	served := launchServe(t)
	base := served.base
	key, _ := issueKey(t, served, "acme")
	cid := keyCID(t, key)
	other, err := tenant.NewCollectorID()
	if err != nil {
		t.Fatal(err)
	}
	unknown, err := credential.New(credential.APIKey)
	if err != nil {
		t.Fatal(err)
	}
	sealers := apitest.Sealers{
		Own:         envelopetest.DeploymentSealer(t, cid),
		OtherKey:    envelopetest.Sealer(t, cid), // the test-only key: not in this server's keyring
		OtherTenant: envelopetest.DeploymentSealer(t, other),
	}
	keys := apitest.Keys{Valid: key, Unknown: unknown}
	ran := 0
	for _, f := range apitest.Fixtures(t) {
		for _, c := range f.Cases {
			if !c.RunsOnHarness(apitest.Server) {
				continue
			}
			ran++
			t.Run(f.File+"/"+c.Name, func(t *testing.T) {
				p := c.Prepare(t, base, sealers, keys, time.Now())
				if p.Prime != nil {
					if status, raw := do(t, p.Prime); status != http.StatusOK && status != http.StatusAccepted {
						t.Fatalf("the first use of the envelope: %d %s", status, raw)
					}
				}
				resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(p.Req)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = resp.Body.Close() }()
				body, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatal(err)
				}
				if err := c.Expect(resp.StatusCode, body, "dry_run_block"); err != nil {
					t.Fatal(err)
				}
				rec := httptest.NewRecorder()
				for k, v := range resp.Header {
					rec.Header()[k] = v
				}
				rec.WriteHeader(resp.StatusCode)
				_, _ = rec.Write(body)
				apitest.Validate(t, p.Req, rec)
			})
		}
	}
	if ran < 40 {
		t.Errorf("ran %d fixture cases, want every server case", ran)
	}
}
