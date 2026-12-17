package dataplane

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/SignalGate/signalgate/collector/browser"
	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/core/fields"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/core/tenant"
	"github.com/SignalGate/signalgate/internal/engine"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/envelope/envelopetest"
	"github.com/SignalGate/signalgate/internal/model"
	"github.com/SignalGate/signalgate/internal/server/middleware"
	"github.com/SignalGate/signalgate/internal/sink"
	"github.com/SignalGate/signalgate/internal/storage"
)

// The /v1/check benchmarks record the server time of one verdict (make
// bench; no benchmark is a gate): the route as serve mounts it (request
// id, access log, recovery, the API-key middleware over an in-memory
// lookup), a real open of an sgo1 envelope of the full fingerprint with
// the RSA-2048 test-only key, the engine over one partition of 10, 1,000
// or 10,000 mined-shape rules (the event matches none: an allow), the
// check_id, and the row handed to the no-op sink. Left out: the network,
// the Postgres key lookup, the Valkey nonce claim (the guard has no Valkey
// and fails open) and the ClickHouse insert (asynchronous in serve).

// benchFingerprint is an fp with a value for every field of the field
// table (internal/envelope's benchmark uses the same shape).
func benchFingerprint() map[string]any {
	fp := map[string]any{}
	for _, f := range fields.All() {
		switch f.Type {
		case fields.TypeString:
			if strings.HasSuffix(f.Name, "_hash") {
				fp[f.Name] = "0123456789abcdef"
			} else {
				fp[f.Name] = "Example value of " + f.Name
			}
		case fields.TypeInt:
			fp[f.Name] = 8
		case fields.TypeFloat:
			fp[f.Name] = 1.5
		case fields.TypeBool:
			fp[f.Name] = true
		case fields.TypeStringArray:
			fp[f.Name] = []string{"en-US", "en"}
		}
	}
	return fp
}

// benchRules are n rules of the mined shape: one to three equal
// predicates on gpu_renderer, timezone and screen_width, each rule on its
// own values.
func benchRules(n int) []rule.Rule {
	exp := time.Now().Add(24 * time.Hour)
	out := make([]rule.Rule, n)
	for i := range out {
		preds := map[string]rule.Predicate{"gpu_renderer": {Operator: rule.OpEqual, Value: fmt.Sprintf("Renderer %d", i)}}
		if i%2 == 0 {
			preds["timezone"] = rule.Predicate{Operator: rule.OpEqual, Value: fmt.Sprintf("Zone/%d", i)}
		}
		if i%3 == 0 {
			preds["screen_width"] = rule.Predicate{Operator: rule.OpEqual, Value: strconv.Itoa(1000 + i)}
		}
		out[i] = rule.Rule{ID: "r" + strconv.Itoa(i), TenantID: "bench", Method: "signup", Predicates: preds,
			Action: rule.ActionBlock, Priority: 20, Enabled: true, ExpirationTime: &exp}
	}
	return out
}

// benchCheck is a data plane mounted as serve mounts it, with the rules
// loaded, and the body of one /v1/check of tenant bench.
type benchCheck struct {
	r    *gin.Engine
	key  string
	body []byte
}

func newBenchCheck(b *testing.B, rules int) *benchCheck {
	b.Helper()
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	b.Cleanup(func() { slog.SetDefault(prev) })

	cid, err := tenant.NewCollectorID()
	if err != nil {
		b.Fatal(err)
	}
	key, err := credential.New(credential.APIKey)
	if err != nil {
		b.Fatal(err)
	}
	keys := &keyStore{byHash: map[string]*storage.KeyTenant{credential.Hash(key): {
		Key:    model.APIKey{ID: "key-bench", TenantID: "bench", Status: "active"},
		Tenant: model.Tenant{ID: "bench", CollectorID: cid, InvalidEnvelopeAction: rule.ActionDryRunBlock},
	}}}
	guard, err := envelope.NewReplayGuard(nil, harnessReplayConfig)
	if err != nil {
		b.Fatal(err)
	}
	eng := engine.NewEngine()
	eng.ReloadAll(map[string][]rule.Rule{rule.PartitionKey("bench", "signup"): benchRules(rules)})
	h := New(Deps{
		Opener:    envelope.NewOpener(envelopetest.Ring(b), guard),
		Evaluator: eng,
		Sink:      sink.Noop{},
		Collector: &browser.Bundle{},
		Readiness: &readinessStub{state: Ready},
	}, Config{Version: "0.1.0"})
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(middleware.RequestID(), middleware.AccessLog("data"), middleware.Recovery())
	h.Register(r, middleware.APIKeyAuth(keys))

	env, err := envelopetest.Sealer(b, cid).Seal(benchFingerprint(), envelope.SealOptions{})
	if err != nil {
		b.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{
		"user_id": "u1", "ip": "198.51.100.7", "method": "signup",
		"timestamp": time.Now().UTC().Format(time.RFC3339Nano), "envelope": env,
	})
	if err != nil {
		b.Fatal(err)
	}
	bc := &benchCheck{r: r, key: key, body: raw}
	rec := bc.serve()
	var resp struct {
		Data CheckData `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); rec.Code != http.StatusOK || err != nil ||
		resp.Data.Action != rule.ActionAllow || resp.Data.EnvelopeError != "" {
		b.Fatalf("the check must be an allow with an opened envelope: %d %s", rec.Code, rec.Body.String())
	}
	return bc
}

func (bc *benchCheck) serve() *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/v1/check", bytes.NewReader(bc.body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+bc.key)
	rec := httptest.NewRecorder()
	bc.r.ServeHTTP(rec, req)
	return rec
}

// BenchmarkCheck: one /v1/check through the handler, by the size of the
// tenant's rule partition.
func BenchmarkCheck(b *testing.B) {
	for _, n := range []int{10, 1000, 10000} {
		b.Run(fmt.Sprintf("rules=%d", n), func(b *testing.B) {
			bc := newBenchCheck(b, n)
			b.ReportAllocs()
			for b.Loop() {
				if rec := bc.serve(); rec.Code != http.StatusOK {
					b.Fatalf("status %d: %s", rec.Code, rec.Body.String())
				}
			}
		})
	}
}

// BenchmarkCheck_Parallel: /v1/check from GOMAXPROCS goroutines at once,
// with 1,000 rules: the RSA decryption on every core.
func BenchmarkCheck_Parallel(b *testing.B) {
	bc := newBenchCheck(b, 1000)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if rec := bc.serve(); rec.Code != http.StatusOK {
				b.Errorf("status %d", rec.Code)
				return
			}
		}
	})
}

// BenchmarkCheckID_Parallel: uuid.NewV7, the check_id of every verdict,
// from GOMAXPROCS goroutines at once (the package serialises it behind
// one lock to keep the ids of a millisecond ordered).
func BenchmarkCheckID_Parallel(b *testing.B) {
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := uuid.NewV7(); err != nil {
				b.Errorf("NewV7: %v", err)
				return
			}
		}
	})
}
