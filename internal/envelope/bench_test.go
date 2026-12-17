package envelope_test

import (
	"context"
	"testing"
	"time"

	"github.com/SignalGate/signalgate/internal/core/fields"
	"github.com/SignalGate/signalgate/internal/core/tenant"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/envelope/envelopetest"
)

// benchFingerprint is an fp with a value for every field of the field
// table, the size of a full collector run: text for the strings (16 hex
// characters for the hashes), small numbers inside every column's range,
// true for the booleans and two languages.
func benchFingerprint() map[string]any {
	fp := map[string]any{}
	for _, f := range fields.All() {
		switch f.Type {
		case fields.TypeString:
			if len(f.Name) > 5 && f.Name[len(f.Name)-5:] == "_hash" {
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

// BenchmarkOpen: one Opener.Open of a fresh sgo1 envelope of the full
// fingerprint, gzip and raw bodies: RSA-OAEP-SHA256 unwrap with the
// RSA-2048 test-only key, AES-256-GCM, the inflate for gzip, and the
// strict inner parse with the field-table checks. The replay guard has no
// Valkey (its age checks run, its nonce claim fails open), so the number
// leaves out the claim's round trip to Valkey.
func BenchmarkOpen(b *testing.B) {
	cid, err := tenant.NewCollectorID()
	if err != nil {
		b.Fatal(err)
	}
	guard, err := envelope.NewReplayGuard(nil, envelope.ReplayConfig{MaxAge: 5 * time.Minute, ClockSkew: 30 * time.Second})
	if err != nil {
		b.Fatal(err)
	}
	opener := envelope.NewOpener(envelopetest.Ring(b), guard)
	t := envelope.Tenant{ID: "bench", CollectorID: cid}
	for _, body := range []struct {
		name string
		raw  bool
	}{{"gzip", false}, {"raw", true}} {
		b.Run("body="+body.name, func(b *testing.B) {
			env, err := envelopetest.Sealer(b, cid).Seal(benchFingerprint(), envelope.SealOptions{Raw: body.raw})
			if err != nil {
				b.Fatal(err)
			}
			op, err := opener.Open(context.Background(), env, t)
			if err != nil {
				b.Fatalf("the envelope does not open: %v", err)
			}
			if op.Gzip == body.raw {
				b.Fatalf("gzip %v, want %v", op.Gzip, !body.raw)
			}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := opener.Open(context.Background(), env, t); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(len(env)), "envelope_bytes")
		})
	}
}
