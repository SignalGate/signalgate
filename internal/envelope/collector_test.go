package envelope

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/SignalGate/signalgate/internal/core/collectorconfig"
	"github.com/SignalGate/signalgate/internal/core/fields"
)

// collectorVectorsPath holds envelopes sealed by the browser collector
// (collector/browser, createCollector().collect() in its vitest suite,
// rewritten by `npm run vectors` there), for the test-only key.
const collectorVectorsPath = repoRoot + "/testdata/contract/envelope/collector.v1.json"

// collectorVectorFile is the collector's envelope fixture.
type collectorVectorFile struct {
	Contract    string            `json:"contract"`
	Version     int               `json:"version"`
	Description string            `json:"description"`
	KID         string            `json:"kid"`
	CollectorID string            `json:"collector_id"`
	Config      string            `json:"config"`
	NowMS       int64             `json:"now_ms"`
	MaxAgeMS    int64             `json:"max_age_ms"`
	ClockSkewMS int64             `json:"clock_skew_ms"`
	Vectors     []collectorVector `json:"vectors"`
}

type collectorVector struct {
	Name     string          `json:"name"`
	Encoding string          `json:"encoding"`
	TS       int64           `json:"ts"`
	Nonce    string          `json:"nonce"`
	Inner    string          `json:"inner"`
	Fields   json.RawMessage `json:"fields"`
	Envelope string          `json:"envelope"`
}

func readCollectorVectors(t *testing.T) collectorVectorFile {
	t.Helper()
	raw, err := os.ReadFile(collectorVectorsPath)
	if err != nil {
		t.Fatalf("read %s: %v (write it with npm run vectors in collector/browser)", collectorVectorsPath, err)
	}
	var f collectorVectorFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		t.Fatalf("parse %s: %v", collectorVectorsPath, err)
	}
	return f
}

// TestCollectorVectors is the cross-language contract: every envelope the
// browser collector sealed opens with the test-only private key through
// the server's Opener, in both body encodings, to exactly the fields,
// timestamp, nonce and collector_id it was sealed with, and none of its
// fields is dropped or refused by the field-table allowlist.
func TestCollectorVectors(t *testing.T) {
	f := readCollectorVectors(t)
	if f.Contract != "sgo1-collector-envelope" || f.Version != 1 {
		t.Fatalf("contract %q version %d", f.Contract, f.Version)
	}
	if f.KID != TestOnlyKID {
		t.Fatalf("the collector envelopes are sealed for %s, TestOnlyKID is %s", f.KID, TestOnlyKID)
	}
	gv, _ := readVectors(t)
	if f.Config != gv.Config || f.CollectorID != gv.CollectorID || f.NowMS != gv.NowMS {
		t.Fatal("the collector fixture is not for the golden vectors' config, collector_id and clock; rewrite it with npm run vectors")
	}
	cfg, err := collectorconfig.Decode(f.Config)
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	if cfg.KID.String() != f.KID || cfg.CollectorID != f.CollectorID {
		t.Fatalf("config names kid %s cid %s", cfg.KID, cfg.CollectorID)
	}
	if len(f.Vectors) == 0 {
		t.Fatal("no collector vectors")
	}

	opener := vectorOpener(t, vectorFile{NowMS: f.NowMS, MaxAgeMS: f.MaxAgeMS, ClockSkewMS: f.ClockSkewMS})
	tenant := Tenant{ID: "collector", CollectorID: f.CollectorID}
	encodings := map[string]bool{}
	carried := map[string]bool{}
	for _, v := range f.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			op, err := opener.Open(context.Background(), v.Envelope, tenant)
			if err != nil {
				t.Fatalf("Open: %v (code %s)", err, CodeOf(err))
			}
			encodings[v.Encoding] = true
			if got := map[bool]string{true: "gzip", false: "raw"}[op.Gzip]; got != v.Encoding {
				t.Errorf("encoding %s, the collector sealed %s", got, v.Encoding)
			}
			if op.KID != cfg.KID || op.CID != f.CollectorID || op.TS != v.TS || op.Nonce != v.Nonce {
				t.Errorf("opened kid %s cid %s ts %d nonce %s, want %s %s %d %s",
					op.KID, op.CID, op.TS, op.Nonce, cfg.KID, f.CollectorID, v.TS, v.Nonce)
			}
			if len(op.Dropped) != 0 {
				t.Errorf("the opener dropped collector fields: %v", op.Dropped)
			}
			want, dropped, err := DecodeFields(v.Fields)
			if err != nil || len(dropped) != 0 {
				t.Fatalf("the fixture's fields do not pass the allowlist: %v %v", err, dropped)
			}
			if !reflect.DeepEqual(op.Fields, want) {
				t.Errorf("fields\n got %v\nwant %v", op.Fields, want)
			}
			for name := range op.Fields {
				carried[name] = true
			}
			// The fixture's inner text is the opened inner.
			in, err := decodeInner([]byte(v.Inner))
			if err != nil || in.CID != op.CID || in.TS != op.TS || in.Nonce != op.Nonce || !reflect.DeepEqual(in.Fields, op.Fields) {
				t.Errorf("the vector's inner text does not decode to the opened inner: %v", err)
			}
			// Each envelope is single-use, like any other.
			if _, err := opener.Open(context.Background(), v.Envelope, tenant); CodeOf(err) != CodeReplayNonceReused {
				t.Errorf("second Open = %v, want %s", err, CodeReplayNonceReused)
			}
		})
	}
	for _, enc := range []string{"gzip", "raw"} {
		if !encodings[enc] {
			t.Errorf("no collector vector has a %s body", enc)
		}
	}
	var missing []string
	for _, name := range fields.Names() {
		if !carried[name] {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("no collector vector carries the fields %v", missing)
	}
}

// TestCollectorVectors_OtherTenantAndClock: a collector envelope is bound
// to its collector_id and its timestamp like a Go-sealed one.
func TestCollectorVectors_OtherTenantAndClock(t *testing.T) {
	f := readCollectorVectors(t)
	v := f.Vectors[0]
	opener := vectorOpener(t, vectorFile{NowMS: f.NowMS, MaxAgeMS: f.MaxAgeMS, ClockSkewMS: f.ClockSkewMS})
	if _, err := opener.Open(context.Background(), v.Envelope, Tenant{ID: "other", CollectorID: cidOf(0x40)}); CodeOf(err) != CodeTenantMismatch {
		t.Errorf("another tenant: %v, want %s", err, CodeTenantMismatch)
	}
	late := vectorFile{NowMS: v.TS + f.MaxAgeMS + int64(time.Second/time.Millisecond), MaxAgeMS: f.MaxAgeMS, ClockSkewMS: f.ClockSkewMS}
	if _, err := vectorOpener(t, late).Open(context.Background(), v.Envelope, Tenant{ID: "collector", CollectorID: f.CollectorID}); CodeOf(err) != CodeReplayExpired {
		t.Errorf("past the max age: %v, want %s", err, CodeReplayExpired)
	}
}
