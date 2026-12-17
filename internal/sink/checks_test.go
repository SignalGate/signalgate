package sink

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/SignalGate/signalgate/internal/core/fields"
)

// waitCheck polls ReadCheck until the row is there (the sink writes in
// batches).
func waitCheck(t *testing.T, r *CheckReader, tenant string, id uuid.UUID, from, to time.Time) *StoredCheck {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		got, err := r.ReadCheck(t.Context(), tenant, id, from, to)
		if err == nil {
			return got
		}
		if !errors.Is(err, ErrCheckNotFound) || time.Now().After(deadline) {
			t.Fatalf("ReadCheck: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestCheckReader_ReadsTheRowBack: a check the sink stored reads back
// through the reader as the event the engine saw: every field-table field
// renders as it did at check time (Event.FieldValue), the request fields,
// custom and the server-set columns are the sent ones, and the timestamp is
// the stored instant. The read is bounded by time and scoped by tenant: a
// window that misses the row, another tenant and another check id are
// ErrCheckNotFound.
func TestCheckReader_ReadsTheRowBack(t *testing.T) {
	ch := requireClickHouse(t)
	ctx := t.Context()
	db := freshDatabase(t, ch)
	s := newTestSink(t, ctx, ch, db)
	defer closeSink(t, s)
	r, err := NewCheckReader(ctx, testConfig(ch, db))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()

	id, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	sent := fullEvent("chk-acme")
	sent.HardwareConcurrency = ptr(8) // within its column, so it reads back as sent
	sent.CheckID = id
	sent.Verdict = "block"
	sent.Rules = []string{uuid.NewString(), uuid.NewString()}
	sent.ProcessingTimeUS = 812
	s.SendCheck(sent)
	other := fullEvent("chk-globex")
	other.CheckID = id
	s.SendCheck(other)

	at, err := time.Parse("2006-01-02T15:04:05.000Z", sent.Timestamp)
	if err != nil {
		t.Fatal(err)
	}
	from, to := at.Add(-10*time.Minute), at.Add(10*time.Minute)
	got := waitCheck(t, r, "chk-acme", id, from, to)
	if !got.At.Equal(at) {
		t.Errorf("At = %v, want %v", got.At, at)
	}
	ev := got.Event
	if ev.IP != sent.IP || ev.Method != sent.Method || ev.TenantID != sent.TenantID || ev.UserID != sent.UserID ||
		ev.Verdict != "block" || ev.ProcessingTimeUS != 812 || ev.CheckID != id || ev.EnvelopeError != sent.EnvelopeError {
		t.Errorf("event %+v", ev)
	}
	if len(ev.Rules) != 2 || ev.Rules[0] != sent.Rules[0] || ev.Rules[1] != sent.Rules[1] {
		t.Errorf("rules %v, want %v", ev.Rules, sent.Rules)
	}
	if ev.Custom["campaign"] != "spring" || ev.Custom["step"] != float64(2) {
		t.Errorf("custom %v", ev.Custom)
	}
	if ev.Timestamp != at.Format(time.RFC3339Nano) {
		t.Errorf("timestamp %q", ev.Timestamp)
	}
	for _, name := range append(fields.Names(), fields.RequestFields()...) {
		want, wantOK := sent.FieldValue(name)
		have, haveOK := ev.FieldValue(name)
		if want != have || wantOK != haveOK {
			t.Errorf("%s: read back %q (%v), sent %q (%v)", name, have, haveOK, want, wantOK)
		}
	}

	for name, read := range map[string]func() error{
		"a window before the row": func() error {
			_, err := r.ReadCheck(ctx, "chk-acme", id, from.Add(-time.Hour), at.Add(-time.Millisecond))
			return err
		},
		"a window after the row": func() error {
			_, err := r.ReadCheck(ctx, "chk-acme", id, at.Add(time.Millisecond), to.Add(time.Hour))
			return err
		},
		"another tenant": func() error {
			_, err := r.ReadCheck(ctx, "chk-nobody", id, from, to)
			return err
		},
		"another check id": func() error {
			_, err := r.ReadCheck(ctx, "chk-acme", uuid.Must(uuid.NewV7()), from, to)
			return err
		},
	} {
		if err := read(); !errors.Is(err, ErrCheckNotFound) {
			t.Errorf("%s: %v, want ErrCheckNotFound", name, err)
		}
	}
	// Both bounds are inclusive, to the millisecond.
	if _, err := r.ReadCheck(ctx, "chk-acme", id, at, at); err != nil {
		t.Errorf("a window of the row's instant: %v", err)
	}
	g := waitCheck(t, r, "chk-globex", id, from, to)
	if g.Event.TenantID != "chk-globex" {
		t.Errorf("globex's row %+v", g.Event)
	}
}

// TestCheckReader_Failures: a reader on an unreachable server fails at
// once; a read on a closed reader is an error, not ErrCheckNotFound.
func TestCheckReader_Failures(t *testing.T) {
	ch := requireClickHouse(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if _, err := NewCheckReader(ctx, ClickHouseConfig{Host: "127.0.0.1", Port: "1", Database: "signalgate", User: "u"}); err == nil {
		t.Error("NewCheckReader on a closed port: no error")
	}
	db := freshDatabase(t, ch)
	r, err := NewCheckReader(ctx, testConfig(ch, db))
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Close()
	if _, err := r.ReadCheck(ctx, "t", uuid.Must(uuid.NewV7()), time.Now(), time.Now()); err == nil || errors.Is(err, ErrCheckNotFound) {
		t.Errorf("a closed reader: %v", err)
	}
}
