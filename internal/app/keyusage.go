package app

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/storage"
)

// keyUsageFlushInterval is how often serve writes the keys' last use to
// key_usage: each key at most once per interval, and once more at shutdown.
// A variable so a test can flush sooner.
var keyUsageFlushInterval = time.Minute

// keyUsageFlushTimeout bounds one flush.
const keyUsageFlushTimeout = 5 * time.Second

// keyUsageWriter is the key_usage table's write; *storage.KeyUsageStore
// implements it.
type keyUsageWriter interface {
	Record(ctx context.Context, usage []storage.KeyUsage) error
}

// keyUsageFlusher writes the envelope opener's in-memory key use (the last
// time each key opened an envelope) to key_usage, so it survives a restart
// and every server process's use reaches the admin key list and the retire
// guard. A flush writes only the keys whose time moved since the last
// successful flush; a failed flush is logged and retried at the next one.
// The count since boot stays in memory (the admin plane reads the opener).
type keyUsageFlusher struct {
	usage func() []envelope.KeyUsage
	store keyUsageWriter

	mu      sync.Mutex
	flushed map[envelope.KID]time.Time // the time last written per key
}

func newKeyUsageFlusher(usage func() []envelope.KeyUsage, store keyUsageWriter) *keyUsageFlusher {
	return &keyUsageFlusher{usage: usage, store: store, flushed: map[envelope.KID]time.Time{}}
}

// Flush writes every key whose last use is newer than the time last
// written for it; it returns the number of keys written.
func (f *keyUsageFlusher) Flush(ctx context.Context) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var rows []storage.KeyUsage
	var kids []envelope.KID
	for _, u := range f.usage() {
		if u.Opened == 0 || !u.LastOpened.After(f.flushed[u.KID]) {
			continue
		}
		rows = append(rows, storage.KeyUsage{KID: u.KID.String(), LastOpenedAt: u.LastOpened})
		kids = append(kids, u.KID)
	}
	if len(rows) == 0 {
		return 0, nil
	}
	if err := f.store.Record(ctx, rows); err != nil {
		return 0, err
	}
	for i, kid := range kids {
		f.flushed[kid] = rows[i].LastOpenedAt
	}
	return len(rows), nil
}

// Run flushes every interval until ctx ends. The final flush is the
// caller's (Close), after the HTTP servers have stopped.
func (f *keyUsageFlusher) Run(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			f.flushLogged(ctx, "periodic")
		}
	}
}

// Close is the shutdown flush: on a context of its own (the run context is
// already cancelled), bounded by keyUsageFlushTimeout.
func (f *keyUsageFlusher) Close(ctx context.Context) {
	flushCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), keyUsageFlushTimeout)
	defer cancel()
	f.flushLogged(flushCtx, "shutdown")
}

func (f *keyUsageFlusher) flushLogged(ctx context.Context, trigger string) {
	flushCtx, cancel := context.WithTimeout(ctx, keyUsageFlushTimeout)
	defer cancel()
	n, err := f.Flush(flushCtx)
	switch {
	case err != nil:
		slog.Warn("key usage flush failed; retried at the next flush",
			slog.String("trigger", trigger), slog.String("err", err.Error()))
	case n > 0:
		slog.Debug("key usage flushed", slog.String("trigger", trigger), slog.Int("keys", n))
	}
}
