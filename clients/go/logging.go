package signalgate

import (
	"log/slog"
	"sync"
)

// The client logs through log/slog: the logger given to WithLogger, else
// slog.Default() at the time of each line (so a later slog.SetDefault is
// followed). It writes:
//   - INFO once, from New: the server it calls (scheme://host:port only);
//   - WARN once per distinct envelope_error code and once per distinct
//     unknown action a check answer carries;
//   - WARN for every log event the server refuses (a 3xx or 4xx) and every
//     event Log cannot encode, once for the first queue-full drop and once
//     for the first envelope replaced for its length;
//   - DEBUG for what an outage causes (a failed-open check, a retried or
//     exhausted log, a drop at close); the counters of Metrics count each
//     failed-open check and each drop.
//
// No line carries the API key, a request body or a URL other than the
// server's scheme://host:port.

// maxDistinct bounds the codes and actions remembered for the once-only
// warnings, so a server sending endless distinct values cannot grow the
// client's memory.
const maxDistinct = 32

// onceSet remembers up to maxDistinct values.
type onceSet struct {
	mu   sync.Mutex
	seen map[string]bool
}

// first reports whether v is new (and remembers it); a value past the bound
// is never new.
func (s *onceSet) first(v string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seen == nil {
		s.seen = make(map[string]bool)
	}
	if s.seen[v] || len(s.seen) >= maxDistinct {
		return false
	}
	s.seen[v] = true
	return true
}

// loggerFunc returns the logger for one line.
type loggerFunc func() *slog.Logger

func newLoggerFunc(l *slog.Logger) loggerFunc {
	if l != nil {
		return func() *slog.Logger { return l }
	}
	return slog.Default
}
