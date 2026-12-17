package obs

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"time"
)

// Liveness is a process's own health check for the ops /healthz: nil means
// healthy, an error says why not (its text is the answer's reason).
type Liveness func() error

// OpsHandler is the ops listener's handler for process p: GET /metrics
// renders p's metrics in the Prometheus text format and, when live is not
// nil, GET /healthz answers 200 {"status":"ok"} while live returns nil and
// 503 {"status":"unhealthy","reason":…} otherwise. HEAD is accepted where
// GET is; any other method is 405, any other path 404. Nothing here makes
// an outbound call or reads a request body.
func OpsHandler(p Process, live Liveness) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		if !readOnly(w, r) {
			return
		}
		w.Header().Set("Content-Type", ContentType)
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == http.MethodHead {
			return
		}
		if err := WriteText(w, p); err != nil {
			slog.Debug("ops /metrics write failed", slog.String("err", err.Error()))
		}
	})
	if live != nil {
		mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
			if !readOnly(w, r) {
				return
			}
			status, body := http.StatusOK, map[string]string{"status": "ok"}
			if err := live(); err != nil {
				status, body = http.StatusServiceUnavailable, map[string]string{"status": "unhealthy", "reason": err.Error()}
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(status)
			if r.Method != http.MethodHead {
				_ = json.NewEncoder(w).Encode(body)
			}
		})
	}
	return mux
}

// readOnly answers 405 to a method other than GET and HEAD.
func readOnly(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}
	w.Header().Set("Allow", "GET, HEAD")
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	return false
}

// HeartbeatLiveness is the worker's /healthz check: healthy while the
// heartbeat (the end of the last reconcile pass that loaded the flows) is
// younger than maxAge, by the clock now.
func HeartbeatLiveness(heartbeat func() time.Time, maxAge time.Duration, now func() time.Time) Liveness {
	return func() error {
		age := now().Sub(heartbeat())
		if age < maxAge {
			return nil
		}
		return &staleHeartbeat{age: age.Truncate(time.Second), max: maxAge}
	}
}

type staleHeartbeat struct{ age, max time.Duration }

func (e *staleHeartbeat) Error() string {
	return "the last reconcile pass that loaded the flows ended " + e.age.String() +
		" ago, more than " + e.max.String()
}
