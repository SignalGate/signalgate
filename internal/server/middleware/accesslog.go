package middleware

import (
	"fmt"
	"log/slog"
	"net/http"
	"runtime/debug"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/SignalGate/signalgate/internal/core/tenant"
)

// AccessLogSampleEvery is the access log's 2xx sampling: one success line in
// this many is written (decision of ARCHITECTURE 7.5: every failure and a
// sample of the successes). It is not configurable in v0.1.
const AccessLogSampleEvery = 100

// Gin context keys of the access log.
const (
	logAttrsKey  = "sg_log_attrs"
	logAlwaysKey = "sg_log_always"
	errorCodeKey = "sg_error_code"
	// logInfoKey keeps a 5xx record at INFO: an answer no server fault
	// caused (the request was cancelled during the key lookup).
	logInfoKey = "sg_log_info"
)

// AddLogAttrs adds attributes to the request's access-log line: a refusal
// reason, a raw envelope code. Only codes, reasons and ids belong there:
// never a credential, a body, a fingerprint value, a user id or an IP.
func AddLogAttrs(c *gin.Context, attrs ...slog.Attr) {
	prev, _ := c.Get(logAttrsKey)
	list, _ := prev.([]slog.Attr)
	c.Set(logAttrsKey, append(list, attrs...))
}

// AddEnvelopeRefusal records that the request's envelope was missing or did
// not open: its access-log record carries the raw code (envelope_error) and
// its reason (envelope_reason), and is written whatever the answer's status.
// A refused envelope is a verdict (200 on /v1/check, 202 on /v1/log), and
// its raw code must reach the log on every refusal (ARCHITECTURE 3.15), so
// such a request is never one of the sampled successes and does not move
// the success counter. The record stays at INFO. code is an envelope code,
// never envelope content.
func AddEnvelopeRefusal(c *gin.Context, code, reason string) {
	AddLogAttrs(c, slog.String("envelope_error", code), slog.String("envelope_reason", reason))
	c.Set(logAlwaysKey, true)
}

// AccessLog writes one log record per request of the listener named
// listener ("data" or "admin"), after the request: every answer with a
// status of 400 or more, every request whose envelope was refused
// (AddEnvelopeRefusal), and one other success (below 400: the 2xx answers
// and a collector's 304) in AccessLogSampleEvery, chosen by a counter of
// this listener's successes, so the first success is always written. The record
// (message "request") carries the request id, the tenant when one is known
// (the API key's on the data plane, a valid tenant id in the admin path),
// the route template (never the raw path or query), the HTTP method, the
// status, the latency in milliseconds, the answer's error code, and what
// the handlers added with AddLogAttrs. It never carries the Authorization
// header, a body or a device value. Statuses of 500 or more are logged at
// ERROR (but a request cancelled during its API-key lookup, at INFO), every
// other status at INFO.
//
// Mount it right after RequestID (whose start time it measures from) and
// before Recovery, so a recovered panic's 500 is logged too.
func AccessLog(listener string) gin.HandlerFunc {
	var successes atomic.Uint64
	return func(c *gin.Context) {
		c.Next()
		status := c.Writer.Status()
		if status < http.StatusBadRequest && !c.GetBool(logAlwaysKey) &&
			successes.Add(1)%AccessLogSampleEvery != 1 {
			return
		}
		route := c.FullPath()
		if route == "" {
			route = "unmatched"
		}
		var latency time.Duration
		if start := StartedAt(c); !start.IsZero() {
			latency = time.Since(start)
		}
		attrs := make([]slog.Attr, 0, 12)
		attrs = append(attrs,
			slog.String("listener", listener),
			slog.String("request_id", RequestIDFrom(c)),
		)
		if t := tenantOf(c); t != "" {
			attrs = append(attrs, slog.String("tenant", t))
		}
		attrs = append(attrs,
			slog.String("route", route),
			slog.String("method", c.Request.Method),
			slog.Int("status", status),
			slog.Float64("latency_ms", float64(latency.Microseconds())/1000),
		)
		if code := c.GetString(errorCodeKey); code != "" {
			attrs = append(attrs, slog.String("code", code))
		}
		if v, ok := c.Get(logAttrsKey); ok {
			if extra, ok := v.([]slog.Attr); ok {
				attrs = append(attrs, extra...)
			}
		}
		level := slog.LevelInfo
		if status >= http.StatusInternalServerError && !c.GetBool(logInfoKey) {
			level = slog.LevelError
		}
		slog.LogAttrs(c.Request.Context(), level, "request", attrs...)
	}
}

// tenantOf is the tenant the access log names: the authenticated caller's
// on the data plane, else the :tenant path parameter when it is a valid
// tenant id (the admin plane); "" otherwise.
func tenantOf(c *gin.Context) string {
	if caller, ok := CallerFrom(c); ok {
		return caller.TenantID
	}
	if id := c.Param("tenant"); id != "" && tenant.ValidID(id) {
		return id
	}
	return ""
}

// Recovery turns a panic in a later handler into 500 INTERNAL_ERROR (when
// nothing was written yet) and logs it at ERROR through slog, with the
// request id, the route, the panic value and the stack; it never dumps the
// request. http.ErrAbortHandler is re-raised for net/http to handle.
func Recovery() gin.HandlerFunc {
	return func(c *gin.Context) {
		defer func() {
			v := recover()
			if v == nil {
				return
			}
			if v == http.ErrAbortHandler {
				panic(v)
			}
			slog.Error("panic in a request handler",
				slog.String("request_id", RequestIDFrom(c)),
				slog.String("route", c.FullPath()),
				slog.String("panic", fmt.Sprint(v)),
				slog.String("stack", string(debug.Stack())))
			if c.Writer.Written() {
				c.Abort()
				return
			}
			Abort(c, http.StatusInternalServerError, CodeInternalError, msgInternal)
		}()
		c.Next()
	}
}
