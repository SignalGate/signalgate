// Package middleware is the HTTP handling the server's listeners share: the
// request id, the access log and the panic recovery, the {ok, data, error}
// response envelope and its error codes, the body limits, the data plane's
// API-key authentication, and the admin plane's token authentication
// (AdminAuth gives a Principal, Authorize decides per tenant) and strict
// JSON decoding (DecodeJSON).
//
// Both planes keep one order: RequestID first (it also records when the
// request started), AccessLog, Recovery, then the authentication
// (APIKeyAuth or AdminAuth), then BodyLimit (64 KiB on the data plane,
// 1 MiB on the admin plane), then the handler, so an unauthenticated request
// never costs a body read or an RSA operation.
package middleware

import (
	"regexp"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// RequestIDHeader carries the request id, both ways.
const RequestIDHeader = "X-Request-Id"

// MaxRequestIDLength bounds a request id the caller sends.
const MaxRequestIDLength = 64

// Gin context keys.
const (
	RequestIDKey = "request_id"
	startKey     = "sg_started_at"
	callerKey    = "sg_caller"
)

// requestIDPattern is a request id the server keeps.
var requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// ValidRequestID reports whether a caller's X-Request-Id is kept: 1 to 64
// characters of [A-Za-z0-9._-].
func ValidRequestID(s string) bool { return requestIDPattern.MatchString(s) }

// RequestID keeps the caller's X-Request-Id when ValidRequestID accepts it
// and replaces it with a fresh UUID otherwise (a missing one included). The
// id is stored in the context, echoed in the response header and in error
// bodies, and never stored with an event. It also records the request's
// start, from which the data plane measures processing_time_us.
func RequestID() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Set(startKey, time.Now())
		id := c.GetHeader(RequestIDHeader)
		if !ValidRequestID(id) {
			id = uuid.NewString()
		}
		c.Set(RequestIDKey, id)
		c.Header(RequestIDHeader, id)
		c.Next()
	}
}

// RequestIDFrom returns the request id RequestID stored, or "" when the
// route runs without it.
func RequestIDFrom(c *gin.Context) string { return c.GetString(RequestIDKey) }

// StartedAt returns when RequestID saw the request, or the zero time when
// the route runs without it.
func StartedAt(c *gin.Context) time.Time {
	if v, ok := c.Get(startKey); ok {
		if t, ok := v.(time.Time); ok {
			return t
		}
	}
	return time.Time{}
}
