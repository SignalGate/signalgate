package middleware

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/SignalGate/signalgate/internal/server/apitest"
)

// TestRequestID: a caller's id of 1 to 64 characters of [A-Za-z0-9._-] is
// kept; anything else (missing, too long, another character) is replaced
// by a fresh UUID; the id is echoed in the header, stored in the context
// and carried by an error body; the start time is recorded.
func TestRequestID(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		sent string
		kept bool
	}{
		{"req-1", true},
		{"a", true},
		{"A.b_c-9", true},
		{strings.Repeat("x", 64), true},
		{"", false},
		{strings.Repeat("x", 65), false},
		{"has space", false},
		{"semi;colon", false},
		{"slash/es", false},
		{"ünïcode", false},
		{"quote\"", false},
	} {
		r := gin.New()
		r.Use(RequestID())
		var inCtx string
		var started time.Time
		r.GET("/v0/x", func(c *gin.Context) {
			inCtx, started = RequestIDFrom(c), StartedAt(c)
			Abort(c, http.StatusNotFound, CodeAPIVersionUnsupported, "m")
		})
		req := httptest.NewRequest(http.MethodGet, "/v0/x", nil)
		if tc.sent != "" {
			req.Header.Set(RequestIDHeader, tc.sent)
		}
		before := time.Now()
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		apitest.Validate(t, req, rec)
		got := rec.Header().Get(RequestIDHeader)
		if tc.kept && got != tc.sent {
			t.Errorf("sent %q: header %q, want it kept", tc.sent, got)
		}
		if !tc.kept {
			if _, err := uuid.Parse(got); err != nil || got == tc.sent {
				t.Errorf("sent %q: header %q, want a fresh UUID", tc.sent, got)
			}
		}
		if inCtx != got || !strings.Contains(rec.Body.String(), `"request_id":"`+got+`"`) {
			t.Errorf("sent %q: context %q, body %s; want the header's id in both", tc.sent, inCtx, rec.Body.String())
		}
		if started.Before(before) || started.After(time.Now()) {
			t.Errorf("start time %v not within the request", started)
		}
	}
}

// TestRequestIDFrom_WithoutTheMiddleware: a route without RequestID has no
// id and no start time.
func TestRequestIDFrom_WithoutTheMiddleware(t *testing.T) {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	if RequestIDFrom(c) != "" || !StartedAt(c).IsZero() {
		t.Error("an id or a start time without the middleware")
	}
	if _, ok := CallerFrom(c); ok {
		t.Error("a caller without the auth")
	}
}

// TestBodyLimit: a declared length over the limit is 413 before the
// handler; a longer body without a length (chunked) fails the read, which
// ReadBody answers 413 PAYLOAD_TOO_LARGE, not a bind error; a body at the
// limit is read whole.
func TestBodyLimit(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(RequestID())
	var read []byte
	reached := false
	r.POST("/v1/log", BodyLimit(DataPlaneBodyLimit), func(c *gin.Context) {
		reached = true
		body, ok := ReadBody(c)
		if !ok {
			return
		}
		read = body
		c.Status(http.StatusNoContent)
	})
	send := func(size int, chunked bool) (*http.Request, *httptest.ResponseRecorder) {
		var body io.Reader = bytes.NewReader(bytes.Repeat([]byte("a"), size))
		if chunked {
			body = io.MultiReader(body) // no length known up front
		}
		req := httptest.NewRequest(http.MethodPost, "/v1/log", body)
		req.Header.Set("Content-Type", JSONMediaType)
		if chunked {
			req.ContentLength = -1
		}
		rec := httptest.NewRecorder()
		reached, read = false, nil
		r.ServeHTTP(rec, req)
		return req, rec
	}

	req, rec := send(DataPlaneBodyLimit+1, false)
	apitest.Validate(t, req, rec)
	if rec.Code != http.StatusRequestEntityTooLarge || reached || !strings.Contains(rec.Body.String(), CodePayloadTooLarge) {
		t.Errorf("declared length over the limit: %d, handler reached %v; want 413 before the handler", rec.Code, reached)
	}
	req, rec = send(DataPlaneBodyLimit+1, true)
	apitest.Validate(t, req, rec)
	if rec.Code != http.StatusRequestEntityTooLarge || !reached || !strings.Contains(rec.Body.String(), CodePayloadTooLarge) {
		t.Errorf("chunked body over the limit: %d %s, want 413 from the read", rec.Code, rec.Body.String())
	}
	for _, chunked := range []bool{false, true} {
		if _, rec := send(DataPlaneBodyLimit, chunked); rec.Code != http.StatusNoContent || len(read) != DataPlaneBodyLimit {
			t.Errorf("a body at the limit (chunked %v): %d, read %d bytes", chunked, rec.Code, len(read))
		}
	}
}

// failingBody fails every read.
type failingBody struct{}

func (failingBody) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func (failingBody) Close() error             { return nil }

// TestReadBody_ReadFailure: a body that cannot be read (a dropped
// connection) is 400 VALIDATION_FAILED on the body, not a 500.
func TestReadBody_ReadFailure(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(RequestID())
	r.POST("/v1/check", func(c *gin.Context) {
		if _, ok := ReadBody(c); ok {
			c.Status(http.StatusNoContent)
		}
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/check", failingBody{})
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	apitest.Validate(t, req, rec)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"field":"body"`) {
		t.Errorf("%d %s, want 400 with a body detail", rec.Code, rec.Body.String())
	}
}

// TestReadBody_MediaType: a body sent as application/json (any letter
// case, with or without parameters) is read; a body sent with no
// Content-Type, a form type, text/plain, a wildcard or a look-alike is 415
// UNSUPPORTED_MEDIA_TYPE before the route sees it; an empty body is read
// whatever its Content-Type, for the route to judge.
func TestReadBody_MediaType(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(RequestID())
	var read []byte
	r.POST("/v1/check", func(c *gin.Context) {
		body, ok := ReadBody(c)
		if !ok {
			return
		}
		read = body
		c.Status(http.StatusNoContent)
	})
	send := func(contentType, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/v1/check", strings.NewReader(body))
		if contentType != "-" {
			req.Header.Set("Content-Type", contentType)
		}
		rec := httptest.NewRecorder()
		read = nil
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent { // the probe's own answer
			apitest.Validate(t, req, rec)
		}
		return rec
	}
	for _, ct := range []string{"application/json", "Application/JSON", "application/json; charset=utf-8", " application/json ;charset=UTF-8"} {
		if rec := send(ct, `{}`); rec.Code != http.StatusNoContent || string(read) != `{}` {
			t.Errorf("Content-Type %q: %d, read %q; want the body read", ct, rec.Code, read)
		}
	}
	for _, ct := range []string{"-", "", "application/x-www-form-urlencoded", "text/plain", "text/json", "*/*", "application/*", "application/jsonx", "application/json-patch+json", "multipart/form-data; boundary=x"} {
		rec := send(ct, `{}`)
		if rec.Code != http.StatusUnsupportedMediaType || !strings.Contains(rec.Body.String(), `"code":"`+CodeUnsupportedMediaType+`"`) || read != nil {
			t.Errorf("Content-Type %q: %d %s, want 415 %s before the route", ct, rec.Code, rec.Body.String(), CodeUnsupportedMediaType)
		}
	}
	for _, ct := range []string{"-", "text/plain"} {
		if rec := send(ct, ``); rec.Code != http.StatusNoContent || len(read) != 0 {
			t.Errorf("an empty body with Content-Type %q: %d; want it handed to the route", ct, rec.Code)
		}
	}
}
