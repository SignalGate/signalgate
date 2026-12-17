package middleware

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// DataPlaneBodyLimit bounds the body of /v1/check and /v1/log (64 KiB).
const DataPlaneBodyLimit = 64 << 10

// BodyLimit bounds a route's request body to limit bytes: a declared
// Content-Length above it is answered 413 PAYLOAD_TOO_LARGE at once, and
// the body is wrapped in http.MaxBytesReader, so a longer body (chunked, or
// with a false length) fails the read; ReadBody maps that failure to the
// same 413 instead of a bind error.
func BodyLimit(limit int64) gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.ContentLength > limit {
			Abort(c, http.StatusRequestEntityTooLarge, CodePayloadTooLarge, tooLargeMessage(limit))
			return
		}
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, limit)
		c.Next()
	}
}

// ReadBody reads the whole request body. A body over the BodyLimit (an
// *http.MaxBytesError) is answered 413 PAYLOAD_TOO_LARGE, any other read
// failure 400 VALIDATION_FAILED, and a body that is not empty but is not
// sent as JSON (IsJSONMediaType) 415 UNSUPPORTED_MEDIA_TYPE; ok is false
// when it answered. An empty body is returned whatever its Content-Type,
// for the route to refuse or accept, as the API document's request check
// reads the media type of a body only.
func ReadBody(c *gin.Context) (body []byte, ok bool) {
	body, err := io.ReadAll(c.Request.Body)
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		Abort(c, http.StatusRequestEntityTooLarge, CodePayloadTooLarge, tooLargeMessage(tooLarge.Limit))
		return nil, false
	case err != nil:
		Abort(c, http.StatusBadRequest, CodeValidationFailed, "the request body could not be read",
			Detail{Field: "body", Issue: IssueMalformed, Message: "the request body could not be read"})
		return nil, false
	case len(body) > 0 && !IsJSONMediaType(c.Request.Header.Get("Content-Type")):
		Abort(c, http.StatusUnsupportedMediaType, CodeUnsupportedMediaType,
			"send the request body with Content-Type: application/json")
		return nil, false
	}
	return body, true
}

// JSONMediaType is the media type of every request body of both planes.
const JSONMediaType = "application/json"

// IsJSONMediaType reports whether a Content-Type value is application/json:
// in any letter case, with or without parameters such as a charset. These
// are the values the API document's application/json bodies accept (its
// request check lower-cases the value and compares it whole, then without
// its parameters); no value, a form type, text/plain and a wildcard are
// not JSON.
func IsJSONMediaType(value string) bool {
	base, _, _ := strings.Cut(value, ";")
	return strings.ToLower(strings.TrimSpace(base)) == JSONMediaType
}

func tooLargeMessage(limit int64) string {
	return fmt.Sprintf("the request body is larger than %d KiB", limit>>10)
}
