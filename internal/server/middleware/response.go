package middleware

import (
	"github.com/gin-gonic/gin"
)

// Error codes of the data plane (ARCHITECTURE 10.2 and 10.3). A 4xx means
// the caller sent something wrong; no end user can cause one.
const (
	// CodeValidationFailed: the body is not a JSON object, a required field
	// is missing, or a field breaks its rule; details name each field.
	CodeValidationFailed = "VALIDATION_FAILED"
	// CodeUnauthorized: no usable API key; one status for every reason.
	CodeUnauthorized = "UNAUTHORIZED"
	// CodeAPIVersionUnsupported: any /v0 path.
	CodeAPIVersionUnsupported = "API_VERSION_UNSUPPORTED"
	// CodeNotFound: a path the listener does not serve, or a collector
	// version it does not hold.
	CodeNotFound = "NOT_FOUND"
	// CodePayloadTooLarge: the body is larger than the route's limit.
	CodePayloadTooLarge = "PAYLOAD_TOO_LARGE"
	// CodeUnsupportedMediaType: a body sent without Content-Type
	// application/json.
	CodeUnsupportedMediaType = "UNSUPPORTED_MEDIA_TYPE"
	// CodeTimestampOutOfWindow: the request timestamp is further than the
	// outer window (10m) from the server's clock.
	CodeTimestampOutOfWindow = "TIMESTAMP_OUT_OF_WINDOW"
	// CodeInternalError: a key lookup failure (fail closed) or anything
	// unexpected.
	CodeInternalError = "INTERNAL_ERROR"
	// CodeCollectorNotBuilt: the binary embeds no collector build.
	CodeCollectorNotBuilt = "COLLECTOR_NOT_BUILT"
)

// Issues of a VALIDATION_FAILED detail (the vocabulary of the flow-spec
// issues).
const (
	IssueRequired   = "required"     // missing, null or empty
	IssueInvalid    = "invalid"      // the wrong JSON type, or not a canonicalisable value
	IssueOutOfRange = "out_of_range" // longer, larger or with more keys than allowed
	IssueMalformed  = "malformed"    // the body is not one JSON object
)

// Response is the envelope of every JSON answer: {ok, data} on success,
// {ok, error} on failure; a 202 carries {ok} alone.
type Response struct {
	OK    bool       `json:"ok"`
	Data  any        `json:"data,omitempty"`
	Error *ErrorBody `json:"error,omitempty"`
}

// ErrorBody is the error of a failed request.
type ErrorBody struct {
	Code      string   `json:"code"`
	Message   string   `json:"message"`
	RequestID string   `json:"request_id"`
	Details   []Detail `json:"details,omitempty"`
}

// Detail is one problem with one field of the request.
type Detail struct {
	Field   string `json:"field"`
	Issue   string `json:"issue"`
	Message string `json:"message,omitempty"`
}

// Abort answers status with an error body carrying the request id, and
// stops the handler chain. The code also goes to the request's access-log
// line (AccessLog); the message and the details do not.
func Abort(c *gin.Context, status int, code, message string, details ...Detail) {
	c.Set(errorCodeKey, code)
	c.AbortWithStatusJSON(status, Response{Error: &ErrorBody{
		Code:      code,
		Message:   message,
		RequestID: RequestIDFrom(c),
		Details:   details,
	}})
}
