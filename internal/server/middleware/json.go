package middleware

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
)

// DecodeJSON reads the request body as exactly one JSON object into dst (a
// pointer to a struct) under the admin plane's strict rules and answers the
// request itself when it cannot:
//   - a body over the route's BodyLimit is 413 PAYLOAD_TOO_LARGE;
//   - a body not sent as application/json is 415 UNSUPPORTED_MEDIA_TYPE
//     (ReadBody);
//   - an empty body, a body that is not one JSON object (null, an array, a
//     string, anything after the object) is 400 VALIDATION_FAILED on the
//     field "body", issue required or malformed;
//   - a member dst does not have is 400 VALIDATION_FAILED, issue
//     unknown_field, naming the member;
//   - a member of the wrong JSON type is 400 VALIDATION_FAILED, issue
//     invalid, naming the member (its dotted path).
//
// It returns false when it answered. Members that are present with the
// value null decode as for encoding/json (the zero value); a route that
// must tell null from absent uses Optional.
func DecodeJSON(c *gin.Context, dst any) bool {
	body, ok := ReadBody(c)
	if !ok {
		return false
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		Abort(c, http.StatusBadRequest, CodeValidationFailed, "the request body is empty: send a JSON object",
			Detail{Field: "body", Issue: IssueRequired, Message: "a JSON object is required"})
		return false
	}
	if trimmed[0] != '{' {
		malformedBody(c, "the request body must be one JSON object")
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var typeErr *json.UnmarshalTypeError
		var syntaxErr *json.SyntaxError
		switch {
		case errors.As(err, &typeErr) && typeErr.Field != "":
			Abort(c, http.StatusBadRequest, CodeValidationFailed, "a member of the request body has the wrong type",
				Detail{Field: typeErr.Field, Issue: IssueInvalid, Message: "expected a JSON " + jsonKind(typeErr.Type.Kind().String())})
		case unknownField(err) != "":
			name := unknownField(err)
			Abort(c, http.StatusBadRequest, CodeValidationFailed, "the request body has a member this route does not take",
				Detail{Field: name, Issue: IssueUnknownField, Message: "unknown member " + strconv.Quote(name)})
		case errors.As(err, &syntaxErr), errors.Is(err, io.ErrUnexpectedEOF):
			malformedBody(c, "the request body is not valid JSON")
		default:
			malformedBody(c, "the request body must be one JSON object")
		}
		return false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		malformedBody(c, "the request body has data after its JSON object")
		return false
	}
	return true
}

func malformedBody(c *gin.Context, message string) {
	Abort(c, http.StatusBadRequest, CodeValidationFailed, message,
		Detail{Field: "body", Issue: IssueMalformed, Message: message})
}

// unknownField returns the member named by encoding/json's unknown-field
// error, or "" for any other error. encoding/json has no error type for
// it; the text is `json: unknown field "<name>"`.
func unknownField(err error) string {
	const prefix = `json: unknown field `
	msg := err.Error()
	if !strings.HasPrefix(msg, prefix) {
		return ""
	}
	name, uerr := strconv.Unquote(strings.TrimPrefix(msg, prefix))
	if uerr != nil {
		return ""
	}
	return name
}

// jsonKind names the JSON type a Go kind decodes from.
func jsonKind(kind string) string {
	switch kind {
	case "string":
		return "string"
	case "bool":
		return "boolean"
	case "slice", "array":
		return "array"
	case "map", "struct":
		return "object"
	case "int", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16", "uint32", "uint64", "float32", "float64":
		return "number"
	}
	return "value of another type"
}

// Optional is a body member that tells absent, null and a value apart: Set
// is true when the member is present, Null when its value is null; Value
// holds a non-null value. A wrong-typed value fails DecodeJSON with the
// member's name, like a plain field.
type Optional[T any] struct {
	Set   bool
	Null  bool
	Value T
}

// UnmarshalJSON implements json.Unmarshaler; it runs only for a member
// that is present.
func (o *Optional[T]) UnmarshalJSON(b []byte) error {
	o.Set = true
	if string(bytes.TrimSpace(b)) == "null" {
		o.Null = true
		return nil
	}
	return json.Unmarshal(b, &o.Value)
}
