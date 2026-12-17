package envelope

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/SignalGate/signalgate/internal/core/fields"
	"github.com/SignalGate/signalgate/internal/core/tenant"
	"github.com/SignalGate/signalgate/internal/model"
)

// Inner is the decoded inner JSON of an envelope:
//
//	{"cid": string, "ts": integer, "nonce": string, "fp": {<field name>: value, …}}
type Inner struct {
	// CID is the collector_id the envelope was sealed for.
	CID string
	// TS is the inner timestamp, Unix milliseconds.
	TS int64
	// Nonce is the single-use nonce (NoncePattern).
	Nonce string
	// Fields are the fp members that are field-table rows, each with a
	// value of its row's type.
	Fields Fields
	// Dropped counts the fp members that were dropped, by drop reason
	// (DropUnknown, DropServerSet); nil when none was.
	Dropped map[string]int
}

// Drop reasons: the reason label of envelope_fields_dropped_total.
const (
	// DropUnknown: the name is neither a field-table row nor a name the
	// server sets.
	DropUnknown = "unknown"
	// DropServerSet: the name is a request field or a field the server sets
	// (ServerSetNames); it never comes from the envelope.
	DropServerSet = "server_set"
)

// DropReasons returns the values of the reason label of
// envelope_fields_dropped_total.
func DropReasons() []string { return []string{DropUnknown, DropServerSet} }

// NoncePattern is the form of the inner nonce. The collector sends 16
// characters.
var NoncePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)

// serverSet are the names of an event that come from the request, the API
// key or the server, never from the envelope: the request fields, the
// request timestamp, the analytics passthrough and the fields the server
// stamps on a check.
var serverSet = []string{
	"ip", "method", "tenant_id", "timestamp", "user_id", "custom",
	"verdict", "processing_time_us", "rules", "check_id", "envelope_error",
}

// ServerSetNames returns the event names an envelope may not set (they are
// dropped and counted as DropServerSet): every JSON name of the server's
// Event that is not a field-table row.
func ServerSetNames() []string { return append([]string(nil), serverSet...) }

func isServerSet(name string) bool {
	for _, n := range serverSet {
		if n == name {
			return true
		}
	}
	return false
}

// Fields are fingerprint values keyed by field-table name. A value is a
// string, an int64 (an int row), a float64, a bool or a []string, as the
// row's type says.
type Fields map[string]any

// Into sets the fingerprint fields of ev from f (each name is the Event's
// JSON name for that field); the other fields of ev are left as they are.
func (f Fields) Into(ev *model.Event) error {
	if len(f) == 0 {
		return nil
	}
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, ev)
}

// DecodeFields checks an fp object the way Open does: the text is UTF-8,
// every member that is a field-table row must have a value of the row's
// type within the row's range, and every other member is dropped and
// counted by reason. It returns the kept fields and the drop counts (nil
// when nothing was dropped). Tools such as signalgate seal use it to refuse
// a fingerprint the server would refuse.
func DecodeFields(fp []byte) (Fields, map[string]int, error) {
	if !utf8.Valid(fp) {
		return nil, nil, fail(CodeInnerInvalid, "fp is not UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(fp))
	dec.UseNumber()
	f, dropped, err := decodeFP(dec)
	if err != nil {
		return nil, nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, nil, fail(CodeInnerInvalid, "data after the fp object")
	}
	return f, dropped, nil
}

// decodeInner reads the inner JSON strictly: one object with exactly the
// members cid, ts, nonce and fp, each once and each valid, and nothing
// after it.
func decodeInner(body []byte) (*Inner, error) {
	if !utf8.Valid(body) {
		return nil, fail(CodeInnerInvalid, "the inner JSON is not UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := expectDelim(dec, '{', "the inner JSON is not an object"); err != nil {
		return nil, err
	}
	in := &Inner{}
	seen := map[string]bool{}
	for dec.More() {
		key, err := readKey(dec)
		if err != nil {
			return nil, err
		}
		if seen[key] {
			return nil, fail(CodeInnerInvalid, fmt.Sprintf("member %q appears twice", key))
		}
		seen[key] = true
		switch key {
		case "cid":
			s, err := readString(dec, "cid")
			if err != nil {
				return nil, err
			}
			if !tenant.ValidCollectorID(s) {
				return nil, fail(CodeInnerInvalid, fmt.Sprintf("cid is not a %d-character collector_id", tenant.CollectorIDLength))
			}
			in.CID = s
		case "ts":
			n, err := readNumber(dec, "ts")
			if err != nil {
				return nil, err
			}
			ts, ok := parseInt(n, false, 64)
			if !ok {
				return nil, fail(CodeInnerInvalid, "ts is not a non-negative integer of Unix milliseconds")
			}
			in.TS = ts
		case "nonce":
			s, err := readString(dec, "nonce")
			if err != nil {
				return nil, err
			}
			if !NoncePattern.MatchString(s) {
				return nil, fail(CodeInnerInvalid, "nonce does not match "+NoncePattern.String())
			}
			in.Nonce = s
		case "fp":
			f, dropped, err := decodeFP(dec)
			if err != nil {
				return nil, err
			}
			in.Fields, in.Dropped = f, dropped
		default:
			return nil, fail(CodeInnerInvalid, "unknown member (the inner JSON is {cid, ts, nonce, fp})")
		}
	}
	if err := expectDelim(dec, '}', "the inner JSON object is not closed"); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fail(CodeInnerInvalid, "data after the inner JSON object")
	}
	for _, m := range []string{"cid", "ts", "nonce", "fp"} {
		if !seen[m] {
			return nil, fail(CodeInnerInvalid, m+" is missing")
		}
	}
	return in, nil
}

// decodeFP reads the fp object from dec: kept rows with their typed
// values, dropped names counted.
func decodeFP(dec *json.Decoder) (Fields, map[string]int, error) {
	if err := expectDelim(dec, '{', "fp is not an object"); err != nil {
		return nil, nil, err
	}
	out := Fields{}
	var dropped map[string]int
	seen := map[string]bool{}
	for dec.More() {
		name, err := readKey(dec)
		if err != nil {
			return nil, nil, err
		}
		if seen[name] {
			return nil, nil, fail(CodeInnerInvalid, "an fp member appears twice")
		}
		seen[name] = true
		row, ok := fields.Lookup(name)
		if !ok {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return nil, nil, fail(CodeInnerInvalid, "fp is not valid JSON")
			}
			if dropped == nil {
				dropped = map[string]int{}
			}
			if isServerSet(name) {
				dropped[DropServerSet]++
			} else {
				dropped[DropUnknown]++
			}
			continue
		}
		v, err := readValue(dec, row)
		if err != nil {
			return nil, nil, err
		}
		out[name] = v
	}
	if err := expectDelim(dec, '}', "fp is not closed"); err != nil {
		return nil, nil, err
	}
	return out, dropped, nil
}

// readValue reads one value of a field-table row; a value of another type
// (null included), or an int or float outside the row's range (the range of
// its ClickHouse column), is CodeFieldInvalid naming the field, never the
// value.
func readValue(dec *json.Decoder, row fields.Field) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, fail(CodeInnerInvalid, "fp is not valid JSON")
	}
	wrong := func() error {
		return fail(CodeFieldInvalid, fmt.Sprintf("fp field %s must be of type %s", row.Name, row.Type))
	}
	outOfRange := func() error {
		return fail(CodeFieldInvalid, fmt.Sprintf("fp field %s is outside its column's range [%s, %s]",
			row.Name, strconv.FormatFloat(row.Range.Min, 'g', -1, 64), strconv.FormatFloat(row.Range.Max, 'g', -1, 64)))
	}
	switch row.Type {
	case fields.TypeString:
		s, ok := tok.(string)
		if !ok {
			return nil, wrong()
		}
		return s, nil
	case fields.TypeInt:
		n, ok := tok.(json.Number)
		if !ok {
			return nil, wrong()
		}
		v, ok := parseInt(n, true, strconv.IntSize)
		if !ok {
			return nil, wrong()
		}
		if !row.Range.Contains(float64(v)) {
			return nil, outOfRange()
		}
		return v, nil
	case fields.TypeFloat:
		n, ok := tok.(json.Number)
		if !ok {
			return nil, wrong()
		}
		v, err := strconv.ParseFloat(string(n), 64)
		if err != nil {
			return nil, wrong()
		}
		if !row.Range.Contains(v) {
			return nil, outOfRange()
		}
		return v, nil
	case fields.TypeBool:
		b, ok := tok.(bool)
		if !ok {
			return nil, wrong()
		}
		return b, nil
	case fields.TypeStringArray:
		if d, ok := tok.(json.Delim); !ok || d != '[' {
			return nil, wrong()
		}
		list := []string{}
		for dec.More() {
			el, err := dec.Token()
			if err != nil {
				return nil, fail(CodeInnerInvalid, "fp is not valid JSON")
			}
			s, ok := el.(string)
			if !ok {
				return nil, wrong()
			}
			list = append(list, s)
		}
		if err := expectDelim(dec, ']', "fp is not valid JSON"); err != nil {
			return nil, err
		}
		return list, nil
	}
	return nil, wrong()
}

// parseInt reads a JSON number literal that is an integer fitting bits
// (ParseInt refuses a fraction or an exponent, and the JSON grammar has
// already refused leading zeros and a plus sign); negative values only when
// signed.
func parseInt(n json.Number, signed bool, bits int) (int64, bool) {
	s := string(n)
	if !signed && strings.HasPrefix(s, "-") {
		return 0, false
	}
	v, err := strconv.ParseInt(s, 10, bits)
	return v, err == nil
}

func expectDelim(dec *json.Decoder, want json.Delim, detail string) error {
	tok, err := dec.Token()
	if err != nil {
		return fail(CodeInnerInvalid, detail)
	}
	if d, ok := tok.(json.Delim); !ok || d != want {
		return fail(CodeInnerInvalid, detail)
	}
	return nil
}

func readKey(dec *json.Decoder) (string, error) {
	tok, err := dec.Token()
	if err != nil {
		return "", fail(CodeInnerInvalid, "the inner JSON is not valid")
	}
	key, ok := tok.(string)
	if !ok {
		return "", fail(CodeInnerInvalid, "the inner JSON is not valid")
	}
	return key, nil
}

func readString(dec *json.Decoder, member string) (string, error) {
	tok, err := dec.Token()
	if err != nil {
		return "", fail(CodeInnerInvalid, "the inner JSON is not valid")
	}
	s, ok := tok.(string)
	if !ok {
		return "", fail(CodeInnerInvalid, member+" is not a string")
	}
	return s, nil
}

func readNumber(dec *json.Decoder, member string) (json.Number, error) {
	tok, err := dec.Token()
	if err != nil {
		return "", fail(CodeInnerInvalid, "the inner JSON is not valid")
	}
	n, ok := tok.(json.Number)
	if !ok {
		return "", fail(CodeInnerInvalid, member+" is not a number")
	}
	return n, nil
}
