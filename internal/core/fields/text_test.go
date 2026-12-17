package fields

import (
	"encoding/json"
	"math"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"testing"
)

// floatTextPath is the shared table of float renderings; internal/sink reads
// it too and checks every case against a real ClickHouse server.
const floatTextPath = "testdata/float-text.v1.json"

// floatTextDoc is the shape of testdata/float-text.v1.json.
type floatTextDoc struct {
	Contract string `json:"contract"`
	Version  int    `json:"version"`
	Cases    []struct {
		Value   string `json:"value"`
		Float32 string `json:"float32"`
		Float64 string `json:"float64"`
		Note    string `json:"note"`
	} `json:"cases"`
}

func readFloatText(t *testing.T) floatTextDoc {
	t.Helper()
	raw, err := os.ReadFile(floatTextPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc floatTextDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Contract != "float-text" || doc.Version != 1 || len(doc.Cases) == 0 {
		t.Fatalf("%s: contract %q version %d with %d cases", floatTextPath, doc.Contract, doc.Version, len(doc.Cases))
	}
	return doc
}

// TestFormatFloat_SharedCases: both renderings give the text of every case
// of the shared table, the cases ClickHouse is checked against.
func TestFormatFloat_SharedCases(t *testing.T) {
	doc := readFloatText(t)
	seen := map[string]bool{}
	for _, c := range doc.Cases {
		if seen[c.Value] {
			t.Errorf("case %q is listed twice", c.Value)
		}
		seen[c.Value] = true
		v, err := strconv.ParseFloat(c.Value, 64)
		if err != nil {
			t.Errorf("case %q: %v", c.Value, err)
			continue
		}
		if got := FormatFloat32(v); got != c.Float32 {
			t.Errorf("FormatFloat32(%s) = %q, want %q (%s)", c.Value, got, c.Float32, c.Note)
		}
		if got := FormatFloat64(v); got != c.Float64 {
			t.Errorf("FormatFloat64(%s) = %q, want %q (%s)", c.Value, got, c.Float64, c.Note)
		}
	}
	for _, want := range []string{"0.123456789", "1e6", "2e-05"} {
		if !seen[want] {
			t.Errorf("the shared table has no case %q", want)
		}
	}
}

// TestFormatFloat_ShortestAndReadable: on seeded random values of both
// widths, the text reads back as the same value at its width, its digits
// are strconv's shortest ones, and it has an exponent exactly when the
// decimal exponent is outside [-6, 21), never with a plus sign or a leading
// zero.
func TestFormatFloat_ShortestAndReadable(t *testing.T) {
	rnd := rand.New(rand.NewPCG(20, 26))
	check := func(v float64, bits int, got string) {
		t.Helper()
		back, err := strconv.ParseFloat(got, bits)
		if err != nil {
			t.Fatalf("%v at %d bits: %q does not parse: %v", v, bits, got, err)
		}
		want := v
		if bits == 32 {
			want = float64(float32(v))
		}
		if math.Float64bits(back) != math.Float64bits(want) {
			t.Fatalf("%v at %d bits: %q reads back as %v", v, bits, got, back)
		}
		sci := strconv.FormatFloat(want, 'e', -1, bits)
		mant, exp, _ := strings.Cut(strings.TrimPrefix(sci, "-"), "e")
		e, _ := strconv.Atoi(exp)
		if digitsOf(got) != digitsOf(mant) {
			t.Fatalf("%v at %d bits: %q does not carry the shortest digits %s", v, bits, got, mant)
		}
		hasExp := strings.Contains(got, "e")
		if hasExp != (e < noExponentMin || e >= noExponentMax) {
			t.Fatalf("%v at %d bits: %q (decimal exponent %d)", v, bits, got, e)
		}
		if strings.Contains(got, "+") || strings.Contains(got, "e-0") || strings.Contains(got, "e0") {
			t.Fatalf("%v at %d bits: %q has a plus sign or a leading zero in the exponent", v, bits, got)
		}
	}
	for i := 0; i < 20000; i++ {
		v := math.Float64frombits(rnd.Uint64())
		if math.IsNaN(v) || math.IsInf(v, 0) {
			continue
		}
		check(v, 64, FormatFloat64(v))
		f := math.Float32frombits(rnd.Uint32())
		if math.IsNaN(float64(f)) || math.IsInf(float64(f), 0) {
			continue
		}
		check(float64(f), 32, FormatFloat32(float64(f)))
		// A browser-sized decimal: up to 9 digits and a small exponent.
		d, _ := strconv.ParseFloat(strconv.Itoa(rnd.IntN(1_000_000_000))+"e"+strconv.Itoa(rnd.IntN(31)-18), 64)
		check(d, 64, FormatFloat64(d))
		check(d, 32, FormatFloat32(d))
	}
}

// digitsOf returns the significant digits of a decimal text: no sign, no
// exponent, no decimal point, no leading or trailing zeros ("" for zero).
func digitsOf(text string) string {
	mant, _, _ := strings.Cut(strings.TrimPrefix(text, "-"), "e")
	return strings.Trim(strings.ReplaceAll(mant, ".", ""), "0")
}

// TestFormatFloat_NonFinite: the infinities, NaN and the float32 overflow.
func TestFormatFloat_NonFinite(t *testing.T) {
	for _, tc := range []struct {
		v      float64
		f32    string
		f64    string
		reason string
	}{
		{math.Inf(1), "inf", "inf", "positive infinity"},
		{math.Inf(-1), "-inf", "-inf", "negative infinity"},
		{math.NaN(), "nan", "nan", "NaN"},
		{-math.NaN(), "nan", "nan", "NaN has no sign in the text"},
		{math.MaxFloat64, "inf", "1.7976931348623157e308", "beyond the float32 range"},
		{-math.MaxFloat64, "-inf", "-1.7976931348623157e308", "beyond the float32 range"},
	} {
		if got := FormatFloat32(tc.v); got != tc.f32 {
			t.Errorf("FormatFloat32(%v) = %q, want %q (%s)", tc.v, got, tc.f32, tc.reason)
		}
		if got := FormatFloat64(tc.v); got != tc.f64 {
			t.Errorf("FormatFloat64(%v) = %q, want %q (%s)", tc.v, got, tc.f64, tc.reason)
		}
	}
}
