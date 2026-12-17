package fields

import (
	"math"
	"strconv"
)

// The text form of a float value
//
// The miners read every field as ClickHouse's toString renders its column
// (ifNull(toString(e.<field>), '')), and the engine compares the text that
// the server's Event.FieldValue gives for the same value, so a mined `equal`
// or `in` matches a later event only when the two renderings agree. For a
// float field they agree only if the engine renders the value as the column
// stores and prints it: FormatFloat32 for a Float32 column, FormatFloat64
// for a Float64 column. internal/sink pins both against a real ClickHouse
// over the cases of testdata/float-text.v1.json and seeded random values.
//
// ClickHouse prints the shortest decimal that reads back as the same value
// at the column's width (as strconv does with precision -1), in plain
// decimal notation when the decimal exponent of the value is in
// [noExponentMin, noExponentMax) and as <d>[.<digits>]e<exponent> otherwise,
// with no plus sign and no leading zero in the exponent: 0.000001 but 1e-7,
// 100000000000000000000 but 1e21, 1000000 and 0.00002 where Go's %g writes
// 1e+06 and 2e-05. Negative zero is "-0", the infinities "inf" and "-inf",
// NaN "nan".

// The decimal exponents ClickHouse writes without an exponent.
const (
	noExponentMin = -6
	noExponentMax = 21
)

// FormatFloat32 returns the text ClickHouse's toString gives for v stored in
// a Float32 column. v is first rounded to the nearest float32, as the event
// sink does when it writes the column, so 0.123456789 reads "0.12345679" and
// 16777217 reads "16777216"; a value beyond the float32 range is "inf" or
// "-inf", one below its smallest subnormal "0" or "-0".
func FormatFloat32(v float64) string {
	return formatFloat(float64(float32(v)), 32)
}

// FormatFloat64 returns the text ClickHouse's toString gives for v stored in
// a Float64 column.
func FormatFloat64(v float64) string {
	return formatFloat(v, 64)
}

// formatFloat renders v, a value of the given bit size, as ClickHouse does.
func formatFloat(v float64, bitSize int) string {
	switch {
	case math.IsNaN(v):
		return "nan"
	case math.IsInf(v, 1):
		return "inf"
	case math.IsInf(v, -1):
		return "-inf"
	}

	// The shortest digits that round-trip at bitSize, as d.ddde±XX.
	var sci [32]byte
	b := strconv.AppendFloat(sci[:0], v, 'e', -1, bitSize)
	neg := b[0] == '-'
	if neg {
		b = b[1:]
	}
	var digits []byte
	i := 0
	for ; b[i] != 'e'; i++ {
		if b[i] != '.' {
			digits = append(digits, b[i])
		}
	}
	exp := 0
	expNeg := b[i+1] == '-'
	for _, c := range b[i+2:] {
		exp = exp*10 + int(c-'0')
	}
	if expNeg {
		exp = -exp
	}

	out := make([]byte, 0, len(digits)+noExponentMax+8)
	if neg {
		out = append(out, '-')
	}
	switch {
	case exp >= noExponentMin && exp < 0:
		// 0.000ddd
		out = append(out, '0', '.')
		for z := 0; z < -exp-1; z++ {
			out = append(out, '0')
		}
		out = append(out, digits...)
	case exp >= 0 && exp < noExponentMax:
		// ddd000 or ddd.ddd
		intLen := exp + 1
		if len(digits) <= intLen {
			out = append(out, digits...)
			for z := len(digits); z < intLen; z++ {
				out = append(out, '0')
			}
		} else {
			out = append(out, digits[:intLen]...)
			out = append(out, '.')
			out = append(out, digits[intLen:]...)
		}
	default:
		// d.ddde-7, de21
		out = append(out, digits[0])
		if len(digits) > 1 {
			out = append(out, '.')
			out = append(out, digits[1:]...)
		}
		out = append(out, 'e')
		out = strconv.AppendInt(out, int64(exp), 10)
	}
	return string(out)
}
