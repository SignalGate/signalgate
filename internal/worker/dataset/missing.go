package dataset

import (
	"fmt"

	"github.com/SignalGate/signalgate/internal/core/fields"
)

// Missing values
//
// A field is missing from an event when it is NULL, the empty string or an
// empty array: the same test the server's engine applies on the verdict path,
// where such a field is reported absent and only the `missing` operator
// matches it. Every miner reads a field through ColumnExpr, so ClickHouse
// renders a missing field as an empty string (NULL or an empty String) or as
// "[]" (an empty Array) and never returns a NULL. The miners keep both forms
// in one bucket of its own and emit it as the operator `missing`, never as an
// `equal` on the empty string and never inside an `in`.

// ColumnExpr is the ClickHouse expression every miner reads field through:
// the column as text, with NULL folded into the empty string. field must have
// passed ValidateColumnNames.
func ColumnExpr(field string) string {
	return fmt.Sprintf("ifNull(toString(e.%s), '')", field)
}

// MissingExpr is the ClickHouse test that field is missing (NULL, the empty
// string or an empty array), on the same expression as ColumnExpr:
//
//	ifNull(toString(e.<field>), '') IN ('', '[]')
//
// field must have passed ValidateColumnNames.
func MissingExpr(field string) string {
	return ColumnExpr(field) + " IN ('', '[]')"
}

// IsMissing reports whether v, a value read through ColumnExpr, means the
// field is missing.
func IsMissing(v string) bool {
	return v == "" || v == "[]"
}

// MinableFields splits names into the ones the miners load and the ones the
// canonical field table (internal/core/fields) marks not minable, both in the
// given order. The two array fields are not minable: ClickHouse renders them
// as `['a','b']` while the engine matches `a,b`, so a mined value could never
// match an event; they stay usable in manual rules, and languages_length is
// mined instead.
//
// A name that is not a row of the table (a request field such as user_id, or
// an unknown name) is kept: the miners still check it as a column name.
// Refusing every name that is not a minable row is the job of the flow-spec
// validation (fields.Minable), at write and at load, not of a run.
func MinableFields(names []string) (kept, skipped []string) {
	kept = make([]string, 0, len(names))
	for _, f := range names {
		if row, ok := fields.Lookup(f); ok && !row.Minable {
			skipped = append(skipped, f)
		} else {
			kept = append(kept, f)
		}
	}
	return kept, skipped
}
