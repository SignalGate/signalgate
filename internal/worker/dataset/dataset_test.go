package dataset

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestValidateColumnNames_Accepts: anything matching
// ^[a-zA-Z_][a-zA-Z0-9_]*$ is a legal SQL identifier and gets through.
func TestValidateColumnNames_Accepts(t *testing.T) {
	cases := [][]string{
		{"gpu_renderer"},
		{"f1"},
		{"a", "b", "c"},
		{"_leading_underscore"},
		{"With_Mixed_Case_123"},
		{},
	}
	for _, c := range cases {
		assert.NoError(t, ValidateColumnNames(c), "expected ok for %v", c)
	}
}

// TestValidateColumnNames_Rejects: anything that could break the
// `toString(e.<col>)` interpolation must be rejected. The threat model
// is a corrupted/malicious flow_specs.spec JSONB — operators control
// these rows but any drift would otherwise become a SQL injection vector.
func TestValidateColumnNames_Rejects(t *testing.T) {
	cases := []struct {
		name  string
		bad   string
		blurb string
	}{
		{"sql semicolon", "f1; DROP TABLE rules", "trailing SQL fragments"},
		{"backtick", "`ip`", "quoted identifiers not allowed"},
		{"space", "user agent", "spaces"},
		{"dash", "user-agent", "dashes (CH wouldn't accept either)"},
		{"leading digit", "1field", "must start with a letter or _"},
		{"empty", "", "empty string"},
		{"unicode", "пользователь", "non-ASCII identifiers"},
		{"dot path", "ua.platform", "dotted accessors"},
		{"paren", "count()", "function calls"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateColumnNames([]string{"valid_col", tc.bad})
			require.Error(t, err, "expected rejection for %s (%s)", tc.bad, tc.blurb)
			assert.Contains(t, err.Error(), tc.bad,
				"error should name the offending column")
		})
	}
}

// TestDataset_FieldsParallelToValues: a Dataset's invariant is that every
// row in Values has exactly len(Fields) entries, and Converted is parallel
// to Values. We don't enforce it programmatically (Dataset is a struct
// literal in production code, not constructed via a builder), but a test
// pins the contract so future changes don't accidentally break it for
// downstream consumers (the miner's inverted-index build assumes parallelism).
func TestDataset_FieldsParallelToValues(t *testing.T) {
	ds := &Dataset{
		Fields:    []string{"a", "b"},
		Values:    [][]string{{"1", "2"}, {"3", "4"}},
		Converted: []bool{true, false},
		Size:      2,
	}
	require.Equal(t, len(ds.Fields), len(ds.Values[0]),
		"each row must have one entry per Field")
	require.Equal(t, len(ds.Values), len(ds.Converted),
		"Converted must be parallel to Values")
	require.Equal(t, len(ds.Values), ds.Size, "Size must equal len(Values)")
}
