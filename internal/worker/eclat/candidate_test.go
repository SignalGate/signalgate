package eclat

import (
	"testing"

	"github.com/RoaringBitmap/roaring"
	"github.com/stretchr/testify/assert"

	"github.com/SignalGate/signalgate/internal/core/rule"
)

func TestCandidate_Key(t *testing.T) {
	c := &Candidate{
		Items: []Item{
			{Field: "gpu_renderer", Operator: rule.OpEqual, Value: "Apple M1"},
			{Field: "timezone", Operator: rule.OpEqual, Value: "Europe/Lisbon"},
		},
		TIDs: roaring.New(),
	}
	assert.Equal(t,
		"gpu_renderer/equal/Apple M1|timezone/equal/Europe/Lisbon",
		c.Key(),
	)
}

func TestCandidate_KeyEmpty(t *testing.T) {
	c := &Candidate{Items: nil, TIDs: roaring.New()}
	assert.Equal(t, "", c.Key())
}

func TestCandidate_LastPredicate(t *testing.T) {
	c := &Candidate{Items: []Item{
		{Field: "a", Operator: rule.OpEqual, Value: "1"},
		{Field: "b", Operator: rule.OpEqual, Value: "2"},
	}}
	last, ok := c.LastPredicate()
	assert.True(t, ok)
	assert.Equal(t, Item{Field: "b", Operator: rule.OpEqual, Value: "2"}, last)

	empty := &Candidate{}
	_, ok = empty.LastPredicate()
	assert.False(t, ok)
}

func TestCandidate_Size(t *testing.T) {
	c := &Candidate{Items: []Item{
		{Field: "a", Operator: rule.OpEqual, Value: "1"},
		{Field: "b", Operator: rule.OpEqual, Value: "2"},
	}}
	assert.Equal(t, 2, c.Size())
}

// TestItem_LessThan covers all three components of the lex order on
// (Field, Operator, Value). The strict-greater rule in pool.go's
// generateChildren depends on this ordering.
func TestItem_LessThan(t *testing.T) {
	cases := []struct {
		name string
		a, b Item
		want bool
	}{
		{
			name: "different fields — alphabetical",
			a:    Item{Field: "a", Operator: rule.OpEqual, Value: "x"},
			b:    Item{Field: "b", Operator: rule.OpEqual, Value: "x"},
			want: true,
		},
		{
			name: "same field, different operators",
			a:    Item{Field: "a", Operator: rule.OpEqual, Value: "x"},
			b:    Item{Field: "a", Operator: rule.OpIn, Value: "x"},
			want: string(rule.OpEqual) < string(rule.OpIn),
		},
		{
			name: "same field, same operator, different value",
			a:    Item{Field: "a", Operator: rule.OpEqual, Value: "x"},
			b:    Item{Field: "a", Operator: rule.OpEqual, Value: "y"},
			want: true,
		},
		{
			name: "identical — not less than",
			a:    Item{Field: "a", Operator: rule.OpEqual, Value: "x"},
			b:    Item{Field: "a", Operator: rule.OpEqual, Value: "x"},
			want: false,
		},
		{
			name: "field difference dominates operator difference",
			a:    Item{Field: "a", Operator: rule.OpIn, Value: "x"}, // later op
			b:    Item{Field: "b", Operator: rule.OpEqual, Value: "x"},
			want: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.a.LessThan(tc.b))
		})
	}
}
