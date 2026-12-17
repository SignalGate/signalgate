package eclat

import (
	"strings"

	"github.com/RoaringBitmap/roaring"

	"github.com/SignalGate/signalgate/internal/core/rule"
)

// Item is one (Field, Operator, Value) atom in an ECLAT itemset.
//
// At search time inside the worker, an Item carries Operator = OpEqual
// against a bucket label (which is the raw value for singleton buckets, or
// "__bucket_NNN__" for multi-value range buckets — see inverted_index.go),
// or Operator = OpMissing with an empty Value for the field's missing
// bucket (itemFor). The OpIn expansion to a JSON array of raw values
// happens only at rule-emission time. Operator lives on Item so the
// canonical-path constraint can be lex-ordered on the full (Field,
// Operator, Value) triple, leaving room to add prefix/mask/gt/lt later
// without restructuring.
type Item struct {
	Field    string
	Operator rule.Operator
	Value    string
}

// LessThan implements lex order on (Field, Operator, Value). Used by the
// canonical-path constraint: children must extend with an Item strictly
// greater than the parent's last item, giving every itemset exactly one
// generation path.
func (a Item) LessThan(b Item) bool {
	if a.Field != b.Field {
		return a.Field < b.Field
	}
	if a.Operator != b.Operator {
		return a.Operator < b.Operator
	}
	return a.Value < b.Value
}

// Candidate is a node in the ECLAT search tree: an itemset together with
// the bitmap of dataset row indices that match every Item.
//
// Items MUST be kept in ascending lex order on (Field, Operator, Value).
// The miner relies on this to give every itemset exactly one canonical
// generation path so a single itemset is never explored from two parents.
type Candidate struct {
	Items []Item
	TIDs  *roaring.Bitmap
}

// Size returns the itemset size (number of predicates).
func (c *Candidate) Size() int { return len(c.Items) }

// Key returns a stable string key for dedup / logging.
//
// Example: gpu_renderer/equal/Apple M1|timezone/equal/Europe/Lisbon
func (c *Candidate) Key() string {
	if len(c.Items) == 0 {
		return ""
	}
	var b strings.Builder
	for i, it := range c.Items {
		if i > 0 {
			b.WriteByte('|')
		}
		b.WriteString(it.Field)
		b.WriteByte('/')
		b.WriteString(string(it.Operator))
		b.WriteByte('/')
		b.WriteString(it.Value)
	}
	return b.String()
}

// LastPredicate returns the highest-ordered Item in the itemset. The bool
// is false when the itemset is empty (a freshly-created candidate before
// seeding). Children are required to extend with an Item strictly greater
// — see pool.go.
func (c *Candidate) LastPredicate() (Item, bool) {
	if len(c.Items) == 0 {
		return Item{}, false
	}
	return c.Items[len(c.Items)-1], true
}
