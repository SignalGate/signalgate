package dataset

// maxInternedPerField bounds the intern table of one field in one load. A
// fingerprint field usually takes a few to a few thousand distinct values;
// a field with more (an almost unique value per event) gains nothing from
// interning, so its values past the bound are kept as read.
const maxInternedPerField = 4096

// Builder assembles a Dataset row by row. It is how a DataSource fills a
// Dataset: Add copies each row and interns its values, so the repeated values
// of a field share one string and a row costs about one string header per
// field (16 bytes) instead of a header plus its own copy of the text. That is
// the dominant term of a load's memory (see BytesPerRow).
//
// A Builder is not safe for concurrent use and must not be used after
// Dataset.
type Builder struct {
	ds     *Dataset
	intern []map[string]string
}

// NewBuilder returns a Builder for rows whose values are, in order, the given
// fields.
func NewBuilder(fields []string) *Builder {
	intern := make([]map[string]string, len(fields))
	for i := range intern {
		intern[i] = make(map[string]string)
	}
	return &Builder{
		ds:     &Dataset{Fields: append([]string(nil), fields...)},
		intern: intern,
	}
}

// Add appends one row: values[i] is the value of field i (values must have
// one entry per field; extra entries are ignored, missing ones are empty)
// and converted reports whether the row is a target-method event. values is
// copied, so the caller may reuse it.
func (b *Builder) Add(values []string, converted bool) {
	row := make([]string, len(b.intern))
	for i := range row {
		if i >= len(values) {
			break
		}
		row[i] = b.internValue(i, values[i])
	}
	b.ds.Values = append(b.ds.Values, row)
	b.ds.Converted = append(b.ds.Converted, converted)
}

// internValue returns the shared copy of v for field i, adding v to the
// field's table while the table has room.
func (b *Builder) internValue(i int, v string) string {
	t := b.intern[i]
	if s, ok := t[v]; ok {
		return s
	}
	if len(t) < maxInternedPerField {
		t[v] = v
	}
	return v
}

// Len returns the number of rows added so far.
func (b *Builder) Len() int { return len(b.ds.Values) }

// Dataset returns the assembled Dataset with Size set. The intern tables are
// dropped, so only the rows stay reachable.
func (b *Builder) Dataset() *Dataset {
	b.ds.Size = len(b.ds.Values)
	b.intern = nil
	return b.ds
}
