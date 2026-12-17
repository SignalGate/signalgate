package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
)

// The --output values of `signalgate admin`.
const (
	outputTable = "table"
	outputJSON  = "json"
)

// decodeValue decodes JSON into maps, slices and json.Number, so numbers
// print as the server wrote them.
func decodeValue(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("the answer's data is not JSON: %v", err)
	}
	return v, nil
}

// writeJSON writes raw indented by two spaces and a newline; an empty raw
// writes nothing.
func writeJSON(w io.Writer, raw []byte) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	var buf bytes.Buffer
	if err := json.Indent(&buf, raw, "", "  "); err != nil {
		return fmt.Errorf("the answer's data is not JSON: %v", err)
	}
	buf.WriteByte('\n')
	_, err := w.Write(buf.Bytes())
	return err
}

// marshalJSON is json.Marshal without HTML escaping.
func marshalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// column is one column of a table: its header and how to read the cell
// from an item.
type column struct {
	header string
	cell   func(item map[string]any) string
}

// col is a column that prints the member at a dotted path ("spec.method").
func col(header, path string) column {
	return column{header: header, cell: func(item map[string]any) string { return formatValue(lookup(item, path)) }}
}

// lookup reads a dotted path of nested objects; nil when a step is
// missing.
func lookup(item map[string]any, path string) any {
	var v any = item
	for _, step := range strings.Split(path, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[step]
	}
	return v
}

// formatValue is a cell: "-" for null, absent and "", scalars as they are,
// a list of scalars joined by ", ", anything else as compact JSON.
func formatValue(v any) string {
	switch x := v.(type) {
	case nil:
		return "-"
	case string:
		if x == "" {
			return "-"
		}
		return oneLine(x)
	case json.Number:
		return x.String()
	case bool:
		if x {
			return "true"
		}
		return "false"
	case []any:
		parts := make([]string, 0, len(x))
		for _, e := range x {
			switch e.(type) {
			case map[string]any, []any:
				return compact(v)
			}
			parts = append(parts, formatValue(e))
		}
		if len(parts) == 0 {
			return "-"
		}
		return strings.Join(parts, ", ")
	default:
		return compact(v)
	}
}

// oneLine keeps a cell on one line.
func oneLine(s string) string {
	return strings.NewReplacer("\r", `\r`, "\n", `\n`, "\t", " ").Replace(s)
}

func compact(v any) string {
	b, err := marshalJSON(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

// writeTable writes items as a table with one header line.
func writeTable(w io.Writer, cols []column, items []any) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	headers := make([]string, len(cols))
	for i, c := range cols {
		headers[i] = c.header
	}
	fmt.Fprintln(tw, strings.Join(headers, "\t"))
	for _, it := range items {
		m, _ := it.(map[string]any)
		cells := make([]string, len(cols))
		for i, c := range cols {
			cells[i] = c.cell(m)
		}
		fmt.Fprintln(tw, strings.Join(cells, "\t"))
	}
	return tw.Flush()
}

// writeDescribe writes an object as indented "key: value" lines, members
// in the order given first and then the rest by name; nested objects are
// indented under their key and lists of objects become "-" entries.
func writeDescribe(w io.Writer, v any, first ...string) error {
	var b strings.Builder
	describe(&b, v, "", first)
	_, err := io.WriteString(w, b.String())
	return err
}

func describe(b *strings.Builder, v any, indent string, first []string) {
	m, ok := v.(map[string]any)
	if !ok {
		fmt.Fprintf(b, "%s%s\n", indent, formatValue(v))
		return
	}
	for _, k := range orderedKeys(m, first) {
		val := m[k]
		switch x := val.(type) {
		case map[string]any:
			if len(x) == 0 {
				fmt.Fprintf(b, "%s%s: {}\n", indent, k)
				continue
			}
			fmt.Fprintf(b, "%s%s:\n", indent, k)
			describe(b, x, indent+"  ", nil)
		case []any:
			if !hasObjects(x) {
				fmt.Fprintf(b, "%s%s: %s\n", indent, k, formatValue(x))
				continue
			}
			fmt.Fprintf(b, "%s%s:\n", indent, k)
			for _, e := range x {
				var sub strings.Builder
				describe(&sub, e, indent+"    ", nil)
				text := sub.String()
				// The first line of each entry carries the dash.
				fmt.Fprintf(b, "%s  - %s", indent, strings.TrimPrefix(text, indent+"    "))
			}
		default:
			fmt.Fprintf(b, "%s%s: %s\n", indent, k, formatValue(val))
		}
	}
}

func hasObjects(list []any) bool {
	for _, e := range list {
		if _, ok := e.(map[string]any); ok {
			return true
		}
	}
	return false
}

// orderedKeys lists first (those present) and then the other keys by name.
func orderedKeys(m map[string]any, first []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, k := range first {
		if _, ok := m[k]; ok && !seen[k] {
			out = append(out, k)
			seen[k] = true
		}
	}
	var rest []string
	for k := range m {
		if !seen[k] {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	return append(out, rest...)
}

// formatPredicates prints a rule's predicates as "field operator value"
// clauses joined by "; ", by field name.
func formatPredicates(v any) string {
	m, ok := v.(map[string]any)
	if !ok || len(m) == 0 {
		return "-"
	}
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, name := range names {
		p, _ := m[name].(map[string]any)
		op := formatValue(p["operator"])
		switch {
		case p["values"] != nil:
			parts = append(parts, fmt.Sprintf("%s %s [%s]", name, op, formatValue(p["values"])))
		case p["value"] != nil:
			parts = append(parts, fmt.Sprintf("%s %s %s", name, op, formatValue(p["value"])))
		default:
			parts = append(parts, fmt.Sprintf("%s %s", name, op))
		}
	}
	return strings.Join(parts, "; ")
}
