package sink

// ─────────────────────────────────────────────────────────────────────────────
// Event JSON tags against the schema file.
//
// model.Event's JSON tags are the wire names of every field, and the schema
// names its columns after them. These tests assert model.Event's tags (via
// reflection) against the column sets that
// migrations/clickhouse/000001_init.up.sql declares, both directions, so a
// field added without a column (or a column without a field) fails here.
//
// Event.Verdict has no `omitempty`, so a marshalled /v1/log event carries
// "verdict":"" although events has no verdict column. The tag-set
// assertions therefore treat verdict as part of the server-set tail (a
// checks-only key). envelope_error is the one server-set key both tables
// carry: the Event declares it with the other server-set fields, before
// custom, and the schema (and the sink) put it after the fingerprint
// columns.
// ─────────────────────────────────────────────────────────────────────────────

import (
	"reflect"
	"strings"
	"testing"

	"github.com/SignalGate/signalgate/internal/model"
	chschema "github.com/SignalGate/signalgate/migrations/clickhouse"
)

// eventJSONTagNames returns the JSON key of every model.Event field (base tag
// name, options stripped), in struct declaration order.
func eventJSONTagNames(t *testing.T) []string {
	t.Helper()
	typ := reflect.TypeOf(model.Event{})
	out := make([]string, 0, typ.NumField())
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		tag, ok := f.Tag.Lookup("json")
		if !ok || tag == "-" {
			t.Fatalf("model.Event.%s has no json tag — every Event field is a wire key stored under its name", f.Name)
		}
		name := strings.SplitN(tag, ",", 2)[0]
		if name == "" {
			t.Fatalf("model.Event.%s has an empty json key", f.Name)
		}
		out = append(out, name)
	}
	return out
}

// serverSetTailSet are the checks-only JSON keys (stamped server-side on
// /v1/check, never columns of events). Mirrors serverSetTail in
// clickhouse_columns_test.go.
var serverSetTailSet = map[string]bool{
	"processing_time_us": true,
	"verdict":            true,
	"rules":              true,
	"check_id":           true,
}

// serverSharedSet are the server-set JSON keys that are columns of both
// tables. Mirrors schemaServerShared in clickhouse_columns_test.go.
var serverSharedSet = map[string]bool{"envelope_error": true}

func toSet(t *testing.T, what string, list []string) map[string]bool {
	t.Helper()
	set := make(map[string]bool, len(list))
	for _, v := range list {
		if set[v] {
			t.Fatalf("%s contains duplicate entry %q — a duplicate key/column silently shadows data", what, v)
		}
		set[v] = true
	}
	return set
}

// TestEventJSONTags_MatchDDLChecksColumns: the JSON key set of model.Event
// equals the checks column set EXACTLY, both directions. A field added
// to Event without a matching column, or a column added to the schema
// without a matching Event field (a forever-empty column), fails here.
func TestEventJSONTags_MatchDDLChecksColumns(t *testing.T) {
	tags := toSet(t, "model.Event json tags", eventJSONTagNames(t))
	cols := toSet(t, "schema checks columns", ddlNames(schemaColumns(t, chschema.ChecksTable)))

	for tag := range tags {
		if !cols[tag] {
			t.Errorf("model.Event json key %q has NO column in checks — add the column to the schema file, or fix the tag", tag)
		}
	}
	for col := range cols {
		if !tags[col] {
			t.Errorf("checks column %q has NO model.Event json key — the column can never be populated", col)
		}
	}
}

// TestEventJSONTags_MatchDDLEventsColumns (events stream): the Event key set
// MINUS the server-set tail (processing_time_us / verdict / rules /
// check_id — checks-only) equals the events column set exactly.
func TestEventJSONTags_MatchDDLEventsColumns(t *testing.T) {
	cols := toSet(t, "schema events columns", ddlNames(schemaColumns(t, chschema.EventsTable)))

	tags := map[string]bool{}
	for _, tag := range eventJSONTagNames(t) {
		if serverSetTailSet[tag] {
			continue
		}
		tags[tag] = true
	}

	for tag := range tags {
		if !cols[tag] {
			t.Errorf("model.Event json key %q has NO column in events (and is not server-set tail)", tag)
		}
	}
	for col := range cols {
		if !tags[col] {
			t.Errorf("events column %q has NO model.Event json key — the column can never be populated", col)
		}
	}

	// The tail must never appear in events.
	for tail := range serverSetTailSet {
		if cols[tail] {
			t.Errorf("events must NOT contain %q — that is a checks-only column", tail)
		}
	}
}

// TestEventColumns_FollowEventFieldOrder: the sink's events column list is
// model.Event's JSON tags in declaration order, without the server-set tail,
// and with the shared server-set keys (envelope_error) moved to the end.
// With the schema-order tests this keeps the struct, the sink and the
// schema file in one order (fields grouped by detector).
func TestEventColumns_FollowEventFieldOrder(t *testing.T) {
	var want, shared []string
	for _, tag := range eventJSONTagNames(t) {
		switch {
		case serverSetTailSet[tag]:
		case serverSharedSet[tag]:
			shared = append(shared, tag)
		default:
			want = append(want, tag)
		}
	}
	want = append(want, shared...)
	if len(shared) != len(serverSharedSet) {
		t.Errorf("model.Event carries the shared server-set keys %v, want %v", shared, serverSharedSet)
	}
	if !reflect.DeepEqual(eventColumns, want) {
		t.Errorf("eventColumns is not model.Event's field order\n got: %v\nwant: %v", eventColumns, want)
	}
}
