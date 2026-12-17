package clickhouse

import (
	"fmt"
	"io/fs"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestFS_HoldsTheInitOnly: the embedded set is the one schema file, under
// the name InitFile.
func TestFS_HoldsTheInitOnly(t *testing.T) {
	entries, err := fs.ReadDir(FS, ".")
	require.NoError(t, err)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	assert.Equal(t, []string{InitFile}, names)
}

// TestInit_TablesAndLayout: the schema creates exactly the events and
// checks tables, unqualified (they run in the connection's database) and
// without IF NOT EXISTS, both MergeTree with daily partitions of a
// timestamp pinned to UTC, the sort key (tenant_id, method, timestamp,
// user_id), the literal 30-day TTL that drops whole parts, the
// deduplication window of the sink's retried batches, and nothing else: no
// database, no ALTER, no DROP.
func TestInit_TablesAndLayout(t *testing.T) {
	raw, err := fs.ReadFile(FS, InitFile)
	require.NoError(t, err)
	sql := string(raw)

	for _, table := range Tables() {
		assert.Equal(t, 1, strings.Count(sql, "\nCREATE TABLE "+table+"\n("), "table %s", table)
	}
	assert.Equal(t, len(Tables()), strings.Count(sql, "CREATE TABLE "), "exactly the tables of Tables()")
	for _, clause := range []string{
		"ENGINE = MergeTree\n",
		"PARTITION BY toYYYYMMDD(timestamp)\n",
		"ORDER BY (tenant_id, method, timestamp, user_id)\n",
		fmt.Sprintf("TTL toDateTime(timestamp) + INTERVAL %d DAY\n", InitialRetentionDays),
		"SETTINGS index_granularity = 8192, ttl_only_drop_parts = 1, non_replicated_deduplication_window = 10000;\n",
		"    timestamp                                DateTime64(3, 'UTC'),\n",
	} {
		assert.Equal(t, 2, strings.Count(sql, clause), "both tables: %q", clause)
	}
	stmts := withoutComments(sql)
	for _, gone := range []string{"DATABASE", "IF NOT EXISTS", "ALTER", "DROP", "PRIMARY KEY", "toStartOfMonth", "logs.", "signalgate."} {
		assert.False(t, strings.Contains(stmts, gone), "the statements hold %q", gone)
	}
	assert.Equal(t, []string{"events", "checks"}, Tables())
	assert.Equal(t, "signalgate", DefaultDatabase)
}

// TestInit_SemicolonsEndStatements: golang-migrate's ClickHouse driver
// (multi-statement mode) splits the file at every ';', so a ';' may only
// end a statement: one per table, each at the end of its SETTINGS line, and
// nothing but white space after the last one.
func TestInit_SemicolonsEndStatements(t *testing.T) {
	raw, err := fs.ReadFile(FS, InitFile)
	require.NoError(t, err)
	sql := string(raw)

	assert.Equal(t, len(Tables()), strings.Count(sql, ";"))
	ends := regexp.MustCompile(`(?m)^SETTINGS [^\n]*;$`).FindAllString(sql, -1)
	assert.Len(t, ends, len(Tables()), "every ';' ends a SETTINGS line")
	assert.Empty(t, strings.TrimSpace(sql[strings.LastIndex(sql, ";")+1:]), "nothing after the last statement")
}

// TestInit_ServerSetColumns: both tables end their shared columns with
// envelope_error, and checks appends processing_time_us, verdict, rules and
// check_id (a UUID) after it, in that order.
func TestInit_ServerSetColumns(t *testing.T) {
	raw, err := fs.ReadFile(FS, InitFile)
	require.NoError(t, err)
	sql := string(raw)

	events := tableBody(t, sql, EventsTable)
	checks := tableBody(t, sql, ChecksTable)
	assert.Regexp(t, `envelope_error +LowCardinality\(String\) +DEFAULT ''$`, lastColumnLine(events))
	assert.Regexp(t, `check_id +UUID$`, lastColumnLine(checks))
	tail := regexp.MustCompile(`(?m)^\s+(envelope_error|processing_time_us|verdict|rules|check_id)\s`).FindAllStringSubmatch(checks, -1)
	var names []string
	for _, m := range tail {
		names = append(names, m[1])
	}
	assert.Equal(t, []string{"envelope_error", "processing_time_us", "verdict", "rules", "check_id"}, names)
	assert.True(t, strings.HasPrefix(checks, strings.TrimSuffix(events, "\n")), "checks starts with every events column, in order")
}

// tableBody returns the column list of table, from the line after its
// opening parenthesis to the line before the closing one.
func tableBody(t *testing.T, sql, table string) string {
	t.Helper()
	start := strings.Index(sql, "CREATE TABLE "+table+"\n(\n")
	require.GreaterOrEqual(t, start, 0, "no CREATE TABLE %s", table)
	body := sql[start+len("CREATE TABLE "+table+"\n(\n"):]
	end := strings.Index(body, "\n)\n")
	require.GreaterOrEqual(t, end, 0, "%s: column list not closed", table)
	return body[:end]
}

func lastColumnLine(body string) string {
	lines := strings.Split(body, "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

// withoutComments returns sql without its full-line comments.
func withoutComments(sql string) string {
	var keep []string
	for _, line := range strings.Split(sql, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "--") {
			keep = append(keep, line)
		}
	}
	return strings.Join(keep, "\n")
}
