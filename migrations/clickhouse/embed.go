// Package clickhouse embeds the ClickHouse schema migrations: the tables the
// server's sink writes and the worker reads. internal/migrate applies them
// (signalgate migrate) and checks their version at the boot of serve and
// worker; the schema tests of internal/sink read them from here.
package clickhouse

import "embed"

// FS holds every *.up.sql file of this directory, keyed by file name. Names
// follow the golang-migrate convention <version>_<name>.up.sql; there are no
// down migrations (schema changes are forward-only). The statements name
// their tables without a database: they run in the database of the
// connection (CH_DATABASE).
//
//go:embed *.up.sql
var FS embed.FS

// InitFile is the name of the first migration in FS: the events and checks
// tables.
const InitFile = "000001_init.up.sql"

// DefaultDatabase is the database the schema lives in unless CH_DATABASE
// names another.
const DefaultDatabase = "signalgate"

// The tables of the schema. Their names are fixed: only the database is
// configurable.
const (
	// EventsTable holds one row per logged event; the worker mines it.
	EventsTable = "events"
	// ChecksTable holds one row per check, with its verdict.
	ChecksTable = "checks"
)

// Tables returns the tables of the schema, in the order the migrations
// create them.
func Tables() []string { return []string{EventsTable, ChecksTable} }

// InitialRetentionDays is the TTL, in days, the migrations write literally
// (TTL toDateTime(timestamp) + INTERVAL 30 DAY). signalgate migrate changes
// it to CH_RETENTION_DAYS.
const InitialRetentionDays = 30
