// Package postgres embeds the Postgres schema migrations in the binary, so
// internal/migrate can apply them at startup with no files on disk.
package postgres

import "embed"

// FS holds every *.up.sql file of this directory, keyed by file name. Names
// follow the golang-migrate convention <version>_<name>.up.sql; there are no
// down migrations (schema changes are forward-only).
//
//go:embed *.up.sql
var FS embed.FS
