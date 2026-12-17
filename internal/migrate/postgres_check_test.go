package migrate_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/SignalGate/signalgate/internal/migrate"
	"github.com/SignalGate/signalgate/migrations/postgres"
)

// TestPostgresSchemaVersion: the version this build expects is the highest
// of the embedded migrations (the baseline, 1).
func TestPostgresSchemaVersion(t *testing.T) {
	want, err := migrate.SchemaVersion(postgres.FS)
	if err != nil {
		t.Fatal(err)
	}
	if got := migrate.PostgresSchemaVersion(); got != want || got != 1 {
		t.Errorf("PostgresSchemaVersion = %d, want %d (the baseline)", got, want)
	}
}

// TestCheckPostgres: the boot check of serve and worker reads only. An
// empty database is not migrated; a migrated one passes at its version; a
// newer or older recorded version and a dirty one are mismatches that name
// signalgate migrate (or a newer release); and none of these checks writes
// a row.
func TestCheckPostgres(t *testing.T) {
	dsn := freshDB(t)
	ctx := t.Context()
	conn := connect(t, dsn)
	want := migrate.PostgresSchemaVersion()

	if _, err := migrate.CheckPostgres(ctx, conn, want); !errors.Is(err, migrate.ErrPostgresNotMigrated) ||
		!strings.Contains(err.Error(), "run signalgate migrate") {
		t.Fatalf("an empty database: %v, want ErrPostgresNotMigrated naming signalgate migrate", err)
	}
	var tables int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public'`).Scan(&tables); err != nil || tables != 0 {
		t.Fatalf("the check created %d table(s) (%v)", tables, err)
	}

	if err := migrate.Apply(ctx, dsn, postgres.FS); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if v, err := migrate.CheckPostgres(ctx, conn, want); err != nil || v != want {
		t.Fatalf("a migrated database: (%d, %v), want (%d, nil)", v, err, want)
	}

	for _, tc := range []struct {
		name    string
		version int
		dirty   bool
		text    string
	}{
		{"newer", int(want) + 1, false, "newer than"},
		{"older", 0, false, "run signalgate migrate"},
		{"dirty", int(want), true, "dirty"},
	} {
		if _, err := conn.Exec(ctx, `UPDATE schema_migrations SET version = $1, dirty = $2`, tc.version, tc.dirty); err != nil {
			t.Fatal(err)
		}
		_, err := migrate.CheckPostgres(ctx, conn, want)
		if !errors.Is(err, migrate.ErrPostgresSchemaMismatch) || !strings.Contains(err.Error(), tc.text) {
			t.Errorf("%s: %v, want ErrPostgresSchemaMismatch mentioning %q", tc.name, err, tc.text)
		}
	}

	if _, err := conn.Exec(ctx, `DELETE FROM schema_migrations`); err != nil {
		t.Fatal(err)
	}
	if _, err := migrate.CheckPostgres(ctx, conn, want); !errors.Is(err, migrate.ErrPostgresNotMigrated) {
		t.Errorf("no version row: %v, want ErrPostgresNotMigrated", err)
	}
}
