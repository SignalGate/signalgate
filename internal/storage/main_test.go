// Integration tests of the server stores against real services.
//
// TestMain boots one Postgres and one Valkey container for the package. Each
// Postgres test gets its own database with the embedded baseline applied
// through internal/migrate (as `signalgate migrate` applies it; serve only
// checks the schema version at boot), so tests never see each other's rows.
// Where Docker is not reachable (testinfra.ProbeDocker), TestMain starts no
// container and these tests skip; CI's skip budget fails a run in which they
// skip, so they stay part of the green build. `go test -short` skips them
// and starts no container.
package storage

import (
	"context"
	"flag"
	"log"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/SignalGate/signalgate/internal/migrate"
	"github.com/SignalGate/signalgate/internal/testinfra"
	"github.com/SignalGate/signalgate/migrations/postgres"
)

var (
	testPG     *testinfra.Postgres
	testValkey *testinfra.Valkey
)

func TestMain(m *testing.M) {
	testing.Init()
	flag.Parse()
	if testing.Short() {
		os.Exit(m.Run())
	}
	if err := testinfra.ProbeDocker(); err != nil {
		log.Printf("storage tests: %v (%s)", err, testinfra.NoDockerReason)
		os.Exit(m.Run())
	}
	os.Exit(runWithServices(m))
}

func runWithServices(m *testing.M) int {
	ctx := context.Background()
	var err error
	testPG, err = testinfra.StartPostgres(ctx)
	if err != nil {
		log.Printf("storage tests: %v (Docker is required; use -short to skip these tests)", err)
		return 1
	}
	defer func() {
		if err := testPG.Terminate(ctx); err != nil {
			log.Printf("storage tests: terminate postgres: %v", err)
		}
	}()
	testValkey, err = testinfra.StartValkey(ctx)
	if err != nil {
		log.Printf("storage tests: %v (Docker is required; use -short to skip these tests)", err)
		return 1
	}
	defer func() {
		if err := testValkey.Terminate(ctx); err != nil {
			log.Printf("storage tests: terminate valkey: %v", err)
		}
	}()
	return m.Run()
}

// freshDSN creates a new database named after the test with a random
// suffix (testinfra.UniqueDatabaseName, so the test can run again in the same
// process with go test -count=2), applies the baseline schema to it, creates
// the given tenants (API keys, flows and rules reference a tenants row) and
// returns its DSN. Each call gives a new database. It skips the test under
// -short and where Docker is not reachable.
func freshDSN(t *testing.T, tenants ...string) string {
	t.Helper()
	if testing.Short() {
		t.Skip("needs Docker; skipped under -short")
	}
	testinfra.SkipWithoutDocker(t)
	ctx := t.Context()
	dsn, err := testPG.NewDatabase(ctx, testinfra.UniqueDatabaseName(t.Name()))
	if err != nil {
		t.Fatalf("create database: %v", err)
	}
	if err := migrate.Apply(ctx, dsn, postgres.FS); err != nil {
		t.Fatalf("apply baseline: %v", err)
	}
	if len(tenants) > 0 {
		conn, err := pgx.Connect(ctx, dsn)
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
		if err := testinfra.EnsureTenants(ctx, conn, tenants...); err != nil {
			t.Fatalf("create tenants: %v", err)
		}
	}
	return dsn
}

// freshPool returns a pool on a fresh database with the given tenants (see
// freshDSN). The pool is closed when the test ends.
func freshPool(t *testing.T, tenants ...string) *pgxpool.Pool {
	t.Helper()
	return openPool(t, freshDSN(t, tenants...))
}

// openPool opens a pool on dsn that is closed when the test ends.
func openPool(t *testing.T, dsn string) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.New(t.Context(), dsn)
	if err != nil {
		t.Fatalf("open pool: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// valkeyAddr returns the address of the package's Valkey container. It
// skips the test under -short and where Docker is not reachable.
func valkeyAddr(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("needs Docker; skipped under -short")
	}
	testinfra.SkipWithoutDocker(t)
	return testValkey.Addr
}
