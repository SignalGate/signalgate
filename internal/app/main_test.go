// Tests of the serve, worker and migrate roles against real services.
//
// TestMain boots one Postgres, one Valkey and one ClickHouse container for
// the package. Each test that starts the server gets its own Postgres
// database, which serveEnv migrates as signalgate migrate would (serve
// never migrates; it refuses an unmigrated database), and its own keyring
// directory with the envelopetest deployment key, so the tests seal real
// sgo1 envelopes for it. A test that needs ClickHouse uses a database of its
// own on the shared server, migrated by RunMigrate (or not, to test the
// refusal); a test that raises a memory-limit error (ClickHouse counts it in
// system.errors until it restarts, and the status reports it) starts a
// ClickHouse of its own, so the shared server's status stays healthy. Where Docker is not
// reachable (testinfra.ProbeDocker), TestMain starts no container and these
// tests skip; CI's skip budget fails a run in which they skip, so they stay
// part of the green build. `go test -short` skips them and starts no
// container.
//
// The tests never read the gitignored collector/browser/dist/ and previous/:
// TestMain gives serve an empty collector bundle (no build embedded), and a
// test that needs a build or a malformed one sets it with withBundle. So a
// stray file in previous/ (Finder's .DS_Store), which serve refuses at boot,
// fails no test here; `signalgate version --require-collector` is the check
// that refuses it.
package app

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"testing"

	"github.com/SignalGate/signalgate/collector/browser"
	"github.com/SignalGate/signalgate/internal/testinfra"
)

var (
	testPG     *testinfra.Postgres
	testValkey *testinfra.Valkey
	testCH     *testinfra.ClickHouse
)

func TestMain(m *testing.M) {
	testing.Init()
	flag.Parse()
	collectorBundle = func() (*browser.Bundle, error) { return &browser.Bundle{}, nil }
	// -short starts no container, and neither does a fresh-role child
	// (TestFreshRoles_ExportTheZeroSeries): its parent's services reach it
	// through the environment.
	if testing.Short() || os.Getenv(freshRoleEnv) != "" {
		os.Exit(m.Run())
	}
	// Without Docker the tests that need a container skip (freshDatabase
	// and chDatabaseName), and the others run.
	if err := testinfra.ProbeDocker(); err != nil {
		log.Printf("app tests: %v (%s)", err, testinfra.NoDockerReason)
		os.Exit(m.Run())
	}
	os.Exit(runWithServices(m))
}

func runWithServices(m *testing.M) int {
	ctx := context.Background()
	var err error
	testPG, err = testinfra.StartPostgres(ctx)
	if err != nil {
		log.Printf("app tests: %v (Docker is required; use -short to skip these tests)", err)
		return 1
	}
	defer func() {
		if err := testPG.Terminate(ctx); err != nil {
			log.Printf("app tests: terminate postgres: %v", err)
		}
	}()
	testValkey, err = testinfra.StartValkey(ctx)
	if err != nil {
		log.Printf("app tests: %v (Docker is required; use -short to skip these tests)", err)
		return 1
	}
	defer func() {
		if err := testValkey.Terminate(ctx); err != nil {
			log.Printf("app tests: terminate valkey: %v", err)
		}
	}()
	testCH, err = testinfra.StartClickHouse(ctx)
	if err != nil {
		log.Printf("app tests: %v (Docker is required; use -short to skip these tests)", err)
		return 1
	}
	defer func() {
		if err := testCH.Terminate(ctx); err != nil {
			log.Printf("app tests: terminate clickhouse: %v", err)
		}
	}()
	code := m.Run()
	// Not through log: a test may have routed it into slog.
	fmt.Fprintf(os.Stderr, "app tests: %d answers of real listeners checked against the API document\n", validatedAnswers.Load())
	return code
}
