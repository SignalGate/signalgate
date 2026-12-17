// Integration tests of the ClickHouse sink against a real server.
//
// TestMain boots one ClickHouse container for the package. Each test that
// stores rows migrates a database of its own (freshDatabase: the embedded
// schema of migrations/clickhouse applied the way signalgate migrate does,
// under a name with a random suffix), so the tests can run again in the same
// process (go test -count=2). Where Docker is not reachable
// (testinfra.ProbeDocker), TestMain starts no container and these tests
// skip; CI's skip budget fails a run in which they skip, so they stay part
// of the green build. `go test -short` skips them and starts no container.
// Either way the column and row-builder tests still run.
package sink

import (
	"context"
	"flag"
	"log"
	"os"
	"testing"

	"github.com/SignalGate/signalgate/internal/testinfra"
)

var testCH *testinfra.ClickHouse

func TestMain(m *testing.M) {
	testing.Init()
	flag.Parse()
	if testing.Short() {
		os.Exit(m.Run())
	}
	if err := testinfra.ProbeDocker(); err != nil {
		log.Printf("sink tests: %v (%s)", err, testinfra.NoDockerReason)
		os.Exit(m.Run())
	}
	os.Exit(runWithClickHouse(m))
}

func runWithClickHouse(m *testing.M) int {
	ctx := context.Background()
	var err error
	testCH, err = testinfra.StartClickHouse(ctx)
	if err != nil {
		log.Printf("sink tests: %v (Docker is required; use -short to skip these tests)", err)
		return 1
	}
	defer func() {
		if err := testCH.Terminate(ctx); err != nil {
			log.Printf("sink tests: terminate clickhouse: %v", err)
		}
	}()
	return m.Run()
}

// freshDatabase creates and migrates a database of the test's own on the
// package's server (testinfra.UniqueDatabaseName: the test name and a
// random suffix, so a second run in the same process gets a new, empty
// one) and returns its name.
func freshDatabase(t *testing.T, ch *testinfra.ClickHouse) string {
	t.Helper()
	db := testinfra.UniqueDatabaseName(t.Name())
	if err := ch.Migrate(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	return db
}

// requireClickHouse returns the package's ClickHouse server, or skips the
// test under -short and where Docker is not reachable.
func requireClickHouse(t *testing.T) *testinfra.ClickHouse {
	t.Helper()
	if testing.Short() {
		t.Skip("needs Docker; skipped under -short")
	}
	testinfra.SkipWithoutDocker(t)
	return testCH
}
