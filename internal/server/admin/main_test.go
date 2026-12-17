package admin

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"testing"
)

// TestMain keeps the handlers' INFO lines out of the test output, and
// prints how many requests the harness checked against the API document
// (request and answer).
func TestMain(m *testing.M) {
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	code := m.Run()
	fmt.Fprintf(os.Stderr, "admin tests: %d requests and their answers checked against the API document\n", checkedRequests.Load())
	os.Exit(code)
}
