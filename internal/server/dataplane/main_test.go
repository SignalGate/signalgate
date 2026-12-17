package dataplane

import (
	"fmt"
	"os"
	"testing"
)

// TestMain prints how many requests the harness checked against the API
// document (request and answer).
func TestMain(m *testing.M) {
	code := m.Run()
	fmt.Fprintf(os.Stderr, "dataplane tests: %d requests and their answers checked against the API document\n", checkedRequests.Load())
	os.Exit(code)
}
