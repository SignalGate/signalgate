package testinfra

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
)

// maxDatabaseNameBytes is the longest database name UniqueDatabaseName
// returns: Postgres's identifier limit (NAMEDATALEN - 1). ClickHouse takes
// longer names.
const maxDatabaseNameBytes = 63

// UniqueDatabaseName returns a database name for the test named testName
// (t.Name()) that no other test, and no earlier run of the same test,
// uses on the server: "t_", the test name in lower case with every byte
// outside [a-z0-9_] replaced by "_" and cut to fit, then "_" and eight
// random hex digits, at most 63 bytes in all. So a test that runs again in
// the same process (go test -count=2), a subtest whose name repeats, or two
// tests whose names share a long prefix each get a fresh, empty database.
// The name is a plain identifier, valid for Postgres (NewDatabase) and
// ClickHouse.
func UniqueDatabaseName(testName string) string {
	var b strings.Builder
	b.WriteString("t_")
	for _, c := range []byte(strings.ToLower(testName)) {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	const suffixBytes = 4
	name := b.String()
	if room := maxDatabaseNameBytes - 1 - 2*suffixBytes; len(name) > room {
		name = name[:room]
	}
	suffix := make([]byte, suffixBytes)
	_, _ = rand.Read(suffix) // never fails (crypto/rand, Go 1.24 and later)
	return name + "_" + hex.EncodeToString(suffix)
}
