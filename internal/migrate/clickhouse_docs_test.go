package migrate_test

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/migrate"
	chschema "github.com/SignalGate/signalgate/migrations/clickhouse"
)

// docSQL returns the statements of the first ```sql block after marker in
// the document at path (relative to this package): comments dropped, one
// statement per line that ends in a semicolon.
func docSQL(t *testing.T, path, marker string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	doc := string(raw)
	i := strings.Index(doc, marker)
	require.GreaterOrEqual(t, i, 0, "%s has no %q", path, marker)
	m := regexp.MustCompile("(?s)```sql\n(.*?)\n\\s*```").FindStringSubmatch(doc[i:])
	require.NotNil(t, m, "%s has no sql block after %q", path, marker)
	var stmts, cur []string
	for _, l := range strings.Split(m[1], "\n") {
		if j := strings.Index(l, "--"); j >= 0 {
			l = l[:j]
		}
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		cur = append(cur, l)
		if strings.HasSuffix(l, ";") {
			stmts = append(stmts, strings.TrimSuffix(strings.Join(cur, " "), ";"))
			cur = nil
		}
	}
	require.Empty(t, cur, "a statement without its semicolon")
	return stmts
}

// TestCheckClickHouse_AcceptsTheDocumentedHandApply: with
// CH_MANAGE_SCHEMA=false an operator applies the schema by hand. The
// statements the self-hosting guide and ARCHITECTURE section 10a give for
// recording its version, run after the statements of 000001_init.up.sql,
// leave a database that CheckClickHouse (what serve and worker run at boot)
// accepts at this build's version.
func TestCheckClickHouse_AcceptsTheDocumentedHandApply(t *testing.T) {
	cases := map[string]struct {
		stmts     []string
		qualified bool // the statements name the database signalgate
	}{
		"self-hosting guide": {docSQL(t, "../../docs/self-hosting.md", "**Applying the ClickHouse schema yourself.**"), true},
		"architecture 10a":   {docSQL(t, "../../docs/ARCHITECTURE.md", "**`CH_MANAGE_SCHEMA=false`**"), false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			db, target := chDatabase(t)
			require.NoError(t, ch.ApplySchema(t.Context(), db, chschema.FS, chschema.InitFile))
			conn, err := ch.OpenDatabase(t.Context(), db)
			require.NoError(t, err)
			defer func() { _ = conn.Close() }()
			require.NotEmpty(t, c.stmts)
			for _, s := range c.stmts {
				if c.qualified {
					s = strings.ReplaceAll(s, "signalgate.", db+".")
					s = strings.ReplaceAll(s, "EXISTS signalgate", "EXISTS "+db)
					require.NotContains(t, s, "signalgate", "a statement names the database another way")
				}
				require.NoError(t, conn.Exec(t.Context(), s), s)
			}
			state, err := migrate.CheckClickHouse(t.Context(), target, migrate.ClickHouseSchemaVersion())
			require.NoError(t, err)
			assert.Equal(t, migrate.ClickHouseSchemaVersion(), state.Version)

			// A later managed migrate reads the same version and changes
			// nothing.
			got, err := migrate.ApplyClickHouse(t.Context(), target, chschema.FS)
			require.NoError(t, err)
			assert.Equal(t, migrate.ClickHouseSchemaVersion(), got.Version)
			assert.False(t, got.Created)
		})
	}
}
