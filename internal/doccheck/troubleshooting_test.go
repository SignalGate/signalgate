package doccheck

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/server/dataplane"
	"github.com/SignalGate/signalgate/internal/server/middleware"
)

func troubleshooting(t testing.TB) string { return read(t, "docs/troubleshooting.md") }

// integrationRows returns the row text of every integration fixture of
// testdata/contract/dataplane.
func integrationRows(t testing.TB) []string {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(repoRoot(t), "testdata", "contract", "dataplane", "integration-*.v1.json"))
	if err != nil || len(matches) == 0 {
		t.Fatalf("no integration fixtures: %v", err)
	}
	var out []string
	for _, m := range matches {
		var f struct {
			Row string `json:"row"`
		}
		rel, _ := filepath.Rel(repoRoot(t), m)
		if err := json.Unmarshal([]byte(read(t, filepath.ToSlash(rel))), &f); err != nil || f.Row == "" {
			t.Fatalf("%s: no row: %v", rel, err)
		}
		out = append(out, f.Row)
	}
	sort.Strings(out)
	return out
}

// TestTroubleshooting_IntegrationRows: the integration table has one row
// per integration fixture, keyed by the fixture's row text in its first
// column, and every other first cell is one of the two mistakes the server
// cannot answer (the client's base_url and the page's missing script).
func TestTroubleshooting_IntegrationRows(t *testing.T) {
	doc := troubleshooting(t)
	start := strings.Index(doc, "\n## Integration mistakes\n")
	end := strings.Index(doc, "\n## Operational problems\n")
	if start < 0 || end < start {
		t.Fatal("docs/troubleshooting.md has no Integration mistakes section before Operational problems")
	}
	rows := tableRows(doc[start:end])
	if len(rows) < 2 || !slices.Equal(rows[0], []string{"Mistake", "Symptom", "Code or status", "Message", "Fix"}) {
		t.Fatalf("the integration table's header is %q", rows)
	}
	first := map[string]int{}
	for _, r := range rows[1:] {
		first[r[0]]++
	}
	for _, row := range integrationRows(t) {
		if n := first[code(row)]; n != 1 {
			t.Errorf("the integration table has %d rows for the fixture row %q (want 1, its first cell `%s`)", n, row, row)
		}
		delete(first, code(row))
	}
	if len(first) != 2 {
		t.Errorf("the integration table's other rows are %v; want the base_url row and the page row", first)
	}
}

// pinnedMessages are the texts the page must quote exactly: the server's
// integration messages, the envelope hints of every public code and the
// clients' base_url hint.
func pinnedMessages(t testing.TB) map[string]string {
	t.Helper()
	out := map[string]string{
		"dataplane.MsgAPIVersionUnsupported": dataplane.MsgAPIVersionUnsupported,
		"middleware.MsgExpectedAPIKey":       middleware.MsgExpectedAPIKey,
	}
	seen := map[string]bool{}
	for _, c := range envelope.Codes() {
		pub := envelope.PublicCode(c)
		if seen[pub] {
			continue
		}
		seen[pub] = true
		out["envelope.Message("+pub+")"] = envelope.Message(pub)
	}
	out["envelope.Message(other)"] = envelope.Message("")
	hints := map[string]string{
		"clients/go/signalgate.go":                                    `(?m)^const BaseURLHint = "([^"]+)"$`,
		"clients/python/signalgate_oss/_constants.py":                 `(?m)^BASE_URL_HINT = "([^"]+)"$`,
		"clients/node/src/constants.ts":                               `(?m)^export const BASE_URL_HINT = "([^"]+)";$`,
		"clients/java/src/main/java/ai/signalgate/oss/Constants.java": `(?m)^    public static final String BASE_URL_HINT = "([^"]+)";$`,
		"clients/php/src/Constants.php":                               `(?m)^    public const BASE_URL_HINT = '([^']+)';$`,
		"clients/dotnet/src/SignalGate.Oss/Constants.cs":              `(?m)^    public const string BaseUrlHint = "([^"]+)";$`,
	}
	for file, rx := range hints {
		m := regexp.MustCompile(rx).FindStringSubmatch(read(t, file))
		if m == nil {
			t.Fatalf("%s has no base_url hint constant", file)
		}
		out[file+" hint"] = m[1]
	}
	return out
}

// TestTroubleshooting_QuotesTheMessages: each pinned message appears in
// the page exactly once, as written in the code, and the six clients
// share one hint.
func TestTroubleshooting_QuotesTheMessages(t *testing.T) {
	doc := troubleshooting(t)
	msgs := pinnedMessages(t)
	var hints []string
	for name, m := range msgs {
		if strings.HasSuffix(name, " hint") {
			hints = append(hints, m)
			continue
		}
		if n := strings.Count(doc, m); n != 1 {
			t.Errorf("docs/troubleshooting.md quotes %s (%q) %d times, want once", name, m, n)
		}
	}
	if len(hints) != 6 || slices.ContainsFunc(hints, func(h string) bool { return h != hints[0] }) {
		t.Fatalf("the clients' base_url hints differ: %q", hints)
	}
	if n := strings.Count(doc, hints[0]); n != 1 {
		t.Errorf("docs/troubleshooting.md quotes the clients' base_url hint (%q) %d times, want once", hints[0], n)
	}
	if len(msgs) < 9 {
		t.Fatalf("only %d messages pinned", len(msgs))
	}
}
