package sink

import (
	"bufio"
	"os"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/google/uuid"

	"github.com/SignalGate/signalgate/internal/model"
)

// analyticsQuery is one named query of docs/analytics.sql.
type analyticsQuery struct {
	name  string
	takes []string // the parameters its "-- Takes" line names
	sql   string   // without the closing semicolon
}

var (
	analyticsName  = regexp.MustCompile(`^-- name: ([a-z_]+)$`)
	analyticsTakes = regexp.MustCompile(`^-- Takes (.+)\.$`)
	analyticsParam = regexp.MustCompile(`\{([a-z_]+):[^}]+\}`)
)

// parseAnalytics splits docs/analytics.sql the way its header says: each
// query starts with a "-- name:" line and ends with the first line that
// ends in a semicolon.
func parseAnalytics(t *testing.T) []analyticsQuery {
	t.Helper()
	f, err := os.Open("../../docs/analytics.sql")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []analyticsQuery
	var cur *analyticsQuery
	var body []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := sc.Text()
		if m := analyticsName.FindStringSubmatch(l); m != nil {
			if cur != nil {
				t.Fatalf("query %s has no closing semicolon before %s", cur.name, m[1])
			}
			cur, body = &analyticsQuery{name: m[1]}, nil
			continue
		}
		if cur == nil {
			continue
		}
		if m := analyticsTakes.FindStringSubmatch(l); m != nil {
			for _, p := range regexp.MustCompile(`, | and `).Split(m[1], -1) {
				cur.takes = append(cur.takes, strings.TrimSpace(p))
			}
		}
		body = append(body, l)
		if strings.HasSuffix(strings.TrimSpace(l), ";") {
			cur.sql = strings.TrimSuffix(strings.TrimSpace(strings.Join(body, "\n")), ";")
			out = append(out, *cur)
			cur = nil
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if cur != nil {
		t.Fatalf("query %s has no closing semicolon", cur.name)
	}
	return out
}

// TestAnalyticsQueries: every named query of docs/analytics.sql runs on a
// migrated ClickHouse holding seeded checks and events, with the query
// parameters its "-- Takes" line names (and exactly those), and the
// verdict mix of the seed is the known count.
func TestAnalyticsQueries(t *testing.T) {
	queries := parseAnalytics(t)
	if len(queries) < 8 {
		t.Fatalf("docs/analytics.sql has %d named queries", len(queries))
	}
	seen := map[string]bool{}
	for _, q := range queries {
		if seen[q.name] {
			t.Errorf("two queries named %s", q.name)
		}
		seen[q.name] = true
		var used []string
		for _, m := range analyticsParam.FindAllStringSubmatch(q.sql, -1) {
			if !slices.Contains(used, m[1]) {
				used = append(used, m[1])
			}
		}
		takes := slices.Clone(q.takes)
		sort.Strings(used)
		sort.Strings(takes)
		if !slices.Equal(used, takes) {
			t.Errorf("%s: its Takes line names %v; the query uses %v", q.name, takes, used)
		}
	}

	ch := requireClickHouse(t)
	ctx := t.Context()
	db := freshDatabase(t, ch)
	s := newTestSink(t, ctx, ch, db)
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	ts := at.Format("2006-01-02T15:04:05.000Z")
	ruleBlock, ruleShadow := uuid.NewString(), uuid.NewString()
	check := func(tenant, method, verdict string, rules []string, envelopeError string) {
		e := &model.Event{IP: "198.51.100.7", Method: method, TenantID: tenant, Timestamp: ts, UserID: "user-1",
			EnvelopeError: envelopeError, GPURenderer: "ANGLE (Test)", Verdict: verdict, Rules: rules,
			ProcessingTimeUS: 900, CheckID: uuid.Must(uuid.NewV7())}
		s.SendCheck(e)
	}
	// Tenant an-acme, method signup: 6 allow (one with a broken envelope),
	// 2 block, 2 dry_run_block. Another method and another tenant must not
	// count.
	for i := 0; i < 5; i++ {
		check("an-acme", "signup", "allow", nil, "")
	}
	check("an-acme", "signup", "allow", nil, "ENVELOPE_DECRYPT_FAILED")
	check("an-acme", "signup", "block", []string{ruleBlock}, "")
	check("an-acme", "signup", "block", []string{ruleBlock}, "")
	check("an-acme", "signup", "dry_run_block", []string{ruleShadow}, "")
	check("an-acme", "signup", "dry_run_block", []string{ruleShadow}, "")
	check("an-acme", "login", "allow", nil, "")
	check("an-globex", "signup", "block", []string{ruleBlock}, "")
	for i := 0; i < 4; i++ {
		s.SendEvent(&model.Event{IP: "198.51.100.7", Method: "signup", TenantID: "an-acme", Timestamp: ts, UserID: "user-1", GPURenderer: "ANGLE (Test)"})
	}
	s.SendEvent(&model.Event{IP: "198.51.100.7", Method: "signup_verified", TenantID: "an-acme", Timestamp: ts, UserID: "user-1", GPURenderer: "ANGLE (Test)"})
	closeSink(t, s)

	conn, err := ch.OpenDatabase(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	params := clickhouse.Parameters{
		"tenant":         "an-acme",
		"since":          at.Add(-time.Hour).Format("2006-01-02 15:04:05"),
		"until":          at.Add(time.Hour).Format("2006-01-02 15:04:05"),
		"method":         "signup",
		"bucket_minutes": "60",
		"verdict":        "block",
		"field":          "gpu_renderer",
		"user_id":        "",
		"rows":           "10",
		"rule_ids":       "['" + ruleBlock + "','" + ruleShadow + "']",
	}
	qctx := clickhouse.Context(ctx, clickhouse.WithParameters(params))
	results := map[string][][]any{}
	for _, q := range queries {
		rows, err := conn.Query(qctx, q.sql)
		if err != nil {
			t.Errorf("%s: %v", q.name, err)
			continue
		}
		var got [][]any
		for rows.Next() {
			types := rows.ColumnTypes()
			dest := make([]any, len(types))
			for i, ct := range types {
				dest[i] = reflect.New(ct.ScanType()).Interface()
			}
			if err := rows.Scan(dest...); err != nil {
				t.Errorf("%s: scan: %v", q.name, err)
				break
			}
			row := make([]any, len(dest))
			for i, d := range dest {
				row[i] = reflect.ValueOf(d).Elem().Interface()
			}
			got = append(got, row)
		}
		if err := rows.Err(); err != nil {
			t.Errorf("%s: %v", q.name, err)
		}
		rows.Close()
		results[q.name] = got
	}
	// The verdict mix of the seed: login has 1 allow; signup 6 allow, 2
	// block and 2 dry_run_block.
	want := [][]any{
		{"login", "allow", uint64(1), float64(1)},
		{"signup", "allow", uint64(6), 0.6},
		{"signup", "block", uint64(2), 0.2},
		{"signup", "dry_run_block", uint64(2), 0.2},
	}
	if mix := results["verdict_mix"]; !reflect.DeepEqual(mix, want) {
		t.Errorf("verdict_mix = %v, want %v", mix, want)
	}
	for name, rows := range results {
		if len(rows) == 0 {
			t.Errorf("%s returned no row on the seed", name)
		}
	}
}
