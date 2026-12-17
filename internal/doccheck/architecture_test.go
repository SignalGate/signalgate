package doccheck

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
)

// archDoc is docs/ARCHITECTURE.md.
func archDoc(t testing.TB) string { return read(t, "docs/ARCHITECTURE.md") }

// short writes a duration the way the documents do: 20m, 96h, 1h30m, 90s.
func short(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// days writes a whole number of days as the bounds do: 30d, 90d.
func days(d time.Duration) string {
	if d%(24*time.Hour) != 0 {
		return short(d)
	}
	return fmt.Sprintf("%dd", d/(24*time.Hour))
}

func num(f float64) string { return strconv.FormatFloat(f, 'g', -1, 64) }

// count writes an integer bound: 1e6 for a whole million and up.
func count(n int) string {
	if n >= 1_000_000 && n%1_000_000 == 0 {
		return fmt.Sprintf("%de6", n/1_000_000)
	}
	return strconv.Itoa(n)
}

func code(s string) string { return "`" + s + "`" }

// defaultsBlock parses the table between the defaults delimiters of section
// 3.21: field -> {default, bound}.
func defaultsBlock(t *testing.T) (map[string][2]string, []string) {
	t.Helper()
	doc := section(t, archDoc(t), "3.21")
	begin, end := strings.Index(doc, "<!-- defaults:begin -->"), strings.Index(doc, "<!-- defaults:end -->")
	if begin < 0 || end < begin {
		t.Fatal("section 3.21 has no <!-- defaults:begin --> ... <!-- defaults:end --> block")
	}
	rows := tableRows(doc[begin:end])
	if len(rows) < 2 || !slices.Equal(rows[0], []string{"field", "default", "bound"}) {
		t.Fatalf("the defaults block's header is %q", rows)
	}
	out := map[string][2]string{}
	var order []string
	for _, r := range rows[1:] {
		if len(r) != 3 {
			t.Fatalf("a defaults row with %d cells: %q", len(r), r)
		}
		f := strings.Trim(r[0], "`")
		if _, dup := out[f]; dup {
			t.Errorf("the defaults block lists %s twice", f)
		}
		out[f] = [2]string{r[1], r[2]}
		order = append(order, f)
	}
	return out, order
}

// TestArchitecture_FlowDefaults: the defaults block of section 3.21 is the
// defaults and bounds of internal/core/flowspec, field by field, and lists
// exactly the spec's keys plus enabled.
func TestArchitecture_FlowDefaults(t *testing.T) {
	block, order := defaultsBlock(t)

	var want []string
	for _, k := range flowspec.Keys() {
		if k != "name" && k != "tenant_id" {
			want = append(want, k)
		}
	}
	want = append(want, "enabled")
	got := append([]string(nil), order...)
	sort.Strings(got)
	sort.Strings(want)
	if !slices.Equal(got, want) {
		t.Errorf("the defaults block lists %v; the spec's keys and enabled are %v", got, want)
	}

	var strategies []string
	for _, s := range flowspec.Strategies() {
		strategies = append(strategies, code(string(s)))
	}
	medium := len(flowspec.DefaultIncludedFields())
	expect := map[string][2]string{
		"strategy": {code(string(flowspec.DefaultStrategy)), "a registered strategy: " + strings.Join(strategies, " | ")},
		"schedule": {code(short(flowspec.DefaultSchedule)), short(flowspec.MinSchedule) + "–" + short(flowspec.MaxSchedule)},
		"wall_clock_budget": {
			fmt.Sprintf("%s at the default `schedule`; otherwise `min(0.75 × schedule, schedule − 30s)`, clamped to [%s, %s], derived after `schedule`",
				code(short(flowspec.DefaultWallClockBudget(flowspec.DefaultSchedule))), short(flowspec.MinWallClockBudget), short(flowspec.MaxWallClockBudget)),
			fmt.Sprintf("[%s, %s], and `wall_clock_budget` + %s < `schedule`", short(flowspec.MinWallClockBudget), short(flowspec.MaxWallClockBudget), short(flowspec.PersistWindow)),
		},
		"included_fields": {
			fmt.Sprintf("the %d fields of the medium flow (section 3.22); none for `cube`", medium),
			fmt.Sprintf("non-empty, ≤ %d, every name a `minable` field of the field table (else 400 `FIELD_NOT_MINABLE`), no name twice; `cube`: required, ≤ %d", flowspec.MaxIncludedFields, flowspec.MaxCubeFields),
		},
		"rule_lifespan": {
			fmt.Sprintf("1.5 × `schedule`, clamped to [%s, %s]", short(flowspec.DefaultRuleLifespan(flowspec.MinSchedule)), days(flowspec.MaxRuleLifespan)),
			fmt.Sprintf("[`schedule`, %s]", days(flowspec.MaxRuleLifespan)),
		},
		"analysis_window":         {code(short(flowspec.DefaultAnalysisWindow)), fmt.Sprintf("(0, `CH_RETENTION_DAYS`]; (0, %s] when `CH_RETENTION_DAYS=0`", days(flowspec.MaxAnalysisWindowWithoutRetention))},
		"conversion_threshold":    {code(num(flowspec.DefaultConversionThreshold)), fmt.Sprintf("[%s, %s]", num(flowspec.MinConversionThreshold), num(flowspec.MaxConversionThreshold))},
		"min_num_el_in_group":     {code(count(flowspec.DefaultMinNumElInGroup)), fmt.Sprintf("[%s, %s]", count(flowspec.MinMinNumElInGroup), count(flowspec.MaxMinNumElInGroup))},
		"max_itemset_size":        {code(count(flowspec.DefaultMaxItemsetSize)), fmt.Sprintf("[%d, %d]", flowspec.MinMaxItemsetSize, flowspec.MaxMaxItemsetSize)},
		"max_divisions_per_field": {code(count(flowspec.DefaultMaxDivisionsPerField)), fmt.Sprintf("[%d, %d]", flowspec.MinMaxDivisionsPerField, flowspec.MaxMaxDivisionsPerField)},
		"inner_pool_size":         {code(count(flowspec.DefaultInnerPoolSize)), fmt.Sprintf("[%d, %d]", flowspec.MinInnerPoolSize, flowspec.MaxInnerPoolSize)},
		"max_num_rules_flow":      {code(count(flowspec.DefaultMaxNumRulesFlow)), fmt.Sprintf("[%d, %d]", flowspec.MinMaxNumRulesFlow, flowspec.MaxMaxNumRulesFlow)},
		"max_blocked_fraction":    {code(num(flowspec.DefaultMaxBlockedFraction)), fmt.Sprintf("[%s, %s]", num(flowspec.MinMaxBlockedFraction), num(flowspec.MaxMaxBlockedFraction))},
		"action":                  {code(string(flowspec.DefaultAction)), "`block` | `dry_run_block`"},
		"priority":                {code(strconv.Itoa(flowspec.DefaultPriority)), fmt.Sprintf("%d–%d", flowspec.MinPriority, flowspec.MaxPriority)},
		"enabled":                 {code(strconv.FormatBool(flowspec.DefaultEnabled)), "`true` | `false`"},
		"method":                  {"required", fmt.Sprintf("≤ %d characters of valid UTF-8, trimmed, ≠ `target_method`; immutable after create", flowspec.MaxMethodLength)},
		"target_method":           {"required", fmt.Sprintf("≤ %d characters of valid UTF-8, trimmed, ≠ `method`", flowspec.MaxMethodLength)},
	}
	for f, w := range expect {
		g, ok := block[f]
		if !ok {
			continue // reported above
		}
		if g[0] != w[0] {
			t.Errorf("%s: the block's default is %q; internal/core/flowspec gives %q", f, g[0], w[0])
		}
		if g[1] != w[1] {
			t.Errorf("%s: the block's bound is %q; internal/core/flowspec gives %q", f, g[1], w[1])
		}
	}
	for f := range block {
		if _, ok := expect[f]; !ok {
			t.Errorf("%s: a defaults row this test does not know", f)
		}
	}

	// The action bound is what ValidateAction accepts.
	for a, ok := range map[rule.Action]bool{rule.ActionBlock: true, rule.ActionDryRunBlock: true, rule.ActionAllow: false} {
		if (flowspec.ValidateAction(a) == nil) != ok {
			t.Errorf("ValidateAction(%s) disagrees with the block's action bound", a)
		}
	}
	// The derived defaults follow the formulas the block states.
	for s := flowspec.MinSchedule; s <= flowspec.MaxSchedule; s += 7 * time.Minute {
		b := min(s*3/4, s-30*time.Second)
		b = max(flowspec.MinWallClockBudget, min(b, flowspec.MaxWallClockBudget))
		if got := flowspec.DefaultWallClockBudget(s); got != b {
			t.Fatalf("DefaultWallClockBudget(%s) = %s; the block's formula gives %s", s, got, b)
		}
		l := max(time.Hour, min(s*3/2, flowspec.MaxRuleLifespan))
		if got := flowspec.DefaultRuleLifespan(s); got != l {
			t.Fatalf("DefaultRuleLifespan(%s) = %s; the block's formula gives %s", s, got, l)
		}
	}
	// Defaults fills exactly the block's values.
	m, tm := "signup", "signup_verified"
	s := flowspec.Defaults(flowspec.FlowKey{TenantID: "t", Name: "f"}, flowspec.Partial{Method: &m, TargetMethod: &tm})
	if err := s.Validate(flowspec.Limits{RetentionDays: 30}); err != nil {
		t.Fatalf("the defaults do not validate: %v", err)
	}
	got2 := map[string]string{
		"strategy": code(string(s.Strategy)), "schedule": code(short(s.Schedule)), "analysis_window": code(short(s.AnalysisWindow)),
		"conversion_threshold": code(num(s.ConversionThreshold)), "min_num_el_in_group": code(count(s.MinNumElInGroup)),
		"max_itemset_size": code(count(s.MaxItemsetSize)), "max_divisions_per_field": code(count(s.MaxDivisionsPerField)),
		"inner_pool_size": code(count(s.InnerPoolSize)), "max_num_rules_flow": code(count(s.MaxNumRulesFlow)),
		"max_blocked_fraction": code(num(s.MaxBlockedFraction)), "action": code(string(s.Action)), "priority": code(strconv.Itoa(s.Priority)),
	}
	for f, v := range got2 {
		if block[f][0] != v {
			t.Errorf("%s: Defaults fills %s, the block says %s", f, v, block[f][0])
		}
	}
	if s.WallClockBudget != flowspec.DefaultWallClockBudget(flowspec.DefaultSchedule) || len(s.IncludedFields) != medium {
		t.Errorf("Defaults fills a budget of %s and %d fields", s.WallClockBudget, len(s.IncludedFields))
	}
}

// dispatched returns the subcommands cmd/signalgate's run dispatches, in
// their order.
func dispatched(t testing.TB) []string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filepath.Join(repoRoot(t), "cmd", "signalgate", "main.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	ast.Inspect(f, func(n ast.Node) bool {
		fd, ok := n.(*ast.FuncDecl)
		if !ok || fd.Name.Name != "run" {
			return true
		}
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			cc, ok := n.(*ast.CaseClause)
			if !ok {
				return true
			}
			for _, e := range cc.List {
				if lit, ok := e.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					s, _ := strconv.Unquote(lit.Value)
					if !strings.HasPrefix(s, "-") {
						out = append(out, s)
					}
				}
			}
			return true
		})
		return false
	})
	if len(out) == 0 {
		t.Fatal("no subcommand found in the dispatch of cmd/signalgate/main.go")
	}
	return out
}

var (
	sectionRef    = regexp.MustCompile(`(?i)\bsections?\s+([0-9]+[a-z]?(?:\.[0-9]+)?(?:(?:,\s*|\s+and\s+|\s+or\s+|\s+to\s+|\s*[–-]\s*)[0-9]+[a-z]?(?:\.[0-9]+)?)*)`)
	sectionNumRef = regexp.MustCompile(`[0-9]+[a-z]?(?:\.[0-9]+)?`)
	adrRef        = regexp.MustCompile(`\bADR-([0-9]+)\b`)
)

// TestDocs_SectionReferencesResolve: every "section N" or "sections N.M to
// N.K" in the documents' prose, and every ADR-N, names a section of
// docs/ARCHITECTURE.md that exists (the guides have no numbered sections of
// their own).
func TestDocs_SectionReferencesResolve(t *testing.T) {
	src := archDoc(t)
	have := map[string]bool{}
	adrs := map[string]bool{}
	for _, h := range headings(src) {
		if m := sectionNumber.FindStringSubmatch(h.text); m != nil {
			have[m[1]] = true
		}
		if m := adrRef.FindStringSubmatch(h.text); m != nil {
			adrs[m[1]] = true
		}
	}
	refs := 0
	for _, f := range proseDocs(t) {
		for _, l := range lines(read(t, f)) {
			if l.inCode {
				continue
			}
			text := codeSpan.ReplaceAllString(l.text, "")
			for _, m := range sectionRef.FindAllStringSubmatch(text, -1) {
				for _, n := range sectionNumRef.FindAllString(m[1], -1) {
					refs++
					if !have[n] {
						t.Errorf("%s:%d names section %s, which docs/ARCHITECTURE.md does not have (%q)", f, l.no, n, strings.TrimSpace(l.text))
					}
				}
			}
			if f != "docs/ARCHITECTURE.md" {
				continue
			}
			for _, m := range adrRef.FindAllStringSubmatch(text, -1) {
				if !adrs[m[1]] {
					t.Errorf("%s:%d names ADR-%s, which section 5 does not have", f, l.no, m[1])
				}
			}
		}
	}
	if refs < 100 {
		t.Fatalf("only %d section references found", refs)
	}
	t.Logf("%d section references", refs)
}

var memLimit = regexp.MustCompile(`(?m)^\s+mem_limit: (?:\$\{[A-Z_]+:-)?([0-9]+)([mg])\}?\s*$`)

// TestDocs_ComposeMemoryTotal: the README, section 1 and section 8.4 give
// the sum of compose.yml's default memory limits.
func TestDocs_ComposeMemoryTotal(t *testing.T) {
	total := 0
	for _, m := range memLimit.FindAllStringSubmatch(read(t, "compose.yml"), -1) {
		n, _ := strconv.Atoi(m[1])
		if m[2] == "g" {
			n *= 1024
		}
		total += n
	}
	if total == 0 {
		t.Fatal("compose.yml sets no memory limit")
	}
	want := fmt.Sprintf("%d,%03d MiB", total/1000, total%1000)
	for _, f := range []string{"README.md", "docs/ARCHITECTURE.md", "docs/self-hosting.md"} {
		if !strings.Contains(read(t, f), want) {
			t.Errorf("%s does not give the compose memory total, %s", f, want)
		}
	}
}
