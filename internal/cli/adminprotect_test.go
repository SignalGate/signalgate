package cli

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/SignalGate/signalgate/internal/adminclient/adminclienttest"
	"github.com/SignalGate/signalgate/internal/core/flowspec"
)

// tuned gives a flow the step-level values of the tuned step of these
// tests: an analysis_window of 168h and a conversion_threshold of 0.005.
func tuned(s *flowspec.FlowSpec) {
	s.AnalysisWindow = 168 * time.Hour
	s.ConversionThreshold = 0.005
}

func tunedLive(s *flowspec.FlowSpec) { tuned(s); live(s) }

// tunedSets are tuned's values as protect's --set arguments.
var tunedSets = []string{"--set", "analysis_window=168h", "--set", "conversion_threshold=0.005"}

// withSets is a flow body with members added or replaced.
func withSets(t *testing.T, body []byte, sets map[string]any) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatal(err)
	}
	for k, v := range sets {
		m[k] = v
	}
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// TestAdmin_ProtectSetRefused: a --set key protect does not take, and a
// value of a step-level key out of its bounds, are usage errors (exit 2)
// with their exact messages, and nothing is sent. analysis_window is
// refused only when it is not above 0; a malformed value of any --set key
// is refused, a quoted value that may hold a secret as <redacted>.
func TestAdmin_ProtectSetRefused(t *testing.T) {
	f := newFakeAdmin(t)
	recipeKey := func(k string) string {
		return "--set " + k + ": the recipe sets " + k + " for each flow; to change it, use your own recipe: flows apply --recipe-file FILE"
	}
	other := func(k string) string {
		return "--set " + k + ": protect sets only conversion_threshold, min_num_el_in_group, analysis_window, max_blocked_fraction and max_num_rules_flow"
	}
	for _, c := range []struct {
		sets []string
		want string
	}{
		{[]string{"strategy=cube"}, recipeKey("strategy")},
		{[]string{"schedule=5m"}, recipeKey("schedule")},
		{[]string{"wall_clock_budget=1m"}, recipeKey("wall_clock_budget")},
		{[]string{"included_fields=timezone"}, recipeKey("included_fields")},
		// Refused before its value is read.
		{[]string{`included_fields=["timezone"`}, recipeKey("included_fields")},
		{[]string{"rule_lifespan=2h"}, "--set rule_lifespan: each flow's rule_lifespan follows its schedule (1.5 x schedule, at least 1h); to change it, use your own recipe: flows apply --recipe-file FILE"},
		{[]string{"action=block"}, "--set action: use protect live or protect shadow"},
		{[]string{"enabled=false"}, "--set enabled: use protect pause or protect resume"},
		{[]string{"priority=30"}, other("priority")},
		{[]string{"max_itemset_size=3"}, other("max_itemset_size")},
		{[]string{"name=x"}, other("name")},
		{[]string{"method=login"}, other("method")},
		{[]string{"conversion_threshold=0.01", "Priority=1"}, other("Priority")},
		{[]string{"a@b=1"}, other("<redacted>")},
		{[]string{"conversion_threshold"}, `--set "conversion_threshold": write KEY=VALUE`},
		{[]string{"=0.1"}, `--set "=0.1": write KEY=VALUE`},
		// Values out of bounds, or not of the key's type.
		{[]string{"conversion_threshold=2"}, "--set conversion_threshold: must be in [0, 1] (got 2)"},
		{[]string{"conversion_threshold=-0.1"}, "--set conversion_threshold: must be in [0, 1] (got -0.1)"},
		{[]string{"conversion_threshold=low"}, "--set conversion_threshold: must be a number"},
		{[]string{"min_num_el_in_group=5"}, "--set min_num_el_in_group: must be in [10, 1000000] (got 5)"},
		{[]string{"min_num_el_in_group=1.5"}, "--set min_num_el_in_group: must be an integer"},
		{[]string{"max_blocked_fraction=0"}, "--set max_blocked_fraction: must be in [0.01, 1] (got 0)"},
		{[]string{"max_num_rules_flow=20000"}, "--set max_num_rules_flow: must be in [1, 10000] (got 20000)"},
		{[]string{"analysis_window=0s"}, "--set analysis_window: must be above 0 (got 0s)"},
		{[]string{"analysis_window=-2h"}, "--set analysis_window: must be above 0 (got -2h0m0s)"},
		{[]string{"analysis_window=168"}, `--set analysis_window: must be a duration string such as "20m" or "96h"`},
		{[]string{"analysis_window=a@b"}, `--set analysis_window: invalid duration <redacted> (use a Go duration such as "20m" or "96h")`},
		// Every issue of the --set keys, in the spec's order; the last value
		// of a key given twice is the one checked.
		{[]string{"min_num_el_in_group=5", "conversion_threshold=2"},
			"--set conversion_threshold: must be in [0, 1] (got 2); --set min_num_el_in_group: must be in [10, 1000000] (got 5)"},
		{[]string{"conversion_threshold=0.01", "conversion_threshold=7"}, "--set conversion_threshold: must be in [0, 1] (got 7)"},
	} {
		args := []string{"protect", "--method", "otp_send", "--target", "otp_verified", "--tenant", "acme"}
		for _, s := range c.sets {
			args = append(args, "--set", s)
		}
		for _, extra := range [][]string{nil, {"--replace"}} {
			code, out, errOut := runAdmin(nil, append(args, extra...)...)
			if code != 2 || out != "" || errOut != "signalgate admin protect: "+c.want+"\n\n"+AdminUsage {
				t.Errorf("--set %v %v: exit %d, stdout %q, stderr %q\nwant the message %q", c.sets, extra, code, out, errOut, c.want)
			}
		}
	}
	if reqs := f.Requests(); len(reqs) != 0 {
		t.Errorf("a refused --set sent %+v", reqs)
	}
	// flows create and flows preview still refuse a key given twice.
	for _, args := range [][]string{
		{"flows", "create", "x-light", "--method", "m", "--target", "t", "--set", "schedule=5m", "--set", "schedule=6m"},
		{"flows", "preview", "x-light", "--set", "schedule=5m", "--set", "schedule=6m"},
	} {
		if code, _, errOut := runAdmin(nil, args...); code != 2 || !strings.Contains(errOut, "--set schedule is given twice") {
			t.Errorf("%v: exit %d, stderr %q", args[:2], code, errOut)
		}
	}
}

// TestAdmin_ProtectSet: each --set value goes into all three flows' bodies,
// the last value of a key given twice wins, and the rest of each body is
// Expand's; the closing lines are protect's.
func TestAdmin_ProtectSet(t *testing.T) {
	f := newFakeAdmin(t)
	bodies := protectBodies(t)
	var answers []fakeAnswer
	for _, b := range bodies {
		answers = append(answers, created(storedFlowView(t, "acme", b, tuned, true)))
	}
	f.On("POST", "/admin/v1/tenants/acme/flows", answers...)
	code, out, errOut := runAdmin(nil, "protect", "--method", "otp_send", "--target", "otp_verified", "--tenant", "acme",
		"--set", "conversion_threshold=0.01", "--set", "min_num_el_in_group=200", "--set", "analysis_window=168h",
		"--set", "conversion_threshold=0.005", "--set", "max_blocked_fraction=0.3", "--set", "max_num_rules_flow=500")
	if code != 0 || errOut != "" {
		t.Fatalf("protect --set: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	want := map[string]any{"conversion_threshold": 0.005, "min_num_el_in_group": 200, "analysis_window": "168h",
		"max_blocked_fraction": 0.3, "max_num_rules_flow": 500}
	reqs := f.Requests()
	if len(reqs) != 3 {
		t.Fatalf("%d requests, want 3: %+v", len(reqs), reqs)
	}
	for i, b := range bodies {
		if reqs[i].Method != "POST" || !jsonEq(t, reqs[i].Body, withSets(t, b.Body, want)) {
			t.Errorf("flow %d sent %s %s, want POST %s", i, reqs[i].Method, reqs[i].Body, withSets(t, b.Body, want))
		}
	}
	if !strings.HasPrefix(out, "created flow otp-send-light\ncreated flow otp-send-medium\ncreated flow otp-send-high\n"+
		"step otp-send is protected in shadow mode") || !strings.HasSuffix(out, "\n  signalgate admin --tenant acme protect live otp-send\n") {
		t.Errorf("protect --set printed\n%s", out)
	}

	// An analysis_window above the server's default retention, as long as
	// it is above 0, is the server's to judge: it is sent.
	f.On("POST", "/admin/v1/tenants/acme/flows", answers...)
	n := len(f.Requests())
	code, _, errOut = runAdmin(nil, "protect", "--method", "otp_send", "--target", "otp_verified", "--tenant", "acme", "--set", "analysis_window=900000h")
	if reqs := f.Requests()[n:]; code != 0 || len(reqs) != 3 || !strings.Contains(reqs[0].Body, `"analysis_window":"900000h"`) {
		t.Errorf("a long analysis_window: exit %d, stderr %q, sent %+v", code, errOut, reqs)
	}
}

// TestAdmin_ProtectSetRetention: with --set analysis_window, a light flow
// whose create the server refuses on analysis_window (a window above its
// CH_RETENTION_DAYS) stops the run: its error, then the bound, no other
// flow tried, no count line, exit 1, and -o json prints []. The same
// holds with --replace, as the server validates a create before its name.
// Any other refusal, and flows apply, try every flow.
func TestAdmin_ProtectSetRetention(t *testing.T) {
	f := newFakeAdmin(t)
	bodies := protectBodies(t)
	flowsPath := "/admin/v1/tenants/acme/flows"
	retention := apiErr(http.StatusBadRequest, "VALIDATION_FAILED", "flow spec validation failed",
		`{"field":"analysis_window","issue":"out_of_range","message":"must be in (0, 720h0m0s] (got 900h0m0s); the bound is CH_RETENTION_DAYS=30"}`)
	stop := "signalgate admin protect: analysis_window is above this server's bound (CH_RETENTION_DAYS); no other flow was tried\n"
	protect := []string{"protect", "--method", "otp_send", "--target", "otp_verified", "--tenant", "acme", "--set", "analysis_window=900h"}
	for _, extra := range [][]string{nil, {"--replace"}, {"--set", "conversion_threshold=0.005"}} {
		f.On("POST", flowsPath, retention)
		n := len(f.Requests())
		code, out, errOut := runAdmin(nil, append(protect, extra...)...)
		if code != 1 || out != "" || !strings.HasPrefix(errOut, "signalgate admin protect: flow otp-send-light: POST "+flowsPath+": 400 VALIDATION_FAILED") ||
			!strings.Contains(errOut, "\n  - analysis_window: out_of_range: must be in (0, 720h0m0s]") || !strings.HasSuffix(errOut, "\n"+stop) ||
			strings.Contains(errOut, "were not applied") || strings.Contains(errOut, "otp-send-medium") {
			t.Errorf("the retention bound %v: exit %d, stdout %q, stderr %q", extra, code, out, errOut)
		}
		if reqs := f.Requests()[n:]; len(reqs) != 1 || reqs[0].Method != "POST" || !strings.Contains(reqs[0].Body, `"name":"otp-send-light"`) {
			t.Errorf("the retention bound %v sent %+v, want the light flow's POST alone", extra, reqs)
		}
	}
	// -o json: [] on stdout.
	code, out, errOut := runAdmin(nil, append(protect, "-o", "json")...)
	if code != 1 || out != "[]\n" || !strings.HasSuffix(errOut, stop) {
		t.Errorf("the retention bound -o json: exit %d, stdout %q, stderr %q", code, out, errOut)
	}

	// Another refusal of the light flow: every flow is tried.
	var answers []fakeAnswer
	for _, b := range bodies {
		answers = append(answers, created(storedFlowView(t, "acme", b, nil, true)))
	}
	f.On("POST", flowsPath, apiErr(http.StatusBadRequest, "VALIDATION_FAILED", "flow spec validation failed", `{"field":"schedule","issue":"out_of_range"}`),
		answers[1], answers[2])
	n := len(f.Requests())
	code, out, errOut = runAdmin(nil, protect...)
	if code != 1 || !strings.Contains(errOut, "1 of 3 flows were not applied") || strings.Contains(errOut, "no other flow was tried") ||
		!strings.Contains(out, "created flow otp-send-high\n") || len(f.Requests())-n != 3 {
		t.Errorf("another refusal: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	// Without --set analysis_window: every flow is tried.
	f.On("POST", flowsPath, retention)
	n = len(f.Requests())
	code, _, errOut = runAdmin(nil, "protect", "--method", "otp_send", "--target", "otp_verified", "--tenant", "acme", "--set", "conversion_threshold=0.005")
	if code != 1 || !strings.Contains(errOut, "3 of 3 flows were not applied") || strings.Contains(errOut, "no other flow was tried") || len(f.Requests())-n != 3 {
		t.Errorf("an analysis_window refusal without --set analysis_window: exit %d, stderr %q", code, errOut)
	}
	// flows apply tries every flow.
	n = len(f.Requests())
	code, _, errOut = runAdmin(nil, "flows", "apply", "--recipe", "light-medium-high", "--method", "otp_send", "--target", "otp_verified", "--tenant", "acme")
	if code != 1 || !strings.Contains(errOut, "3 of 3 flows were not applied") || strings.Contains(errOut, "no other flow was tried") || len(f.Requests())-n != 3 {
		t.Errorf("flows apply: exit %d, stderr %q", code, errOut)
	}
}

// TestAdmin_ProtectSetRerun: a re-run with the step's --set values is
// unchanged; without them, or with others, each flow that differs fails
// with the settings tail; --replace PUTs the recipe's values with this
// command line's --set values (none: the defaults) and the flow's own
// action and enabled.
func TestAdmin_ProtectSetRerun(t *testing.T) {
	f := newFakeAdmin(t)
	bodies := protectBodies(t)
	flowsPath := "/admin/v1/tenants/acme/flows"
	protect := func(extra ...string) (int, string, string) {
		return runAdmin(nil, append([]string{"protect", "--method", "otp_send", "--target", "otp_verified", "--tenant", "acme"}, extra...)...)
	}
	f.On("POST", flowsPath, apiErr(http.StatusConflict, "CONFLICT", "the tenant has a flow named it already"))
	for _, b := range bodies {
		f.On("GET", flowsPath+"/"+b.Name, okData(storedFlowView(t, "acme", b, tunedLive, true)))
	}
	noPut := func(what string, from int) {
		t.Helper()
		for _, r := range f.Requests()[from:] {
			if r.Method == "PUT" {
				t.Errorf("%s sent %s %s", what, r.Method, r.Path)
			}
		}
	}

	// The same values, in another form (0.0050): unchanged.
	code, out, errOut := protect("--set", "conversion_threshold=0.0050", "--set", "analysis_window=168h")
	if code != 0 || !strings.HasPrefix(out, "unchanged flow otp-send-light (live)\nunchanged flow otp-send-medium (live)\nunchanged flow otp-send-high (live)\n"+
		"step otp-send is live") {
		t.Errorf("a re-run with the same values: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	noPut("a re-run with the same values", 0)

	// Without them: each flow differs in both, with the settings tail.
	tail := ": pass --replace to put the recipe's values back; its action and enabled stay, and its method cannot change " +
		"(give the same --set values to keep the step's settings; --replace without them puts the defaults back)\n"
	n := len(f.Requests())
	code, out, errOut = protect()
	for _, b := range bodies {
		line := "signalgate admin protect: flow " + b.Name + ": the tenant has this flow already, and it differs from the recipe in " +
			`analysis_window: stored "168h0m0s", recipe "96h0m0s"; conversion_threshold: stored 0.005, recipe 0.05` + tail
		if !strings.Contains(errOut, line) {
			t.Errorf("a re-run without --set: stderr lacks\n%s", line)
		}
	}
	if code != 1 || out != "" || !strings.HasSuffix(errOut, "3 of 3 flows were not applied\n") {
		t.Errorf("a re-run without --set: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	noPut("a re-run without --set", n)

	// Another value: only that key differs.
	n = len(f.Requests())
	code, _, errOut = protect(append(tunedSets, "--set", "analysis_window=120h")...)
	if code != 1 || !strings.Contains(errOut, "flow otp-send-medium: the tenant has this flow already, and it differs from the recipe in "+
		`analysis_window: stored "168h0m0s", recipe "120h0m0s"`+tail) || strings.Contains(errOut, "conversion_threshold:") {
		t.Errorf("a re-run with another value: exit %d, stderr %q", code, errOut)
	}
	noPut("a re-run with another value", n)

	// A member other than a step-level key: the tail of before.
	f.On("GET", flowsPath+"/"+bodies[1].Name, okData(storedFlowView(t, "acme", bodies[1], func(s *flowspec.FlowSpec) { tunedLive(s); s.Priority = 30 }, true)))
	code, _, errOut = protect(tunedSets...)
	if code != 1 || !strings.Contains(errOut, "flow otp-send-medium: the tenant has this flow already, and it differs from the recipe in "+
		"priority: stored 30, recipe 20: pass --replace to put the recipe's values back (its action and enabled stay; its method cannot change)\n") {
		t.Errorf("a re-run with another member: exit %d, stderr %q", code, errOut)
	}
	f.On("GET", flowsPath+"/"+bodies[1].Name, okData(storedFlowView(t, "acme", bodies[1], tunedLive, true)))

	// --replace with --set: the recipe's values, this command line's --set
	// values, and the flow's own action and enabled.
	for _, b := range bodies {
		f.On("PUT", flowsPath+"/"+b.Name, okData(storedFlowView(t, "acme", b, live, true)))
	}
	for _, c := range []struct {
		args []string
		sets map[string]any
	}{
		{[]string{"--set", "analysis_window=120h", "--replace"}, map[string]any{"analysis_window": "120h"}},
		{[]string{"--replace"}, nil},
	} {
		n = len(f.Requests())
		code, out, errOut = protect(c.args...)
		if code != 0 || !strings.Contains(out, "replaced flow otp-send-light (live)\nreplaced flow otp-send-medium (live)\nreplaced flow otp-send-high (live)\n") {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", c.args, code, out, errOut)
		}
		var puts []string
		for _, r := range f.Requests()[n:] {
			if r.Method != "PUT" {
				continue
			}
			puts = append(puts, r.Path)
			b := bodies[len(puts)-1]
			sets := map[string]any{"enabled": true, "action": "block"}
			for k, v := range c.sets {
				sets[k] = v
			}
			if want := withSets(t, b.Body, sets); r.Path != flowsPath+"/"+b.Name || !jsonEq(t, r.Body, want) {
				t.Errorf("%v: PUT %s %s, want PUT %s %s", c.args, r.Path, r.Body, b.Name, want)
			}
		}
		if len(puts) != 3 {
			t.Errorf("%v: PUTs %v, want 3", c.args, puts)
		}
	}
}

// TestAdmin_ProtectStatusSettings: protect status <step> prints a line per
// setting of the step (a step-level value the same in every flow it has
// and not the default), without JSON quotes, leaves the settings out of
// the comparison with the recipe and names them in its --replace hint; a
// value its flows disagree on is a per-flow difference. -o json carries
// settings in both outputs, {} for a step without any; an incomplete step
// shows its settings too.
func TestAdmin_ProtectStatusSettings(t *testing.T) {
	prev := protectNow
	protectNow = func() time.Time { return time.Date(2026, 11, 2, 10, 4, 0, 0, time.UTC) }
	t.Cleanup(func() { protectNow = prev })
	f := newFakeAdmin(t)
	bodies := protectBodies(t)
	flowsPath, rulesPath := "/admin/v1/tenants/acme/flows", "/admin/v1/tenants/acme/rules"
	f.On("GET", rulesPath, flowsPage())
	views := func(tenant string, mutate ...func(*flowspec.FlowSpec)) []string {
		var out []string
		for i, b := range bodies {
			if i < len(mutate) {
				out = append(out, storedFlowView(t, tenant, b, mutate[i], true))
			}
		}
		return out
	}
	settingsLines := "conversion_threshold 0.005 (default 0.05)\nanalysis_window 168h0m0s (default 96h0m0s)\n"
	row := regexp.MustCompile(`(?m)^otp-send-high\s+true\s+block\s+-\s+-\s+0\s+-\n`)

	// A tuned live step: the rows, the settings, and protect shadow; no flow
	// differs from the recipe.
	f.On("GET", flowsPath, flowsPage(views("acme", tunedLive, tunedLive, tunedLive)...))
	code, out, errOut := runAdmin(nil, "protect", "status", "otp-send", "--tenant", "acme")
	if code != 0 || !row.MatchString(out) || !strings.Contains(out, "  -\n"+settingsLines+"take the step back to shadow mode with\n") ||
		!strings.HasSuffix(out, "\n  signalgate admin --tenant acme protect shadow otp-send\n") || strings.Contains(out, "differs") || strings.Contains(out, `"`) {
		t.Errorf("status of a tuned step: exit %d, stderr %q, stdout\n%s", code, errOut, out)
	}

	// -o json: settings, in the step and in the steps outputs.
	wantSettings := `{"conversion_threshold":{"value":0.005,"default":0.05},"analysis_window":{"value":"168h0m0s","default":"96h0m0s"}}`
	for _, args := range [][]string{{"protect", "status", "otp-send"}, {"protect", "status"}} {
		code, out, _ = runAdmin(nil, append([]string{"-o", "json", "--tenant", "acme"}, args...)...)
		var doc map[string]json.RawMessage
		if code != 0 || json.Unmarshal([]byte(out), &doc) != nil {
			t.Fatalf("%v -o json: exit %d, %s", args, code, out)
		}
		if items, ok := doc["items"]; ok {
			var list []map[string]json.RawMessage
			if json.Unmarshal(items, &list) != nil || len(list) != 1 {
				t.Fatalf("%v -o json: items %s", args, items)
			}
			doc = list[0]
		}
		if !jsonEq(t, string(doc["settings"]), wantSettings) {
			t.Errorf("%v -o json: settings %s, want %s", args, doc["settings"], wantSettings)
		}
	}

	// The flows disagree on conversion_threshold (the high flow has the
	// default): it is a difference of the light and medium flows, and the
	// hint names the one setting, analysis_window.
	window := func(s *flowspec.FlowSpec) { s.AnalysisWindow = 168 * time.Hour }
	f.On("GET", flowsPath, flowsPage(views("acme", tuned, tuned, window)...))
	code, out, _ = runAdmin(nil, "protect", "status", "otp-send", "--tenant", "acme")
	hint := "  (protect --method … --target … --set analysis_window=168h0m0s --replace puts the recipe's values back and keeps these settings; its action and enabled stay)\n"
	want := "analysis_window 168h0m0s (default 96h0m0s)\n" +
		"flow otp-send-light differs from the recipe in conversion_threshold: stored 0.005, recipe 0.05\n" + hint +
		"flow otp-send-medium differs from the recipe in conversion_threshold: stored 0.005, recipe 0.05\n" + hint +
		"take the step live with\n  signalgate admin --tenant acme protect live otp-send\n"
	if code != 0 || !strings.HasSuffix(out, "  -\n"+want) || strings.Contains(out, "conversion_threshold 0.005") || strings.Contains(out, "otp-send-high differs") {
		t.Errorf("status of a step whose flows disagree: exit %d, stdout\n%s\nwant the end\n%s", code, out, want)
	}
	code, out, _ = runAdmin(nil, "-o", "json", "protect", "status", "otp-send", "--tenant", "acme")
	var st struct {
		Settings json.RawMessage `json:"settings"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &st) != nil || !jsonEq(t, string(st.Settings), `{"analysis_window":{"value":"168h0m0s","default":"96h0m0s"}}`) {
		t.Errorf("-o json of a step whose flows disagree: exit %d, %s", code, out)
	}

	// No setting: the hint of before, and {} in the JSON.
	f.On("GET", flowsPath, flowsPage(views("acme", tuned, nil, nil)...))
	code, out, _ = runAdmin(nil, "protect", "status", "otp-send", "--tenant", "acme")
	if code != 0 || !strings.Contains(out, "  -\nflow otp-send-light differs from the recipe in "+
		`analysis_window: stored "168h0m0s", recipe "96h0m0s"; conversion_threshold: stored 0.005, recipe 0.05`+"\n"+
		"  (protect --method … --target … --replace puts the recipe's values back; its action and enabled stay)\ntake the step live with\n") {
		t.Errorf("status of a step without settings: exit %d, stdout\n%s", code, out)
	}
	code, out, _ = runAdmin(nil, "-o", "json", "protect", "status", "otp-send", "--tenant", "acme")
	if code != 0 || json.Unmarshal([]byte(out), &st) != nil || string(st.Settings) != "{}" {
		t.Errorf("-o json of a step without settings: exit %d, %s", code, out)
	}

	// An incomplete step, under compose and without --tenant: its settings,
	// then the flows it lacks, with the step's settings as the --set values
	// of the protect that creates them.
	t.Setenv("SIGNALGATE_CLI_COMMAND", "docker compose run --rm cli")
	f.On("GET", "/admin/v1/tenants/default/flows", flowsPage(views("default", tuned, tuned)...))
	f.On("GET", "/admin/v1/tenants/default/rules", flowsPage())
	code, out, _ = runAdmin(nil, "protect", "status", "otp-send")
	if code != 0 || !strings.HasSuffix(out, "  -\n"+settingsLines+"step otp-send is incomplete: no flow otp-send-high "+
		"(protect --method … --target … --set conversion_threshold=0.005 --set analysis_window=168h0m0s)\n") {
		t.Errorf("status of an incomplete tuned step: exit %d, stdout\n%s", code, out)
	}
	code, out, _ = runAdmin(nil, "-o", "json", "protect", "status")
	var steps struct {
		Items []struct {
			Mode     string          `json:"mode"`
			Settings json.RawMessage `json:"settings"`
		} `json:"items"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &steps) != nil || len(steps.Items) != 1 || steps.Items[0].Mode != "incomplete" ||
		!jsonEq(t, string(steps.Items[0].Settings), wantSettings) {
		t.Errorf("-o json of an incomplete tuned step: exit %d, %s", code, out)
	}
	// A tuned shadow step under compose: the next command is the cli's.
	f.On("GET", "/admin/v1/tenants/default/flows", flowsPage(views("default", tuned, tuned, tuned)...))
	code, out, _ = runAdmin(nil, "protect", "status", "otp-send")
	if code != 0 || !strings.HasSuffix(out, "  -\n"+settingsLines+"take the step live with\n  docker compose run --rm cli protect live otp-send\n") {
		t.Errorf("status of a tuned step under compose: exit %d, stdout\n%s", code, out)
	}
}

// TestAdmin_ProtectHintGuardTripped: a protect run over a step in shadow
// mode whose flow's last run tripped the guard ends with protect status's
// guard advice (the flow and its last_error, a preview of it, protect live
// --force) in place of a plain protect live, in the form the CLI runs in;
// a live step's closing lines are unchanged.
func TestAdmin_ProtectHintGuardTripped(t *testing.T) {
	f := newFakeAdmin(t)
	bodies := protectBodies(t)
	head := "unchanged flow otp-send-light\nunchanged flow otp-send-medium\nunchanged flow otp-send-high\n" +
		"step otp-send is protected in shadow mode: its three flows mine rules that answer\n" +
		"dry_run_block and block nothing yet. See what they find with\n"
	guard := "flow otp-send-high: its last run tripped the blast-radius guard: " + tripLastError + "\n" +
		"so protect live otp-send is refused; preview the flow with\n"
	for _, c := range []struct {
		tenant, compose string
		args            []string
		cmd             string
	}{
		{"acme", "", []string{"--tenant", "acme"}, "signalgate admin --tenant acme"},
		{"default", "", nil, "signalgate admin"},
		{"acme", "docker compose run --rm cli", []string{"--tenant", "acme"}, "docker compose run --rm cli --tenant acme"},
		{"default", "docker compose run --rm cli", nil, "docker compose run --rm cli"},
	} {
		t.Setenv("SIGNALGATE_CLI_COMMAND", c.compose)
		path := "/admin/v1/tenants/" + c.tenant + "/flows"
		f.On("POST", path, apiErr(http.StatusConflict, "CONFLICT", "the tenant has a flow named it already"))
		for i, b := range bodies {
			v := storedFlowView(t, c.tenant, b, nil, true)
			if i == 2 {
				v = withGuardTripped(v)
			}
			f.On("GET", path+"/"+b.Name, okData(v))
		}
		code, out, errOut := runAdmin(nil, append([]string{"protect", "--method", "otp_send", "--target", "otp_verified"}, c.args...)...)
		want := head + "  " + c.cmd + " protect status otp-send\n" + guard +
			"  " + c.cmd + " flows preview otp-send-high --wait\n" +
			"or take the step live anyway with\n  " + c.cmd + " protect live otp-send --force\n"
		if code != 0 || out != want || errOut != "" {
			t.Errorf("%q %v: exit %d, stderr %q, stdout\n%s\nwant\n%s", c.compose, c.args, code, errOut, out, want)
		}
	}
	t.Setenv("SIGNALGATE_CLI_COMMAND", "")

	// A live step: its closing lines are unchanged.
	path := "/admin/v1/tenants/acme/flows"
	for i, b := range bodies {
		v := storedFlowView(t, "acme", b, live, true)
		if i == 2 {
			v = withGuardTripped(v)
		}
		f.On("GET", path+"/"+b.Name, okData(v))
	}
	code, out, _ := runAdmin(nil, "protect", "--method", "otp_send", "--target", "otp_verified", "--tenant", "acme")
	if code != 0 || !strings.HasSuffix(out, "step otp-send is live: a match of any of its three flows blocks. See what they find with\n"+
		"  signalgate admin --tenant acme protect status otp-send\nand take the step back to shadow mode with\n"+
		"  signalgate admin --tenant acme protect shadow otp-send\n") || strings.Contains(out, "guard") {
		t.Errorf("a live step with a tripped flow: exit %d, stdout\n%s", code, out)
	}
	// -o json: the flows alone.
	for i, b := range bodies {
		v := storedFlowView(t, "acme", b, nil, true)
		if i == 2 {
			v = withGuardTripped(v)
		}
		f.On("GET", path+"/"+b.Name, okData(v))
	}
	code, out, _ = runAdmin(nil, "-o", "json", "protect", "--method", "otp_send", "--target", "otp_verified", "--tenant", "acme")
	var flows []json.RawMessage
	if code != 0 || json.Unmarshal([]byte(out), &flows) != nil || len(flows) != 3 || strings.Contains(out, "refused") {
		t.Errorf("-o json over a tripped flow: exit %d, %s", code, out)
	}
}

// hintForms are the forms a next command takes: the host's binary or the
// compose cli service, with --tenant when it was given.
var hintForms = []struct {
	tenant, compose string
	args            []string
	cmd             string
}{
	{"acme", "", []string{"--tenant", "acme"}, "signalgate admin --tenant acme"},
	{"default", "", nil, "signalgate admin"},
	{"acme", "docker compose run --rm cli", []string{"--tenant", "acme"}, "docker compose run --rm cli --tenant acme"},
	{"default", "docker compose run --rm cli", nil, "docker compose run --rm cli"},
}

// stepViews are the stored views of the step's three flows, each with its
// spec change (nil: the recipe's) and its enabled.
func stepViews(t *testing.T, tenant string, mutate [3]func(*flowspec.FlowSpec), enabled [3]bool) []string {
	t.Helper()
	var out []string
	for i, b := range protectBodies(t) {
		out = append(out, storedFlowView(t, tenant, b, mutate[i], enabled[i]))
	}
	return out
}

// patches returns the PATCHes among requests, as "path body".
func patches(reqs []adminclienttest.Request) []string {
	var out []string
	for _, r := range reqs {
		if r.Method == "PATCH" {
			out = append(out, r.Path+"?"+r.Query+" "+r.Body)
		}
	}
	return out
}

// TestAdmin_ProtectPause: protect pause reads the step's flows (every page
// of the list) and sends each flow that is not paused in shadow mode
// already one PATCH {"action": "dry_run_block", "enabled": false}, in the
// recipe's order; it says the step is paused and names protect resume, in
// the form the CLI runs in. A step paused in shadow mode is sent nothing,
// and a flow paused in block is still switched.
func TestAdmin_ProtectPause(t *testing.T) {
	f := newFakeAdmin(t)
	bodies := protectBodies(t)
	paused := `{"action":"dry_run_block","enabled":false}`
	for _, c := range hintForms {
		t.Setenv("SIGNALGATE_CLI_COMMAND", c.compose)
		path := "/admin/v1/tenants/" + c.tenant + "/flows"
		lives := stepViews(t, c.tenant, [3]func(*flowspec.FlowSpec){live, live, live}, [3]bool{true, true, true})
		for _, b := range bodies {
			f.On("PATCH", path+"/"+b.Name, okData(storedFlowView(t, c.tenant, b, nil, false)))
		}
		f.On("GET", path, okData(`{"items":[`+lives[0]+`],"next_cursor":"c1"}`), flowsPage(lives[1:]...))
		n := len(f.Requests())
		code, out, errOut := runAdmin(nil, append([]string{"protect", "pause", "otp-send"}, c.args...)...)
		want := "flow otp-send-light: paused (dry_run_block)\nflow otp-send-medium: paused (dry_run_block)\nflow otp-send-high: paused (dry_run_block)\n" +
			"step otp-send is paused: it mines nothing, and the rules it has left\n" +
			"only record matches until the worker deletes them or they expire\n" +
			"resume it with\n  " + c.cmd + " protect resume otp-send\n"
		if code != 0 || out != want || errOut != "" {
			t.Errorf("pause %v under %q: exit %d, stderr %q, stdout\n%s\nwant\n%s", c.args, c.compose, code, errOut, out, want)
		}
		reqs := f.Requests()[n:]
		if len(reqs) != 5 || reqs[0].Method != "GET" || reqs[0].Path != path || reqs[0].Query != "limit=500" ||
			reqs[1].Method != "GET" || reqs[1].Query != "cursor=c1&limit=500" {
			t.Fatalf("pause %v: requests %+v, want the two pages of flows, then the PATCHes", c.args, reqs)
		}
		for i, r := range reqs[2:] {
			if r.Method != "PATCH" || r.Path != path+"/"+bodies[i].Name || r.Query != "" || !jsonEq(t, r.Body, paused) {
				t.Errorf("pause %v: request %d %+v, want PATCH %s %s", c.args, i, r, bodies[i].Name, paused)
			}
		}
	}
	t.Setenv("SIGNALGATE_CLI_COMMAND", "")

	// A step paused in shadow mode already: no PATCH.
	path := "/admin/v1/tenants/acme/flows"
	f.On("GET", path, flowsPage(stepViews(t, "acme", [3]func(*flowspec.FlowSpec){}, [3]bool{})...))
	n := len(f.Requests())
	code, out, errOut := runAdmin(nil, "protect", "pause", "otp-send", "--tenant", "acme")
	want := "flow otp-send-light: unchanged (paused)\nflow otp-send-medium: unchanged (paused)\nflow otp-send-high: unchanged (paused)\n" +
		"step otp-send is paused already\nresume it with\n  signalgate admin --tenant acme protect resume otp-send\n"
	if code != 0 || out != want || errOut != "" {
		t.Errorf("pause of a paused step: exit %d, stderr %q, stdout\n%s\nwant\n%s", code, errOut, out, want)
	}
	if p := patches(f.Requests()[n:]); len(p) != 0 {
		t.Errorf("pause of a paused step sent %v", p)
	}

	// A flow paused in block (a protect live while paused) and one in
	// shadow mode are switched; the one paused in shadow mode is not.
	for _, b := range bodies {
		f.On("PATCH", path+"/"+b.Name, okData(storedFlowView(t, "acme", b, nil, false)))
	}
	f.On("GET", path, flowsPage(stepViews(t, "acme", [3]func(*flowspec.FlowSpec){live, nil, nil}, [3]bool{false, true, false})...))
	n = len(f.Requests())
	code, out, _ = runAdmin(nil, "protect", "pause", "otp-send", "--tenant", "acme")
	if code != 0 || !strings.HasPrefix(out, "flow otp-send-light: paused (dry_run_block)\nflow otp-send-medium: paused (dry_run_block)\n"+
		"flow otp-send-high: unchanged (paused)\nstep otp-send is paused: ") {
		t.Errorf("pause of a mixed step: exit %d, stdout\n%s", code, out)
	}
	if p := patches(f.Requests()[n:]); len(p) != 2 || !strings.HasPrefix(p[0], path+"/otp-send-light? ") || !strings.HasPrefix(p[1], path+"/otp-send-medium? ") {
		t.Errorf("pause of a mixed step sent %v, want the light and medium flows' PATCHes", p)
	}
}

// TestAdmin_ProtectResume: protect resume sends each paused flow of the
// step one PATCH {"enabled": true, "action": "dry_run_block"}, also one
// that a protect live set to block while it was paused, so the step is in
// shadow mode and protect live is next, in the form the CLI runs in. A
// flow that runs is left as it is: a running step is sent nothing, and a
// live one is told protect shadow.
func TestAdmin_ProtectResume(t *testing.T) {
	f := newFakeAdmin(t)
	bodies := protectBodies(t)
	resumed := `{"enabled":true,"action":"dry_run_block"}`
	for _, c := range hintForms {
		t.Setenv("SIGNALGATE_CLI_COMMAND", c.compose)
		path := "/admin/v1/tenants/" + c.tenant + "/flows"
		for _, b := range bodies {
			f.On("PATCH", path+"/"+b.Name, okData(storedFlowView(t, c.tenant, b, nil, true)))
		}
		// Paused, and taken live while paused: resume never goes live.
		f.On("GET", path, flowsPage(stepViews(t, c.tenant, [3]func(*flowspec.FlowSpec){live, live, nil}, [3]bool{})...))
		n := len(f.Requests())
		code, out, errOut := runAdmin(nil, append([]string{"protect", "resume", "otp-send"}, c.args...)...)
		want := "flow otp-send-light: resumed (dry_run_block)\nflow otp-send-medium: resumed (dry_run_block)\nflow otp-send-high: resumed (dry_run_block)\n" +
			"step otp-send is in shadow mode: its flows mine again at once\n" +
			"take the step live with\n  " + c.cmd + " protect live otp-send\n"
		if code != 0 || out != want || errOut != "" {
			t.Errorf("resume %v under %q: exit %d, stderr %q, stdout\n%s\nwant\n%s", c.args, c.compose, code, errOut, out, want)
		}
		reqs := f.Requests()[n:]
		if len(reqs) != 4 || reqs[0].Method != "GET" || reqs[0].Path != path || reqs[0].Query != "limit=500" {
			t.Fatalf("resume %v: requests %+v, want the flows read, then the PATCHes", c.args, reqs)
		}
		for i, r := range reqs[1:] {
			if r.Method != "PATCH" || r.Path != path+"/"+bodies[i].Name || r.Query != "" || !jsonEq(t, r.Body, resumed) {
				t.Errorf("resume %v: request %d %+v, want PATCH %s %s", c.args, i, r, bodies[i].Name, resumed)
			}
		}

		// A live step: nothing sent, and protect shadow is next.
		f.On("GET", path, flowsPage(stepViews(t, c.tenant, [3]func(*flowspec.FlowSpec){live, live, live}, [3]bool{true, true, true})...))
		n = len(f.Requests())
		code, out, errOut = runAdmin(nil, append([]string{"protect", "resume", "otp-send"}, c.args...)...)
		want = "flow otp-send-light: unchanged (live)\nflow otp-send-medium: unchanged (live)\nflow otp-send-high: unchanged (live)\n" +
			"step otp-send is running already\ntake the step back to shadow mode with\n  " + c.cmd + " protect shadow otp-send\n"
		if code != 0 || out != want || errOut != "" {
			t.Errorf("resume of a live step %v: exit %d, stderr %q, stdout\n%s\nwant\n%s", c.args, code, errOut, out, want)
		}
		if p := patches(f.Requests()[n:]); len(p) != 0 {
			t.Errorf("resume of a live step sent %v", p)
		}
	}
	t.Setenv("SIGNALGATE_CLI_COMMAND", "")

	// A step in shadow mode: nothing sent, and protect live is next.
	path := "/admin/v1/tenants/acme/flows"
	f.On("GET", path, flowsPage(stepViews(t, "acme", [3]func(*flowspec.FlowSpec){}, [3]bool{true, true, true})...))
	n := len(f.Requests())
	code, out, _ := runAdmin(nil, "protect", "resume", "otp-send", "--tenant", "acme")
	if want := "flow otp-send-light: unchanged (shadow)\nflow otp-send-medium: unchanged (shadow)\nflow otp-send-high: unchanged (shadow)\n" +
		"step otp-send is running already\ntake the step live with\n  signalgate admin --tenant acme protect live otp-send\n"; code != 0 || out != want {
		t.Errorf("resume of a step in shadow mode: exit %d, stdout\n%s\nwant\n%s", code, out, want)
	}
	if p := patches(f.Requests()[n:]); len(p) != 0 {
		t.Errorf("resume of a step in shadow mode sent %v", p)
	}

	// One flow paused beside a live one: it alone is resumed, in shadow
	// mode, and the step is mixed.
	for _, b := range bodies {
		f.On("PATCH", path+"/"+b.Name, okData(storedFlowView(t, "acme", b, nil, true)))
	}
	f.On("GET", path, flowsPage(stepViews(t, "acme", [3]func(*flowspec.FlowSpec){live, live, nil}, [3]bool{true, false, true})...))
	n = len(f.Requests())
	code, out, _ = runAdmin(nil, "protect", "resume", "otp-send", "--tenant", "acme")
	if want := "flow otp-send-light: unchanged (live)\nflow otp-send-medium: resumed (dry_run_block)\nflow otp-send-high: unchanged (shadow)\n" +
		"step otp-send is running, and its flows are not in one mode (mixed)\n" +
		"take the step live with\n  signalgate admin --tenant acme protect live otp-send\n"; code != 0 || out != want {
		t.Errorf("resume of a mixed step: exit %d, stdout\n%s\nwant\n%s", code, out, want)
	}
	if p := patches(f.Requests()[n:]); len(p) != 1 || !strings.HasPrefix(p[0], path+"/otp-send-medium? ") || !jsonEq(t, strings.SplitN(p[0], " ", 2)[1], resumed) {
		t.Errorf("resume of a mixed step sent %v, want the medium flow's PATCH", p)
	}
}

// TestAdmin_ProtectPauseResumeFailures: a flow the step lacks is named on
// stderr ("no flow X") and the others are acted on; a refused PATCH is
// printed as protect live prints one, and the flows after it are tried;
// either way the closing lines are left out and the exit status is 1. A
// step with none of its flows is exit 1 with no PATCH, and a step that is
// not one is a usage error before any request. -o json prints the flows
// as they are after it, in the recipe's order: the PATCH answer of a
// patched flow, the flow as read of an unchanged one, none for a missing
// or refused one.
func TestAdmin_ProtectPauseResumeFailures(t *testing.T) {
	f := newFakeAdmin(t)
	bodies := protectBodies(t)
	path := "/admin/v1/tenants/acme/flows"
	for _, sub := range []string{"pause", "resume"} {
		enabled := sub == "pause"
		var answer [3]string
		for i, b := range bodies {
			answer[i] = storedFlowView(t, "acme", b, nil, !enabled)
			f.On("PATCH", path+"/"+b.Name, okData(answer[i]))
		}
		views := stepViews(t, "acme", [3]func(*flowspec.FlowSpec){}, [3]bool{enabled, enabled, enabled})
		verb := map[string]string{"pause": "paused", "resume": "resumed"}[sub]

		// No medium flow: the others are acted on, exit 1.
		f.On("GET", path, flowsPage(views[0], views[2]))
		n := len(f.Requests())
		code, out, errOut := runAdmin(nil, "protect", sub, "otp-send", "--tenant", "acme")
		if code != 1 || out != "flow otp-send-light: "+verb+" (dry_run_block)\nflow otp-send-high: "+verb+" (dry_run_block)\n" ||
			errOut != "signalgate admin protect "+sub+": no flow otp-send-medium\n" {
			t.Errorf("%s with a missing flow: exit %d, stdout %q, stderr %q", sub, code, out, errOut)
		}
		if p := patches(f.Requests()[n:]); len(p) != 2 || !strings.HasPrefix(p[0], path+"/otp-send-light?") || !strings.HasPrefix(p[1], path+"/otp-send-high?") {
			t.Errorf("%s with a missing flow sent %v", sub, p)
		}
		// -o json: the light and high flows' answers.
		code, out, errOut = runAdmin(nil, "-o", "json", "protect", sub, "otp-send", "--tenant", "acme")
		if code != 1 || !jsonEq(t, out, "["+answer[0]+","+answer[2]+"]") || errOut != "signalgate admin protect "+sub+": no flow otp-send-medium\n" {
			t.Errorf("%s -o json with a missing flow: exit %d, stdout %s, stderr %q", sub, code, out, errOut)
		}

		// A refused PATCH: the flows after it are tried, exit 1.
		f.On("GET", path, flowsPage(views...))
		f.On("PATCH", path+"/otp-send-light", apiErr(http.StatusNotFound, "NOT_FOUND", "no such flow"))
		n = len(f.Requests())
		code, out, errOut = runAdmin(nil, "protect", sub, "otp-send", "--tenant", "acme")
		if code != 1 || out != "flow otp-send-medium: "+verb+" (dry_run_block)\nflow otp-send-high: "+verb+" (dry_run_block)\n" ||
			!strings.HasPrefix(errOut, "signalgate admin protect "+sub+": flow otp-send-light: PATCH "+path+"/otp-send-light: 404 NOT_FOUND") {
			t.Errorf("%s with a refused PATCH: exit %d, stdout %q, stderr %q", sub, code, out, errOut)
		}
		if p := patches(f.Requests()[n:]); len(p) != 3 {
			t.Errorf("%s with a refused PATCH sent %v, want a PATCH for each flow", sub, p)
		}
		f.On("PATCH", path+"/otp-send-light", okData(answer[0]))

		// -o json: an unchanged flow as read, a patched one as answered.
		views[1] = storedFlowView(t, "acme", bodies[1], nil, !enabled)
		f.On("GET", path, flowsPage(views...))
		code, out, errOut = runAdmin(nil, "-o", "json", "protect", sub, "otp-send", "--tenant", "acme")
		if code != 0 || errOut != "" || !jsonEq(t, out, "["+answer[0]+","+views[1]+","+answer[2]+"]") {
			t.Errorf("%s -o json: exit %d, stderr %q, stdout %s", sub, code, errOut, out)
		}

		// No flow of the step: exit 1, nothing sent after the read.
		f.On("GET", path, flowsPage(strings.Replace(flowView, `"signup-medium"`, `"login-guard"`, 1)))
		n = len(f.Requests())
		code, out, errOut = runAdmin(nil, "protect", sub, "otp-send", "--tenant", "acme")
		if code != 1 || out != "" || errOut != "signalgate admin protect "+sub+": step otp-send is not protected: no flow otp-send-light, otp-send-medium or otp-send-high\n" {
			t.Errorf("%s of a step that is not protected: exit %d, stdout %q, stderr %q", sub, code, out, errOut)
		}
		if reqs := f.Requests()[n:]; len(reqs) != 1 || reqs[0].Method != "GET" {
			t.Errorf("%s of a step that is not protected sent %+v", sub, reqs)
		}

		// Not a step, or not one argument: usage errors, nothing sent.
		n = len(f.Requests())
		for _, args := range [][]string{{"Bad_Step"}, {}, {"otp-send", "signup"}} {
			if code, _, errOut := runAdmin(nil, append([]string{"protect", sub, "--tenant", "acme"}, args...)...); code != 2 || !strings.HasSuffix(errOut, AdminUsage) {
				t.Errorf("%s %v: exit %d, stderr %q", sub, args, code, errOut)
			}
		}
		if reqs := f.Requests()[n:]; len(reqs) != 0 {
			t.Errorf("%s usage errors sent %+v", sub, reqs)
		}
	}
}

// TestAdmin_ProtectPausedHint: in protect status, protect live and protect
// shadow, the paused hint names protect resume <step> when every flow the
// step has is paused, and flows enable otherwise; protect status of a
// paused step prints protect resume in its place, not both; flows apply
// keeps flows enable.
func TestAdmin_ProtectPausedHint(t *testing.T) {
	f := newFakeAdmin(t)
	bodies := protectBodies(t)
	for _, c := range hintForms {
		t.Setenv("SIGNALGATE_CLI_COMMAND", c.compose)
		flowsPath, rulesPath := "/admin/v1/tenants/"+c.tenant+"/flows", "/admin/v1/tenants/"+c.tenant+"/rules"
		f.On("GET", rulesPath, flowsPage())
		resume := "  " + c.cmd + " protect resume otp-send\n"

		// A paused step: protect status names protect resume, once.
		f.On("GET", flowsPath, flowsPage(stepViews(t, c.tenant, [3]func(*flowspec.FlowSpec){}, [3]bool{})...))
		code, out, _ := runAdmin(nil, append([]string{"protect", "status", "otp-send"}, c.args...)...)
		if code != 0 || !strings.HasSuffix(out, "  -\nresume it with\n"+resume) || strings.Count(out, "protect resume") != 1 || strings.Contains(out, "flows enable") {
			t.Errorf("status of a paused step %v under %q: exit %d, stdout\n%s", c.args, c.compose, code, out)
		}
		// An incomplete step whose flows are paused: the paused hint names
		// protect resume.
		f.On("GET", flowsPath, flowsPage(stepViews(t, c.tenant, [3]func(*flowspec.FlowSpec){}, [3]bool{})[:2]...))
		code, out, _ = runAdmin(nil, append([]string{"protect", "status", "otp-send"}, c.args...)...)
		if code != 0 || !strings.HasSuffix(out, "step otp-send is incomplete: no flow otp-send-high (protect --method … --target …)\n"+
			"these flows are paused (enabled false); resume the step with\n"+resume) || strings.Contains(out, "flows enable") {
			t.Errorf("status of an incomplete paused step %v: exit %d, stdout\n%s", c.args, code, out)
		}
		// One flow paused: flows enable, as before.
		f.On("GET", flowsPath, flowsPage(stepViews(t, c.tenant, [3]func(*flowspec.FlowSpec){}, [3]bool{true, false, true})...))
		code, out, _ = runAdmin(nil, append([]string{"protect", "status", "otp-send"}, c.args...)...)
		if code != 0 || !strings.Contains(out, "these flows are paused (enabled false); start one with\n  "+c.cmd+" flows enable <name>   (otp-send-medium)\n") ||
			strings.Contains(out, "protect resume") {
			t.Errorf("status of a step with one paused flow %v: exit %d, stdout\n%s", c.args, code, out)
		}

		// protect shadow and protect live (with --force, which reads
		// nothing first) of a paused step: protect resume.
		for _, b := range bodies {
			f.On("PATCH", flowsPath+"/"+b.Name, okData(storedFlowView(t, c.tenant, b, nil, false)))
		}
		for _, args := range [][]string{{"protect", "shadow", "otp-send"}, {"protect", "live", "otp-send", "--force"}} {
			code, out, _ = runAdmin(nil, append(args, c.args...)...)
			if code != 0 || !strings.HasSuffix(out, "until the worker deletes them or they expire\n"+
				"these flows are paused (enabled false); resume the step with\n"+resume) || strings.Contains(out, "flows enable") {
				t.Errorf("%v of a paused step %v: exit %d, stdout\n%s", args, c.args, code, out)
			}
		}
	}

	// flows apply keeps flows enable, also when every flow it applied is
	// paused.
	t.Setenv("SIGNALGATE_CLI_COMMAND", "")
	recipe := filepath.Join(t.TempDir(), "paused.yaml")
	if err := os.WriteFile(recipe, []byte("name: paused\nversion: 1\ndescription: one paused flow\nflows:\n  - suffix: paused\n    spec: {enabled: false}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.On("POST", "/admin/v1/tenants/acme/flows", created(strings.Replace(flowView, `"enabled":true`, `"enabled":false`, 1)))
	code, out, errOut := runAdmin(nil, "flows", "apply", "--recipe-file", recipe, "--prefix", "pay", "--method", "pay", "--target", "paid", "--tenant", "acme")
	if code != 0 || !strings.HasSuffix(out, "\n  signalgate admin --tenant acme flows enable <name>   (pay-paused)\n") || strings.Contains(out, "protect resume") {
		t.Errorf("flows apply of a paused flow: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

// onTerminal sets the stdin terminal check of protect delete for the
// test: whether stdin is a terminal it may ask on.
func onTerminal(t *testing.T, terminal bool) {
	t.Helper()
	old := stdinIsTerminal
	stdinIsTerminal = func(io.Reader) bool { return terminal }
	t.Cleanup(func() { stdinIsTerminal = old })
}

// deleteFake answers a protect delete of otp-send in the tenant: the
// flows (views), each present flow's active rules (counts, in the recipe's
// order), and a PATCH and a DELETE for each of the three flows.
func deleteFake(t *testing.T, f *fakeServer, tenant string, views []string, counts ...int) {
	t.Helper()
	path := "/admin/v1/tenants/" + tenant
	f.On("GET", path+"/flows", flowsPage(views...))
	if len(counts) > 0 {
		pages := make([]fakeAnswer, 0, len(counts))
		for _, n := range counts {
			pages = append(pages, flowsPage(slices.Repeat([]string{autoRule}, n)...))
		}
		f.On("GET", path+"/rules", pages...)
	}
	for _, b := range protectBodies(t) {
		f.On("PATCH", path+"/flows/"+b.Name, okData(storedFlowView(t, tenant, b, nil, true)))
		f.On("DELETE", path+"/flows/"+b.Name, noContent)
	}
}

// requestLines are requests as "METHOD path?query body".
func requestLines(reqs []adminclienttest.Request) []string {
	out := make([]string, 0, len(reqs))
	for _, r := range reqs {
		out = append(out, r.Method+" "+r.Path+"?"+r.Query+" "+r.Body)
	}
	return out
}

// writes returns the requests other than GETs.
func writes(reqs []adminclienttest.Request) []adminclienttest.Request {
	var out []adminclienttest.Request
	for _, r := range reqs {
		if r.Method != "GET" {
			out = append(out, r)
		}
	}
	return out
}

// deleteListing is the listing protect delete prints on stderr before its
// question, for the step's flows (light, medium, high) with these active
// rules; a negative count is a flow the step lacks.
func deleteListing(counts ...int) string {
	var b strings.Builder
	present, total := 0, 0
	for i, n := range counts {
		name := []string{"otp-send-light", "otp-send-medium", "otp-send-high"}[i]
		if n < 0 {
			b.WriteString("no flow " + name + "\n")
			continue
		}
		present, total = present+1, total+n
		b.WriteString("flow " + name + ": " + strconv.Itoa(n) + " active rules\n")
	}
	return b.String() + "delete step otp-send: these " + strconv.Itoa(present) + " flows and their " + strconv.Itoa(total) +
		" active mined rules? manual rules stay. [y/N] "
}

// TestAdmin_ProtectDelete: protect delete <step> --yes reads the step's
// flows and counts each one's active rules (GET …/rules?flow=&active=true),
// asks nothing, switches every flow to dry_run_block (PATCH {action})
// before it DELETEs any, and says what it deleted with the counts it read;
// in the host's form and the compose form, with and without --tenant, it
// prints the same lines (they name no next command) and uses the tenant's
// paths. -o json prints the step, the deleted flows with their counts and
// the missing ones, and nothing else.
func TestAdmin_ProtectDelete(t *testing.T) {
	f := newFakeAdmin(t)
	bodies := protectBodies(t)
	old := stdinIsTerminal
	stdinIsTerminal = func(io.Reader) bool { t.Error("protect delete --yes checked for a terminal"); return false }
	t.Cleanup(func() { stdinIsTerminal = old })
	want := "deleted flow otp-send-light and its 2 active mined rules\n" +
		"deleted flow otp-send-medium and its 1 active mined rules\n" +
		"deleted flow otp-send-high and its 0 active mined rules\n" +
		"step otp-send is deleted; manual rules are kept\n"
	for _, c := range hintForms {
		t.Setenv("SIGNALGATE_CLI_COMMAND", c.compose)
		tenantPath := "/admin/v1/tenants/" + c.tenant
		lives := stepViews(t, c.tenant, [3]func(*flowspec.FlowSpec){live, live, live}, [3]bool{true, true, true})
		deleteFake(t, f, c.tenant, lives, 2, 1, 0)
		n := len(f.Requests())
		code, out, errOut := runAdmin(nil, append([]string{"protect", "delete", "otp-send", "--yes"}, c.args...)...)
		if code != 0 || out != want || errOut != "" {
			t.Errorf("delete --yes %v under %q: exit %d, stderr %q, stdout\n%s\nwant\n%s", c.args, c.compose, code, errOut, out, want)
		}
		wantReqs := []string{"GET " + tenantPath + "/flows?limit=500 "}
		for _, b := range bodies {
			wantReqs = append(wantReqs, "GET "+tenantPath+"/rules?active=true&flow="+b.Name+"&limit=500 ")
		}
		for _, b := range bodies {
			wantReqs = append(wantReqs, "PATCH "+tenantPath+"/flows/"+b.Name+`? {"action":"dry_run_block"}`)
		}
		for _, b := range bodies {
			wantReqs = append(wantReqs, "DELETE "+tenantPath+"/flows/"+b.Name+"? ")
		}
		if got := requestLines(f.Requests()[n:]); !slices.Equal(got, wantReqs) {
			t.Errorf("delete --yes %v: requests\n%s\nwant\n%s", c.args, strings.Join(got, "\n"), strings.Join(wantReqs, "\n"))
		}
	}
	t.Setenv("SIGNALGATE_CLI_COMMAND", "")

	// --yes before the step, -o json: the JSON alone on stdout.
	path := "/admin/v1/tenants/acme"
	deleteFake(t, f, "acme", stepViews(t, "acme", [3]func(*flowspec.FlowSpec){}, [3]bool{true, true, true}), 2, 1, 0)
	code, out, errOut := runAdmin(nil, "-o", "json", "--tenant", "acme", "protect", "delete", "--yes", "otp-send")
	if code != 0 || errOut != "" || !jsonEq(t, out, `{"step":"otp-send","deleted":[{"flow":"otp-send-light","active_rules":2},`+
		`{"flow":"otp-send-medium","active_rules":1},{"flow":"otp-send-high","active_rules":0}],"missing":[]}`) {
		t.Errorf("delete --yes -o json: exit %d, stderr %q, stdout %s", code, errOut, out)
	}

	// A paused step: switched to shadow mode and deleted all the same.
	deleteFake(t, f, "acme", stepViews(t, "acme", [3]func(*flowspec.FlowSpec){live, nil, nil}, [3]bool{}), 0, 0, 0)
	n := len(f.Requests())
	code, out, errOut = runAdmin(nil, "--tenant", "acme", "protect", "delete", "otp-send", "--yes")
	if code != 0 || errOut != "" || !strings.HasSuffix(out, "step otp-send is deleted; manual rules are kept\n") {
		t.Errorf("delete of a paused step: exit %d, stderr %q, stdout %q", code, errOut, out)
	}
	if w := writes(f.Requests()[n:]); len(w) != 6 || w[0].Method != "PATCH" || w[0].Path != path+"/flows/otp-send-light" || w[5].Method != "DELETE" {
		t.Errorf("delete of a paused step sent %v", requestLines(w))
	}
}

// TestAdmin_ProtectDeleteAsks: without --yes, protect delete lists the
// step's flows with their active rules on stderr, a flow the step lacks
// too, and asks on stderr; y or yes, in any case, deletes, and any other
// answer, an empty one or none, prints "nothing deleted", writes nothing
// and exits 1. Under -o json the listing, the question and the refusal
// stay on stderr, and stdout holds the JSON alone, or nothing.
func TestAdmin_ProtectDeleteAsks(t *testing.T) {
	f := newFakeAdmin(t)
	onTerminal(t, true)
	views := stepViews(t, "acme", [3]func(*flowspec.FlowSpec){live, live, live}, [3]bool{true, true, true})
	deleted := "deleted flow otp-send-light and its 2 active mined rules\n" +
		"deleted flow otp-send-medium and its 1 active mined rules\n" +
		"deleted flow otp-send-high and its 0 active mined rules\n" +
		"step otp-send is deleted; manual rules are kept\n"
	for _, answer := range []string{"y\n", "YES\n", " Yes \r\n", "y"} {
		deleteFake(t, f, "acme", views, 2, 1, 0)
		n := len(f.Requests())
		code, out, errOut := runAdmin(strings.NewReader(answer), "protect", "delete", "otp-send", "--tenant", "acme")
		wantErr := deleteListing(2, 1, 0)
		if !strings.HasSuffix(answer, "\n") {
			wantErr += "\n"
		}
		if code != 0 || out != deleted || errOut != wantErr {
			t.Errorf("answer %q: exit %d, stdout %q, stderr\n%s\nwant\n%s", answer, code, out, errOut, wantErr)
		}
		if w := writes(f.Requests()[n:]); len(w) != 6 {
			t.Errorf("answer %q sent %v, want three PATCHes and three DELETEs", answer, requestLines(w))
		}
	}
	for _, answer := range []string{"n\n", "no\n", "\n", "", "yess\n", "y es\n"} {
		deleteFake(t, f, "acme", views, 2, 1, 0)
		n := len(f.Requests())
		code, out, errOut := runAdmin(strings.NewReader(answer), "protect", "delete", "otp-send", "--tenant", "acme")
		wantErr := deleteListing(2, 1, 0)
		if !strings.HasSuffix(answer, "\n") {
			wantErr += "\n"
		}
		wantErr += "nothing deleted\n"
		if code != 1 || out != "" || errOut != wantErr {
			t.Errorf("answer %q: exit %d, stdout %q, stderr\n%s\nwant\n%s", answer, code, out, errOut, wantErr)
		}
		if w := writes(f.Requests()[n:]); len(w) != 0 {
			t.Errorf("answer %q sent %v", answer, requestLines(w))
		}
	}

	// -o json: stderr holds the listing and the question, stdout the JSON
	// alone; refused, stdout is empty.
	deleteFake(t, f, "acme", views, 2, 1, 0)
	code, out, errOut := runAdmin(strings.NewReader("y\n"), "-o", "json", "protect", "delete", "otp-send", "--tenant", "acme")
	if code != 0 || errOut != deleteListing(2, 1, 0) || !jsonEq(t, out, `{"step":"otp-send","deleted":[{"flow":"otp-send-light","active_rules":2},`+
		`{"flow":"otp-send-medium","active_rules":1},{"flow":"otp-send-high","active_rules":0}],"missing":[]}`) {
		t.Errorf("-o json, confirmed: exit %d, stderr %q, stdout %s", code, errOut, out)
	}
	deleteFake(t, f, "acme", views, 2, 1, 0)
	code, out, errOut = runAdmin(strings.NewReader("n\n"), "-o", "json", "protect", "delete", "otp-send", "--tenant", "acme")
	if code != 1 || out != "" || errOut != deleteListing(2, 1, 0)+"nothing deleted\n" {
		t.Errorf("-o json, refused: exit %d, stdout %q, stderr %q", code, out, errOut)
	}

	// A flow the step lacks: listed, left out of the question's count,
	// skipped, never DELETEd; the others are deleted, exit 0.
	deleteFake(t, f, "acme", []string{views[0], views[2]}, 2, 0)
	n := len(f.Requests())
	code, out, errOut = runAdmin(strings.NewReader("y\n"), "-o", "json", "protect", "delete", "otp-send", "--tenant", "acme")
	if want := deleteListing(2, -1, 0) + "signalgate admin protect delete: no flow otp-send-medium: skipped\n"; code != 0 || errOut != want ||
		!jsonEq(t, out, `{"step":"otp-send","deleted":[{"flow":"otp-send-light","active_rules":2},`+
			`{"flow":"otp-send-high","active_rules":0}],"missing":["otp-send-medium"]}`) {
		t.Errorf("a missing flow, -o json: exit %d, stdout %s, stderr\n%s\nwant\n%s", code, out, errOut, want)
	}
	if got := requestLines(writes(f.Requests()[n:])); len(got) != 4 || strings.Contains(strings.Join(got, "\n"), "medium") {
		t.Errorf("a missing flow: writes %v", got)
	}
}

// TestAdmin_ProtectDeleteNoTerminal: without --yes and without a terminal
// on stdin (a pipe, a file, /dev/null), protect delete lists the flows,
// refuses on stderr and exits 1 after its reads, with no write; a script
// passes --yes.
func TestAdmin_ProtectDeleteNoTerminal(t *testing.T) {
	if stdinIsTerminal(strings.NewReader("y\n")) {
		t.Error("a reader is a terminal")
	}
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	if stdinIsTerminal(null) {
		t.Errorf("%s is a terminal", os.DevNull)
	}
	f := newFakeAdmin(t)
	views := stepViews(t, "acme", [3]func(*flowspec.FlowSpec){live, live, live}, [3]bool{true, true, true})
	refusal := "signalgate admin protect delete: no terminal to confirm on; pass --yes\n"
	for _, output := range []string{"table", "json"} {
		deleteFake(t, f, "acme", views, 2, 1, 0)
		n := len(f.Requests())
		// The test's stdin is a reader: the real check finds no terminal.
		code, out, errOut := runAdmin(strings.NewReader("y\n"), "-o", output, "protect", "delete", "otp-send", "--tenant", "acme")
		want := strings.TrimSuffix(deleteListing(2, 1, 0), "delete step otp-send: these 3 flows and their 3 active mined rules? manual rules stay. [y/N] ") + refusal
		if code != 1 || out != "" || errOut != want {
			t.Errorf("-o %s without a terminal: exit %d, stdout %q, stderr\n%s\nwant\n%s", output, code, out, errOut, want)
		}
		reqs := f.Requests()[n:]
		if len(reqs) != 4 || len(writes(reqs)) != 0 {
			t.Errorf("-o %s without a terminal: requests %v, want the four reads alone", output, requestLines(reqs))
		}
	}
}

// TestAdmin_ProtectDeleteFailures: a flow whose PATCH failed is not
// deleted, the others are, and the closing line is left out, exit 1; a
// failed DELETE likewise; -o json then names the flows actually deleted.
// A step with none of its flows is exit 1 after the read, and a step that
// is not one is a usage error before any request.
func TestAdmin_ProtectDeleteFailures(t *testing.T) {
	f := newFakeAdmin(t)
	path := "/admin/v1/tenants/acme/flows"
	views := stepViews(t, "acme", [3]func(*flowspec.FlowSpec){live, live, live}, [3]bool{true, true, true})

	// The medium flow's PATCH fails: it is not deleted.
	deleteFake(t, f, "acme", views, 2, 1, 0)
	f.On("PATCH", path+"/otp-send-medium", apiErr(http.StatusNotFound, "NOT_FOUND", "no such flow"))
	n := len(f.Requests())
	code, out, errOut := runAdmin(nil, "protect", "delete", "otp-send", "--yes", "--tenant", "acme")
	if code != 1 || out != "deleted flow otp-send-light and its 2 active mined rules\ndeleted flow otp-send-high and its 0 active mined rules\n" ||
		!strings.HasPrefix(errOut, "signalgate admin protect delete: flow otp-send-medium: PATCH "+path+"/otp-send-medium: 404 NOT_FOUND") ||
		strings.Count(errOut, "\n") != 1 {
		t.Errorf("a failed PATCH: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	want := []string{"PATCH " + path + "/otp-send-light", "PATCH " + path + "/otp-send-medium", "PATCH " + path + "/otp-send-high",
		"DELETE " + path + "/otp-send-light", "DELETE " + path + "/otp-send-high"}
	var got []string
	for _, r := range writes(f.Requests()[n:]) {
		got = append(got, r.Method+" "+r.Path)
	}
	if !slices.Equal(got, want) {
		t.Errorf("a failed PATCH: writes %v, want %v", got, want)
	}
	deleteFake(t, f, "acme", views, 2, 1, 0)
	f.On("PATCH", path+"/otp-send-medium", apiErr(http.StatusNotFound, "NOT_FOUND", "no such flow"))
	code, out, _ = runAdmin(nil, "-o", "json", "protect", "delete", "otp-send", "--yes", "--tenant", "acme")
	if code != 1 || !jsonEq(t, out, `{"step":"otp-send","deleted":[{"flow":"otp-send-light","active_rules":2},`+
		`{"flow":"otp-send-high","active_rules":0}],"missing":[]}`) {
		t.Errorf("a failed PATCH, -o json: exit %d, stdout %s", code, out)
	}

	// The high flow's DELETE fails.
	deleteFake(t, f, "acme", views, 2, 1, 0)
	f.On("DELETE", path+"/otp-send-high", apiErr(http.StatusNotFound, "NOT_FOUND", "no such flow"))
	code, out, errOut = runAdmin(nil, "protect", "delete", "otp-send", "--yes", "--tenant", "acme")
	if code != 1 || out != "deleted flow otp-send-light and its 2 active mined rules\ndeleted flow otp-send-medium and its 1 active mined rules\n" ||
		!strings.HasPrefix(errOut, "signalgate admin protect delete: flow otp-send-high: DELETE "+path+"/otp-send-high: 404 NOT_FOUND") {
		t.Errorf("a failed DELETE: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	deleteFake(t, f, "acme", views, 2, 1, 0)
	f.On("DELETE", path+"/otp-send-high", apiErr(http.StatusNotFound, "NOT_FOUND", "no such flow"))
	code, out, _ = runAdmin(nil, "-o", "json", "protect", "delete", "otp-send", "--yes", "--tenant", "acme")
	if code != 1 || !jsonEq(t, out, `{"step":"otp-send","deleted":[{"flow":"otp-send-light","active_rules":2},`+
		`{"flow":"otp-send-medium","active_rules":1}],"missing":[]}`) {
		t.Errorf("a failed DELETE, -o json: exit %d, stdout %s", code, out)
	}

	// A flow the step lacks, with --yes: skipped, exit 0.
	deleteFake(t, f, "acme", []string{views[1]}, 1)
	n = len(f.Requests())
	code, out, errOut = runAdmin(nil, "protect", "delete", "otp-send", "--yes", "--tenant", "acme")
	if code != 0 || out != "deleted flow otp-send-medium and its 1 active mined rules\nstep otp-send is deleted; manual rules are kept\n" ||
		errOut != "signalgate admin protect delete: no flow otp-send-light: skipped\nsignalgate admin protect delete: no flow otp-send-high: skipped\n" {
		t.Errorf("missing flows: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if got := requestLines(writes(f.Requests()[n:])); len(got) != 2 || !strings.HasPrefix(got[0], "PATCH "+path+"/otp-send-medium?") ||
		!strings.HasPrefix(got[1], "DELETE "+path+"/otp-send-medium?") {
		t.Errorf("missing flows: writes %v", got)
	}

	// No flow of the step: exit 1, nothing sent after the read.
	deleteFake(t, f, "acme", []string{strings.Replace(flowView, `"signup-medium"`, `"login-guard"`, 1)})
	n = len(f.Requests())
	code, out, errOut = runAdmin(nil, "protect", "delete", "otp-send", "--yes", "--tenant", "acme")
	if code != 1 || out != "" || errOut != "signalgate admin protect delete: step otp-send is not protected: no flow otp-send-light, otp-send-medium or otp-send-high\n" {
		t.Errorf("delete of a step that is not protected: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if reqs := f.Requests()[n:]; len(reqs) != 1 || reqs[0].Method != "GET" {
		t.Errorf("delete of a step that is not protected sent %v", requestLines(reqs))
	}

	// Not a step, or not one argument: usage errors, nothing sent.
	n = len(f.Requests())
	for _, args := range [][]string{{"Bad_Step", "--yes"}, {"--yes"}, {"otp-send", "signup", "--yes"}, {"otp-send", "--yes=maybe"}} {
		if code, _, errOut := runAdmin(nil, append([]string{"protect", "delete", "--tenant", "acme"}, args...)...); code != 2 || !strings.HasSuffix(errOut, AdminUsage) {
			t.Errorf("delete %v: exit %d, stderr %q", args, code, errOut)
		}
	}
	if reqs := f.Requests()[n:]; len(reqs) != 0 {
		t.Errorf("delete usage errors sent %v", requestLines(reqs))
	}
}

// A --set number equal to zero goes out as 0: the server stores -0 as 0,
// so a re-run with the same --set finds the step unchanged.
func TestAdmin_ProtectSetNegativeZero(t *testing.T) {
	f := newFakeAdmin(t)
	bodies := protectBodies(t)
	flowsPath := "/admin/v1/tenants/acme/flows"
	f.On("POST", flowsPath, apiErr(http.StatusConflict, "CONFLICT", "the tenant has a flow named it already"))
	for _, b := range bodies {
		f.On("GET", flowsPath+"/"+b.Name, okData(storedFlowView(t, "acme", b, func(s *flowspec.FlowSpec) { s.ConversionThreshold = 0 }, true)))
	}
	code, out, errOut := runAdmin(nil, "protect", "--method", "otp_send", "--target", "otp_verified", "--tenant", "acme",
		"--set", "conversion_threshold=-0")
	if code != 0 || !strings.HasPrefix(out, "unchanged flow otp-send-light\nunchanged flow otp-send-medium\nunchanged flow otp-send-high\n") {
		t.Errorf("a re-run with -0 over a stored 0: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	for _, r := range f.Requests() {
		if r.Method == "POST" && !strings.Contains(r.Body, `"conversion_threshold":0`) {
			t.Errorf("POST %s: body %s, want conversion_threshold 0", r.Path, r.Body)
		}
		if r.Method == "PUT" {
			t.Errorf("a re-run with -0 over a stored 0 sent PUT %s", r.Path)
		}
	}
}
