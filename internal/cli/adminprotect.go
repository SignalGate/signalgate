package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mattn/go-isatty"

	"github.com/SignalGate/signalgate/docs/recipes"
	"github.com/SignalGate/signalgate/internal/adminclient"
	"github.com/SignalGate/signalgate/internal/cli/redact"
	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/core/runmetrics"
)

// protect is the standard setup of one step: the light, medium and high
// flows of the light-medium-high recipe on one method pair, created,
// inspected, taken live, paused, resumed and deleted together. It is a
// client-side command, like flows apply: the server has no recipe or step
// concept. A step is the flows' prefix, and its flows are found by their
// names, <step>-light, <step>-medium and <step>-high.

// Step modes, from the enabled and action of a step's flows.
const (
	modeShadow     = "shadow"     // every flow enabled, dry_run_block
	modeLive       = "live"       // every flow enabled, block
	modePaused     = "paused"     // every flow disabled
	modeMixed      = "mixed"      // any other combination
	modeIncomplete = "incomplete" // one or two of the three flows exist
)

// protectNow is the clock of protect status's ages (a test seam).
var protectNow = time.Now

// protectRecipe is the recipe protect applies.
func protectRecipe() (recipes.Recipe, error) {
	r, err := recipes.Load(recipes.LightMediumHigh)
	if err != nil {
		return recipes.Recipe{}, fmt.Errorf("the embedded recipe %s: %v", recipes.LightMediumHigh, err)
	}
	return r, nil
}

// stepArg checks a step given as an argument offline: the names of its
// flows must be flow names (at most 64 characters).
func stepArg(r recipes.Recipe, step string) error {
	longest := 0
	for _, f := range r.Flows {
		longest = max(longest, len(f.Suffix))
	}
	ok := step != ""
	for _, n := range r.Names(step) {
		ok = ok && flowNameRe.MatchString(n)
	}
	if !ok {
		return usagef("%q is not a step: a step is the prefix of its flows' names, as protect prints it (a-z, 0-9 and -, at most %d characters)",
			step, 64-1-longest)
	}
	return nil
}

// stepKeys are the step-level spec keys: protect --set gives them to all
// three flows of a step, and protect status shows them as the step's
// settings, in this order.
var stepKeys = []string{"conversion_threshold", "min_num_el_in_group", "analysis_window", "max_blocked_fraction", "max_num_rules_flow"}

// recipeKeys are the keys the recipe sets for each flow.
var recipeKeys = []string{"strategy", "schedule", "wall_clock_budget", "included_fields"}

// protectSetKey refuses a --set key of protect that is not a step-level
// key, naming the command that changes it.
func protectSetKey(key string) error {
	switch {
	case slices.Contains(stepKeys, key):
		return nil
	case slices.Contains(recipeKeys, key):
		return usagef("--set %s: the recipe sets %s for each flow; to change it, use your own recipe: flows apply --recipe-file FILE", key, key)
	case key == "rule_lifespan":
		return usagef("--set rule_lifespan: each flow's rule_lifespan follows its schedule (1.5 x schedule, at least 1h); to change it, use your own recipe: flows apply --recipe-file FILE")
	case key == "action":
		return usagef("--set action: use protect live or protect shadow")
	case key == "enabled":
		return usagef("--set enabled: use protect pause or protect resume")
	}
	return usagef("--set %s: protect sets only %s", key, andList(stepKeys))
}

// settingsLimits are the limits of protect's offline check of --set: the
// widest retention internal/config accepts, so the check never refuses an
// analysis_window a server could take. The server knows its own bound.
var settingsLimits = flowspec.Limits{RetentionDays: 36500}

// zeroAsZero writes a --set number equal to zero as 0. The server stores
// -0 as 0, so a -0 sent as written would differ from the stored value on
// every later re-run with the same --set.
func zeroAsZero(settings map[string]any) {
	for k, v := range settings {
		if n, ok := v.(json.Number); ok {
			if f, err := n.Float64(); err == nil && f == 0 {
				settings[k] = json.Number("0")
			}
		}
	}
}

// withSettings adds protect's --set values to every expanded flow body and
// checks each body as the server will (flowspec.DecodeAndValidate), before
// any request: an issue on a --set key is a usage error, and the server
// judges the other keys, as without --set. analysis_window is refused here
// only when it is not above 0: its upper bound is the server's
// CH_RETENTION_DAYS, which the admin API does not expose.
func withSettings(tenant string, bodies []recipes.FlowBody, settings map[string]any) ([]recipes.FlowBody, error) {
	out := make([]recipes.FlowBody, 0, len(bodies))
	for _, b := range bodies {
		var body map[string]json.RawMessage
		if err := json.Unmarshal(b.Body, &body); err != nil {
			return nil, fmt.Errorf("the recipe's flow %s: %v", b.Name, redact.Quoted(err))
		}
		for k, v := range settings {
			raw, err := json.Marshal(v)
			if err != nil {
				return nil, usagef("--set %s: %v", k, err)
			}
			body[k] = raw
		}
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		spec := maps.Clone(body)
		delete(spec, "enabled")
		specRaw, err := json.Marshal(spec)
		if err != nil {
			return nil, err
		}
		_, _, err = flowspec.DecodeAndValidate(flowspec.FlowKey{TenantID: tenant, Name: b.Name}, specRaw, settingsLimits)
		if err := settingsIssues(err, settings); err != nil {
			return nil, err
		}
		out = append(out, recipes.FlowBody{Name: b.Name, Body: raw})
	}
	return out, nil
}

// settingsIssues is the usage error of the issues of a flow-spec check on
// the --set keys ("--set KEY: <message>", joined by "; "), or nil when it
// has none. An analysis_window out of range counts only when it is not
// above 0.
func settingsIssues(err error, settings map[string]any) error {
	ve, ok := flowspec.AsValidationError(err)
	if !ok {
		return nil
	}
	var msgs []string
	for _, is := range ve.Issues {
		if _, set := settings[is.Field]; !set {
			continue
		}
		msg := is.Message
		if is.Field == "analysis_window" && is.Code == flowspec.IssueOutOfRange {
			s, _ := settings[is.Field].(string)
			d, perr := time.ParseDuration(s)
			if perr != nil || d > 0 {
				continue
			}
			msg = fmt.Sprintf("must be above 0 (got %s)", d)
		}
		// The message may quote the value typed: a quoted value that may
		// hold a secret prints as <redacted>.
		msgs = append(msgs, fmt.Sprintf("--set %s: %v", is.Field, redact.Quoted(errors.New(msg))))
	}
	if len(msgs) == 0 {
		return nil
	}
	return &usageError{msg: strings.Join(msgs, "; ")}
}

// aboveRetention reports whether err is the server's refusal of a flow
// create on its analysis_window (400 VALIDATION_FAILED with a detail on
// that field): a window above the server's CH_RETENTION_DAYS. The server
// validates a create before it checks the name, so a re-run gets it too.
func aboveRetention(err error) bool {
	var e *adminclient.Error
	if !errors.As(err, &e) || e.Method != "POST" || e.Status != http.StatusBadRequest || e.Code != "VALIDATION_FAILED" {
		return false
	}
	for _, d := range e.Details {
		if d.Field == "analysis_window" {
			return true
		}
	}
	return false
}

// protectApply is `protect --method M --target T [--prefix P]
// [--set KEY=VALUE]... [--replace]`: the recipe's three flows, created as
// flows apply creates them (the same bodies, refusals and one create per
// flow), with the --set values of the step-level keys in every flow. A
// re-run keeps each flow's mode: a flow that differs from the recipe only
// in action or enabled is unchanged, so a re-run never rolls a live step
// back, and --replace puts the recipe's other members back, with the --set
// values of this command line, and the flow's action and enabled.
func protectApply(a *adminRun, args []string) error {
	fs := a.flags()
	method := fs.String("method", "", "the method of the step")
	target := fs.String("target", "", "the target_method")
	prefix := fs.String("prefix", "", "the step, the flows' name prefix (default: the method)")
	replace := fs.Bool("replace", false, "put the recipe's values back in a flow that differs, keeping its action and enabled")
	var sets multiFlag
	fs.Var(&sets, "set", "KEY=VALUE step-level spec key for all three flows, repeated")
	if _, err := a.parse(fs, args, 0, 0); err != nil {
		return err
	}
	settings, err := parseSets(sets, protectSetKey, true)
	if err != nil {
		return err
	}
	zeroAsZero(settings)
	r, err := protectRecipe()
	if err != nil {
		return err
	}
	states, err := applyRecipe(a, r, *method, *target, *prefix, applyOptions{replace: *replace, keepMode: true, settings: settings})
	if err != nil {
		return err
	}
	step := *prefix
	if step == "" {
		step = recipes.Prefix(*method)
	}
	a.protectHint(step, states)
	return nil
}

// stepMode is the mode of a step's flows (all of them present).
func stepMode(flows []appliedFlow) string {
	paused, live, shadow := 0, 0, 0
	for _, f := range flows {
		switch {
		case !f.enabled:
			paused++
		case f.action == string(rule.ActionBlock):
			live++
		case f.action == string(rule.ActionDryRunBlock):
			shadow++
		}
	}
	switch len(flows) {
	case shadow:
		return modeShadow
	case live:
		return modeLive
	case paused:
		return modePaused
	}
	return modeMixed
}

// protectHint ends protect (table output): what the step's mode is and the
// commands that come next. In shadow mode, when an applied flow's last run
// tripped the guard, protect live would be refused: protect status's guard
// advice (guardHint) replaces it.
func (a *adminRun) protectHint(step string, flows []appliedFlow) {
	cmd := a.hintCommand()
	switch mode := stepMode(flows); mode {
	case modeShadow:
		a.say("step %s is protected in shadow mode: its three flows mine rules that answer\n"+
			"dry_run_block and block nothing yet. See what they find with\n  %s protect status %s", step, cmd, step)
		var tripped []trippedFlow
		for _, f := range flows {
			if t, ok := trippedView(f.name, f.view); ok {
				tripped = append(tripped, t)
			}
		}
		if len(tripped) > 0 {
			a.guardHint(fmt.Sprintf("so protect live %s is refused", step), step, tripped)
			return
		}
		a.say("and take the step live with\n  %s protect live %s", cmd, step)
	case modeLive:
		a.say("step %s is live: a match of any of its three flows blocks. See what they find with\n  %s protect status %s\n"+
			"and take the step back to shadow mode with\n  %s protect shadow %s", step, cmd, step, cmd, step)
	default:
		a.say("step %s is protected, and its three flows are %s. See each one with\n  %s protect status %s",
			step, modeWords[mode], cmd, step)
	}
}

// modeWords says what a mode other than shadow and live means.
var modeWords = map[string]string{
	modePaused: "paused (enabled false)",
	modeMixed:  "not in one mode (mixed)",
}

// protectedStep is one step of protect status: the recipe's flow names for
// it and, in the same order, each flow's view (nil when the tenant has no
// flow of that name) and active rule count.
type protectedStep struct {
	name  string
	names []string
	views []json.RawMessage
	rules []int
}

// present returns the enabled and action of the flows the step has.
func (s protectedStep) present() []appliedFlow {
	var out []appliedFlow
	for i, v := range s.views {
		if v != nil {
			out = append(out, appliedState(s.names[i], v))
		}
	}
	return out
}

// missing returns the names of the flows the step lacks.
func (s protectedStep) missing() []string {
	out := []string{}
	for i, v := range s.views {
		if v == nil {
			out = append(out, s.names[i])
		}
	}
	return out
}

// mode is the step's mode: incomplete when a flow is missing.
func (s protectedStep) mode() string {
	if len(s.missing()) > 0 {
		return modeIncomplete
	}
	return stepMode(s.present())
}

// trippedFlow is a flow of a step whose last run tripped the blast-radius
// guard, with the last_error that run stored.
type trippedFlow struct {
	name, lastError string
}

// tripped returns the step's flows whose last_run_status is guard_tripped,
// in the recipe's order. The server refuses to switch such a flow to block
// (409 GUARD_TRIPPED) unless ?force=true.
func (s protectedStep) tripped() []trippedFlow {
	var out []trippedFlow
	for i, v := range s.views {
		if f, ok := trippedView(s.names[i], v); ok {
			out = append(out, f)
		}
	}
	return out
}

// trippedView reads one flow's view: the flow and its last_error when its
// last_run_status is guard_tripped (false for a nil view).
func trippedView(name string, v json.RawMessage) (trippedFlow, bool) {
	if v == nil {
		return trippedFlow{}, false
	}
	var view struct {
		LastRunStatus *string `json:"last_run_status"`
		LastError     *string `json:"last_error"`
	}
	if json.Unmarshal(v, &view) != nil || view.LastRunStatus == nil ||
		*view.LastRunStatus != string(runmetrics.RunStatusGuardTripped) {
		return trippedFlow{}, false
	}
	f := trippedFlow{name: name}
	if view.LastError != nil {
		f.lastError = *view.LastError
	}
	return f, true
}

// guardLine names one tripped flow and its last_error.
func (f trippedFlow) guardLine() string {
	if f.lastError == "" {
		return "flow " + f.name + ": its last run tripped the blast-radius guard"
	}
	return "flow " + f.name + ": its last run tripped the blast-radius guard: " + f.lastError
}

// guardWaysOn is the two ways on for a step with tripped flows, after
// lead: preview each tripped flow, or take the step live anyway with
// protect live --force.
func (a *adminRun) guardWaysOn(lead, step string, tripped []trippedFlow) string {
	cmd := a.hintCommand()
	var b strings.Builder
	what := "the flow"
	if len(tripped) > 1 {
		what = "the flows"
	}
	fmt.Fprintf(&b, "%s; preview %s with\n", lead, what)
	for _, f := range tripped {
		fmt.Fprintf(&b, "  %s flows preview %s --wait\n", cmd, f.name)
	}
	fmt.Fprintf(&b, "or take the step live anyway with\n  %s protect live %s --force", cmd, step)
	return b.String()
}

// guardHint is protect status's advice for a step with tripped flows in
// place of a plain protect live, which the server would refuse: each
// tripped flow and its guard, then lead and the two ways on.
func (a *adminRun) guardHint(lead, step string, tripped []trippedFlow) {
	for _, f := range tripped {
		a.say("%s", f.guardLine())
	}
	a.say("%s", a.guardWaysOn(lead, step, tripped))
}

// totalRules is the sum of the flows' active rules.
func (s protectedStep) totalRules() int {
	n := 0
	for _, r := range s.rules {
		n += r
	}
	return n
}

// protectStatus is `protect status [<step>]`: without a step, one row per
// step that has any of the recipe's flow names (incomplete with one or
// two); with one, a row per flow, the flows that differ from the recipe in
// more than their mode, and the next command. In place of a plain protect
// live, a step whose flow's last run tripped the guard gets that flow's
// guard and the two ways on (guardHint), below the steps table too. A
// step with none of its flows is exit 1. -o json prints the flows as the
// server answers them, with their active rule counts.
func protectStatus(a *adminRun, args []string) error {
	pos, err := a.parse(a.flags(), args, 0, 1)
	if err != nil {
		return err
	}
	r, err := protectRecipe()
	if err != nil {
		return err
	}
	if len(pos) == 1 {
		if err := stepArg(r, pos[0]); err != nil {
			return err
		}
	}
	views, err := a.allItems(a.tenantPath("flows"), nil)
	if err != nil {
		return err
	}
	steps, err := groupSteps(r, views)
	if err != nil {
		return err
	}
	if len(pos) == 1 {
		s, ok := steps[pos[0]]
		if !ok {
			return fmt.Errorf("step %s is not protected: no flow %s (protect --method … --target …)", pos[0], orList(r.Names(pos[0])))
		}
		if err := a.countRules(&s); err != nil {
			return err
		}
		return a.printStep(r, s)
	}
	names := make([]string, 0, len(steps))
	for n := range steps {
		names = append(names, n)
	}
	sort.Strings(names)
	ordered := make([]protectedStep, 0, len(names))
	for _, n := range names {
		s := steps[n]
		if err := a.countRules(&s); err != nil {
			return err
		}
		ordered = append(ordered, s)
	}
	return a.printSteps(r, ordered)
}

// groupSteps sorts the tenant's flows into steps by name: a flow named
// <step>-<suffix> for a suffix of the recipe belongs to <step>.
func groupSteps(r recipes.Recipe, views []json.RawMessage) (map[string]protectedStep, error) {
	steps := map[string]protectedStep{}
	for _, v := range views {
		var flow struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(v, &flow); err != nil {
			return nil, fmt.Errorf("a flow of the list is not a flow: %v", err)
		}
		for i, f := range r.Flows {
			step, ok := strings.CutSuffix(flow.Name, "-"+f.Suffix)
			if !ok || step == "" {
				continue
			}
			s, seen := steps[step]
			if !seen {
				s = protectedStep{name: step, names: r.Names(step), views: make([]json.RawMessage, len(r.Flows)), rules: make([]int, len(r.Flows))}
			}
			s.views[i] = v
			steps[step] = s
			break
		}
	}
	return steps, nil
}

// countRules reads each present flow's active rules (GET …/rules?flow=
// &active=true, every page).
func (a *adminRun) countRules(s *protectedStep) error {
	for i, v := range s.views {
		if v == nil {
			continue
		}
		items, err := a.allItems(a.tenantPath("rules"), url.Values{"flow": {s.names[i]}, "active": {"true"}})
		if err != nil {
			return err
		}
		s.rules[i] = len(items)
	}
	return nil
}

// allItems GETs a list route page by page, the largest pages the server
// serves, and returns every item.
func (a *adminRun) allItems(path string, query url.Values) ([]json.RawMessage, error) {
	q := cloneValues(query)
	q.Set("limit", strconv.Itoa(maxPageLimit))
	var items []json.RawMessage
	for {
		data, err := a.do("GET", path, q, nil)
		if err != nil {
			return nil, err
		}
		var pg page
		if err := json.Unmarshal(data, &pg); err != nil {
			return nil, fmt.Errorf("GET %s: the answer is not a page: %v", path, err)
		}
		items = append(items, pg.Items...)
		if pg.NextCursor == nil || *pg.NextCursor == "" {
			return items, nil
		}
		q.Set("cursor", *pg.NextCursor)
	}
}

// orList joins names as "a, b or c".
func orList(names []string) string {
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " or " + names[len(names)-1]
}

// andList joins names as "a, b and c".
func andList(names []string) string {
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// stepSetting is one setting of a step: a step-level key whose value is
// the same in every flow the step has and differs from its default, both
// as the canonical spec JSON has them.
type stepSetting struct {
	key          string
	value, deflt json.RawMessage
}

// settings returns the step's settings in stepKeys' order. A key whose
// values differ between the step's flows is not a setting (protect status
// reports it per flow, as a difference from the recipe). A flow whose
// spec does not decode leaves the step with none.
func (s protectedStep) settings() []stepSetting {
	defaults, err := canonicalMembers(flowspec.Defaults(flowspec.FlowKey{}, flowspec.Partial{}))
	if err != nil {
		return nil
	}
	var members []map[string]json.RawMessage
	for i, v := range s.views {
		if v == nil {
			continue
		}
		var view struct {
			Spec json.RawMessage `json:"spec"`
		}
		if json.Unmarshal(v, &view) != nil {
			return nil
		}
		spec, err := flowspec.Decode(flowspec.FlowKey{Name: s.names[i]}, view.Spec)
		if err != nil {
			return nil
		}
		m, err := canonicalMembers(spec)
		if err != nil {
			return nil
		}
		members = append(members, m)
	}
	var out []stepSetting
	for _, k := range stepKeys {
		if len(members) == 0 {
			break
		}
		v := members[0][k]
		same := !bytes.Equal(v, defaults[k])
		for _, m := range members[1:] {
			same = same && bytes.Equal(m[k], v)
		}
		if same {
			out = append(out, stepSetting{key: k, value: v, deflt: defaults[k]})
		}
	}
	return out
}

// plainJSON is a setting's value as protect status prints it: a string
// (a duration) without its quotes, a number as the JSON has it.
func plainJSON(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	return string(raw)
}

// stepJSON is one step as -o json prints it.
type stepJSON struct {
	Step     string                 `json:"step"`
	Mode     string                 `json:"mode"`
	Rules    int                    `json:"rules"`
	Flows    []flowJSON             `json:"flows"`
	Missing  []string               `json:"missing"`
	Settings map[string]settingJSON `json:"settings"`
}

// flowJSON is one flow of a step: the server's view and its active rules.
type flowJSON struct {
	Flow        json.RawMessage `json:"flow"`
	ActiveRules int             `json:"active_rules"`
}

// settingJSON is one setting of a step: its value and its default, as the
// spec JSON has them (numbers as numbers, durations as strings).
type settingJSON struct {
	Value   json.RawMessage `json:"value"`
	Default json.RawMessage `json:"default"`
}

func (s protectedStep) toJSON() stepJSON {
	out := stepJSON{Step: s.name, Mode: s.mode(), Rules: s.totalRules(), Flows: []flowJSON{}, Missing: s.missing(),
		Settings: map[string]settingJSON{}}
	for i, v := range s.views {
		if v != nil {
			out.Flows = append(out.Flows, flowJSON{Flow: v, ActiveRules: s.rules[i]})
		}
	}
	for _, st := range s.settings() {
		out.Settings[st.key] = settingJSON{Value: st.value, Default: st.deflt}
	}
	return out
}

// textColumns are columns whose cell is the row's string of that header.
func textColumns(headers ...string) []column {
	cols := make([]column, len(headers))
	for i, h := range headers {
		cols[i] = column{header: h, cell: func(m map[string]any) string {
			s, _ := m[h].(string)
			return s
		}}
	}
	return cols
}

// printSteps writes protect status without a step: the table, then
// guardHint for each step in shadow or mixed mode with a tripped flow.
func (a *adminRun) printSteps(r recipes.Recipe, steps []protectedStep) error {
	if a.output == outputJSON {
		items := make([]stepJSON, 0, len(steps))
		for _, s := range steps {
			items = append(items, s.toJSON())
		}
		out, err := marshalJSON(map[string]any{"items": items})
		if err != nil {
			return err
		}
		return writeJSON(a.stdout, out)
	}
	headers := []string{"STEP", "METHOD", "TARGET", "MODE", "RULES"}
	for _, f := range r.Flows {
		headers = append(headers, strings.ToUpper(f.Suffix))
	}
	rows := make([]any, 0, len(steps))
	for _, s := range steps {
		row := map[string]any{"STEP": s.name, "MODE": s.mode(), "RULES": strconv.Itoa(s.totalRules()),
			"METHOD": s.distinct("spec.method"), "TARGET": s.distinct("spec.target_method")}
		for i, f := range r.Flows {
			row[strings.ToUpper(f.Suffix)] = tierCell(s.views[i])
		}
		rows = append(rows, row)
	}
	if err := writeTable(a.stdout, textColumns(headers...), rows); err != nil {
		return err
	}
	// A step that would go live next (shadow or mixed) and has a tripped
	// flow: the guard and the two ways on, as protect status <step> says.
	for _, s := range steps {
		if mode := s.mode(); mode != modeShadow && mode != modeMixed {
			continue
		}
		if tripped := s.tripped(); len(tripped) > 0 {
			a.guardHint(fmt.Sprintf("so protect live %s is refused", s.name), s.name, tripped)
		}
	}
	return nil
}

// distinct is the different values of a member across the step's flows,
// joined by ", ".
func (s protectedStep) distinct(path string) string {
	var out []string
	for _, v := range s.views {
		if v == nil {
			continue
		}
		val, err := decodeValue(v)
		if err != nil {
			continue
		}
		m, _ := val.(map[string]any)
		cell := formatValue(lookup(m, path))
		if !slices.Contains(out, cell) {
			out = append(out, cell)
		}
	}
	if len(out) == 0 {
		return "-"
	}
	return strings.Join(out, ", ")
}

// tierCell is one flow's cell of the steps table: its last run's status
// and age, "not run yet", or "-" when the step has no such flow.
func tierCell(view json.RawMessage) string {
	if view == nil {
		return "-"
	}
	var v struct {
		LastRunStatus *string    `json:"last_run_status"`
		LastRunAt     *time.Time `json:"last_run_at"`
	}
	if err := json.Unmarshal(view, &v); err != nil || v.LastRunStatus == nil {
		return "not run yet"
	}
	if v.LastRunAt == nil {
		return *v.LastRunStatus
	}
	return *v.LastRunStatus + " " + ago(protectNow().Sub(*v.LastRunAt)) + " ago"
}

// ago is a duration as an age: seconds below a minute, minutes below an
// hour, hours below two days, then days.
func ago(d time.Duration) string {
	switch {
	case d < 0:
		return "0s"
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d/time.Second))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d/time.Minute))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d/time.Hour))
	}
	return fmt.Sprintf("%dd", int(d/(24*time.Hour)))
}

// printStep writes protect status <step>: a row per flow, a line per
// setting of the step, a line per flow that differs from the recipe in
// more than action, enabled and the step's settings, the flows the step
// lacks (with the protect that creates them, which gives the step's
// settings as --set values) or else the next command for its mode
// (guardHint in place of protect live when a flow's last run tripped the
// guard, protect resume when the step is paused).
func (a *adminRun) printStep(r recipes.Recipe, s protectedStep) error {
	if a.output == outputJSON {
		out, err := marshalJSON(s.toJSON())
		if err != nil {
			return err
		}
		return writeJSON(a.stdout, out)
	}
	cols := []column{
		col("FLOW", "name"), col("ENABLED", "enabled"), col("ACTION", "spec.action"),
		col("LAST_RUN_STATUS", "last_run_status"), col("LAST_RUN_AT", "last_run_at"),
		{header: "RULES", cell: func(m map[string]any) string { return formatValue(m["active_rules"]) }},
		col("BLOCKED_FRACTION", "last_run_metrics.prediction_if_block.blocked_fraction"),
	}
	var rows []any
	for i, v := range s.views {
		if v == nil {
			continue
		}
		val, err := decodeValue(v)
		if err != nil {
			return err
		}
		m, _ := val.(map[string]any)
		if m == nil {
			return fmt.Errorf("the flow %s is not a flow", s.names[i])
		}
		m["active_rules"] = json.Number(strconv.Itoa(s.rules[i]))
		rows = append(rows, m)
	}
	if err := writeTable(a.stdout, cols, rows); err != nil {
		return err
	}
	// The step's settings: a line each, left out of the comparison with the
	// recipe and named in its hints, as a --replace that keeps them, or a
	// protect that creates a missing flow with them, must give them again.
	settings := s.settings()
	skip := map[string]bool{}
	replace := "--replace puts the recipe's values back; its action and enabled stay"
	create := ""
	if len(settings) > 0 {
		var sets []string
		for _, st := range settings {
			fmt.Fprintf(a.stdout, "%s %s (default %s)\n", st.key, plainJSON(st.value), plainJSON(st.deflt))
			skip[st.key] = true
			sets = append(sets, "--set "+st.key+"="+plainJSON(st.value))
		}
		replace = strings.Join(sets, " ") + " --replace puts the recipe's values back and keeps these settings; its action and enabled stay"
		create = " " + strings.Join(sets, " ")
	}
	for i, v := range s.views {
		if v == nil {
			continue
		}
		diff, err := recipeDiff(r, a.tenant.value, s.name, s.names[i], v, skip)
		if err != nil {
			fmt.Fprintf(a.stdout, "flow %s: %v\n", s.names[i], redact.Quoted(err))
			continue
		}
		if len(diff) > 0 {
			fmt.Fprintf(a.stdout, "flow %s differs from the recipe in %s\n  (protect --method … --target … %s)\n",
				s.names[i], diff, replace)
		}
	}
	missing := s.missing()
	if len(missing) > 0 {
		fmt.Fprintf(a.stdout, "step %s is incomplete: no flow %s (protect --method … --target …%s)\n", s.name, orList(missing), create)
	}
	present := s.present()
	// A paused step gets protect resume below, in place of the paused hint.
	if s.mode() != modePaused {
		a.stepPausedHint(s.name, present)
	}
	if len(missing) > 0 {
		return nil
	}
	// A tripped flow replaces the advice to go live, which the server would
	// refuse, with its guard and the two ways on.
	cmd := a.hintCommand()
	tripped := s.tripped()
	switch mode := stepMode(present); {
	case mode == modePaused:
		a.say("resume it with\n  %s protect resume %s", cmd, s.name)
	case mode == modeShadow && len(tripped) > 0:
		a.guardHint(fmt.Sprintf("so protect live %s is refused", s.name), s.name, tripped)
	case mode == modeShadow:
		a.say("take the step live with\n  %s protect live %s", cmd, s.name)
	case mode == modeLive:
		a.say("take the step back to shadow mode with\n  %s protect shadow %s", cmd, s.name)
	case mode == modeMixed && len(tripped) > 0:
		a.guardHint(fmt.Sprintf("its flows are not in one mode, and protect live %s is refused", s.name), s.name, tripped)
		a.say("or back to shadow mode with\n  %s protect shadow %s", cmd, s.name)
	case mode == modeMixed:
		a.say("its flows are not in one mode: take the step live with\n  %s protect live %s\nor back to shadow mode with\n  %s protect shadow %s",
			cmd, s.name, cmd, s.name)
	}
	return nil
}

// recipeDiff compares one stored flow of a step with the recipe's flow of
// that name, expanded for the flow's own method pair: the members that
// differ other than action, enabled and the keys of skip, the step's
// settings (expansion.diff).
func recipeDiff(r recipes.Recipe, tenant, step, name string, view json.RawMessage, skip map[string]bool) (memberDiffs, error) {
	var v struct {
		Spec struct {
			Method string `json:"method"`
			Target string `json:"target_method"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(view, &v); err != nil {
		return nil, fmt.Errorf("the stored flow is not a flow: %v", err)
	}
	bodies, err := r.Expand(step, v.Spec.Method, v.Spec.Target)
	if err != nil {
		return nil, err
	}
	for _, b := range bodies {
		if b.Name != name {
			continue
		}
		want, err := expandedFlow(tenant, b)
		if err != nil {
			return nil, err
		}
		return want.diff(view, true, skip)
	}
	return nil, nil
}

// protectLive is `protect live <step> [--force]`: the step's three flows
// switch to block, one PATCH each (setFlowActions). Without --force it
// first reads the step's flows, and when the last run of any of them
// tripped the blast-radius guard it switches none: it names each such flow
// with its last_error and the two ways on, and exits 1, so the step is
// never left half live by a refusal it could have seen. A PATCH that still
// fails after flows were switched names them and protect shadow.
func protectLive(a *adminRun, args []string) error {
	fs := a.flags()
	force := fs.Bool("force", false, "go live although a flow's last run tripped the guard")
	pos, err := a.parse(fs, args, 1, 1)
	if err != nil {
		return err
	}
	return protectSetAction(a, pos[0], rule.ActionBlock, *force)
}

// protectShadow is `protect shadow <step>`: the step's three flows go back
// to dry_run_block.
func protectShadow(a *adminRun, args []string) error {
	pos, err := a.parse(a.flags(), args, 1, 1)
	if err != nil {
		return err
	}
	return protectSetAction(a, pos[0], rule.ActionDryRunBlock, false)
}

func protectSetAction(a *adminRun, step string, action rule.Action, force bool) error {
	r, err := protectRecipe()
	if err != nil {
		return err
	}
	if err := stepArg(r, step); err != nil {
		return err
	}
	if action == rule.ActionBlock && !force {
		views, err := a.allItems(a.tenantPath("flows"), nil)
		if err != nil {
			return err
		}
		steps, err := groupSteps(r, views)
		if err != nil {
			return err
		}
		if tripped := steps[step].tripped(); len(tripped) > 0 {
			for _, f := range tripped {
				fmt.Fprintf(a.stderr, "signalgate admin %s: %s\n", a.cmd, f.guardLine())
			}
			fmt.Fprintf(a.stderr, "signalgate admin %s: %s\n", a.cmd, a.guardWaysOn("no flow was switched", step, tripped))
			return errReported
		}
	}
	states, err := setFlowActions(a, r.Names(step), string(action), force)
	if err != nil {
		// A flow refused after others were switched (a run tripped the
		// guard after the check, a flow the step lacks): the step is
		// half live, and protect shadow undoes it.
		if action == rule.ActionBlock && len(states) > 0 {
			names := make([]string, len(states))
			for i, s := range states {
				names[i] = s.name
			}
			verb := "was"
			if len(names) > 1 {
				verb = "were"
			}
			fmt.Fprintf(a.stderr, "signalgate admin %s: only %s %s switched to block; take the step back to shadow mode with\n  %s protect shadow %s\n",
				a.cmd, andList(names), verb, a.hintCommand(), step)
		}
		return err
	}
	// The closing lines follow the PATCH answers: a paused flow mines no
	// new rules, so the step is not in the action's mode, but the PATCH
	// set the action of the auto rules it has left too.
	paused := pausedNames(states)
	switch {
	case len(paused) > 0:
		a.say("step %s's flows are set to %s, but %s", step, action, pausedLeft(paused, action))
	case action == rule.ActionBlock:
		a.say("step %s is live: a match of any of its three flows blocks", step)
	default:
		a.say("step %s is back in shadow mode", step)
	}
	a.stepPausedHint(step, states)
	return nil
}

// pausedLeft names the paused flows of protect live or shadow and says what
// is left of them: a paused flow mines no new rules, and the auto rules it
// still has answer the new action until the worker deletes them (on the
// reconcile that stops the flow's runner) or they expire. With no worker
// running nothing deletes them, and they answer it until they expire.
func pausedLeft(names []string, action rule.Action) string {
	const tail = "until the worker deletes them or they expire"
	if len(names) == 1 {
		return fmt.Sprintf("%s is paused (enabled false):\nit mines no new rules, and any rules it has left answer %s\n%s",
			names[0], action, tail)
	}
	return fmt.Sprintf("%s and %s are paused (enabled false):\nthey mine no new rules, and any rules they have left answer %s\n%s",
		strings.Join(names[:len(names)-1], ", "), names[len(names)-1], action, tail)
}

// pausedNames returns the names of the disabled flows, in order.
func pausedNames(flows []appliedFlow) []string {
	var out []string
	for _, f := range flows {
		if !f.enabled {
			out = append(out, f.name)
		}
	}
	return out
}

// stepPausedHint is pausedHint in the protect commands: when every flow the
// step has is paused, it names protect resume <step>, which starts them
// together, in place of flows enable for each.
func (a *adminRun) stepPausedHint(step string, flows []appliedFlow) {
	paused := pausedNames(flows)
	if len(paused) > 0 && len(paused) == len(flows) {
		a.say("these flows are paused (enabled false); resume the step with\n  %s protect resume %s", a.hintCommand(), step)
		return
	}
	a.pausedHint(paused)
}

// readStep reads the tenant's flows (every page, as protect status does)
// and returns the step's: an error when it has none of its three flows.
func (a *adminRun) readStep(r recipes.Recipe, step string) (protectedStep, error) {
	views, err := a.allItems(a.tenantPath("flows"), nil)
	if err != nil {
		return protectedStep{}, err
	}
	steps, err := groupSteps(r, views)
	if err != nil {
		return protectedStep{}, err
	}
	s, ok := steps[step]
	if !ok {
		return protectedStep{}, fmt.Errorf("step %s is not protected: no flow %s", step, orList(r.Names(step)))
	}
	return s, nil
}

// protectPause is `protect pause <step>`: each flow of the step that is not
// paused in shadow mode already gets one PATCH {"action": "dry_run_block",
// "enabled": false}. In one transaction the server sets the action of the
// flow's auto rules and stops the flow, so the rules a paused flow has left
// (the worker deletes them on its next reconcile, but not always: with no
// worker, or after a restart) only record matches and never block.
func protectPause(a *adminRun, args []string) error {
	pos, err := a.parse(a.flags(), args, 1, 1)
	if err != nil {
		return err
	}
	return protectSetEnabled(a, pos[0], false)
}

// protectResume is `protect resume <step>`: each paused flow of the step
// gets one PATCH {"enabled": true, "action": "dry_run_block"}, so a resumed
// step is in shadow mode, even after a protect live while it was paused. A
// flow that runs is left as it is, live or not.
func protectResume(a *adminRun, args []string) error {
	pos, err := a.parse(a.flags(), args, 1, 1)
	if err != nil {
		return err
	}
	return protectSetEnabled(a, pos[0], true)
}

// protectSetEnabled is the body of protect pause (enabled false) and
// protect resume (true): the step's flows read first, then a PATCH for each
// flow not already as asked, in the recipe's order, every flow tried. It
// prints each flow's line, or -o json the flows as they are after it (the
// PATCH answer, or the flow as read), and on success the step's state and
// the next command. A flow the step lacks or a refused PATCH is printed on
// stderr and errReported, after the others.
func protectSetEnabled(a *adminRun, step string, enabled bool) error {
	r, err := protectRecipe()
	if err != nil {
		return err
	}
	if err := stepArg(r, step); err != nil {
		return err
	}
	s, err := a.readStep(r, step)
	if err != nil {
		return err
	}
	shadow := string(rule.ActionDryRunBlock)
	views := make([]json.RawMessage, 0, len(s.names))
	var states []appliedFlow
	patched, failed := 0, 0
	for i, name := range s.names {
		if s.views[i] == nil {
			failed++
			fmt.Fprintf(a.stderr, "signalgate admin %s: no flow %s\n", a.cmd, name)
			continue
		}
		cur := appliedState(name, s.views[i])
		var body map[string]any
		switch {
		case !enabled && (cur.enabled || cur.action != shadow):
			body = map[string]any{"action": shadow, "enabled": false}
		case enabled && !cur.enabled:
			body = map[string]any{"enabled": true, "action": shadow}
		}
		if body == nil {
			views, states = append(views, s.views[i]), append(states, cur)
			a.say("flow %s: unchanged (%s)", name, flowMode(cur))
			continue
		}
		data, err := a.do("PATCH", a.tenantPath("flows", name), nil, body)
		if err != nil {
			failed++
			fmt.Fprintf(a.stderr, "signalgate admin %s: flow %s: %v\n", a.cmd, name, err)
			continue
		}
		patched++
		views, states = append(views, data), append(states, appliedState(name, data))
		if enabled {
			a.say("flow %s: resumed (%s)", name, shadow)
		} else {
			a.say("flow %s: paused (%s)", name, shadow)
		}
	}
	if a.output == outputJSON {
		out, err := marshalJSON(views)
		if err != nil {
			return err
		}
		if err := writeJSON(a.stdout, out); err != nil {
			return err
		}
	}
	if failed > 0 {
		return errReported
	}
	cmd := a.hintCommand()
	if !enabled {
		if patched == 0 {
			a.say("step %s is paused already", step)
		} else {
			a.say("step %s is paused: it mines nothing, and the rules it has left\n"+
				"only record matches until the worker deletes them or they expire", step)
		}
		a.say("resume it with\n  %s protect resume %s", cmd, step)
		return nil
	}
	mode := stepMode(states)
	switch {
	case patched == 0:
		a.say("step %s is running already", step)
	case mode == modeShadow:
		a.say("step %s is in shadow mode: its flows mine again at once", step)
	default:
		a.say("step %s is running, and its flows are not in one mode (%s)", step, modeMixed)
	}
	if mode == modeLive {
		a.say("take the step back to shadow mode with\n  %s protect shadow %s", cmd, step)
	} else {
		a.say("take the step live with\n  %s protect live %s", cmd, step)
	}
	return nil
}

// flowMode is one flow's mode as protect pause and resume print it:
// paused, live (block) or shadow.
func flowMode(f appliedFlow) string {
	switch {
	case !f.enabled:
		return modePaused
	case f.action == string(rule.ActionBlock):
		return modeLive
	}
	return modeShadow
}

// stdinIsTerminal reports whether protect delete can ask on stdin: an
// *os.File that the terminal ioctl accepts (go-isatty). A pipe, a file or
// /dev/null is not one. A test seam, like protectNow.
var stdinIsTerminal = func(r io.Reader) bool {
	f, ok := r.(*os.File)
	return ok && isatty.IsTerminal(f.Fd())
}

// deletedStep is protect delete's -o json: the flows it deleted, each with
// the active rules counted before, and the flows the step lacked.
type deletedStep struct {
	Step    string        `json:"step"`
	Deleted []deletedFlow `json:"deleted"`
	Missing []string      `json:"missing"`
}

// deletedFlow is one deleted flow of protect delete's -o json.
type deletedFlow struct {
	Flow        string `json:"flow"`
	ActiveRules int    `json:"active_rules"`
}

// protectDelete is `protect delete <step> [--yes]`: the step's flows and
// their active rules read first; without --yes, the listing and a question
// on stderr, answered on stdin (no terminal: nothing is written); then each
// flow gets PATCH {"action": "dry_run_block"}, so a flow left behind by a
// later failure never blocks, and each flow whose PATCH succeeded is
// DELETEd. The server deletes a flow's auto rules with it, in one
// transaction; manual rules are never touched. A flow the step lacks is
// skipped, never DELETEd (that would delete orphan rules of its name and
// answer 404). Every PATCH comes before any DELETE, every flow is tried,
// and a failed request is printed on stderr and exit 1, after the others.
func protectDelete(a *adminRun, args []string) error {
	fs := a.flags()
	yes := fs.Bool("yes", false, "delete without asking")
	pos, err := a.parse(fs, args, 1, 1)
	if err != nil {
		return err
	}
	step := pos[0]
	r, err := protectRecipe()
	if err != nil {
		return err
	}
	if err := stepArg(r, step); err != nil {
		return err
	}
	s, err := a.readStep(r, step)
	if err != nil {
		return err
	}
	if err := a.countRules(&s); err != nil {
		return err
	}
	if !*yes && !a.confirmDelete(s) {
		return errReported
	}
	failed := 0
	shadowed := make([]bool, len(s.names))
	for i, name := range s.names {
		if s.views[i] == nil {
			continue
		}
		if _, err := a.do("PATCH", a.tenantPath("flows", name), nil, map[string]any{"action": string(rule.ActionDryRunBlock)}); err != nil {
			failed++
			fmt.Fprintf(a.stderr, "signalgate admin %s: flow %s: %v\n", a.cmd, name, err)
			continue
		}
		shadowed[i] = true
	}
	out := deletedStep{Step: step, Deleted: []deletedFlow{}, Missing: s.missing()}
	for i, name := range s.names {
		switch {
		case s.views[i] == nil:
			fmt.Fprintf(a.stderr, "signalgate admin %s: no flow %s: skipped\n", a.cmd, name)
			continue
		case !shadowed[i]:
			continue
		}
		if _, err := a.do("DELETE", a.tenantPath("flows", name), nil, nil); err != nil {
			failed++
			fmt.Fprintf(a.stderr, "signalgate admin %s: flow %s: %v\n", a.cmd, name, err)
			continue
		}
		out.Deleted = append(out.Deleted, deletedFlow{Flow: name, ActiveRules: s.rules[i]})
		a.say("deleted flow %s and its %d active mined rules", name, s.rules[i])
	}
	if a.output == outputJSON {
		data, err := marshalJSON(out)
		if err != nil {
			return err
		}
		if err := writeJSON(a.stdout, data); err != nil {
			return err
		}
	}
	if failed > 0 {
		return errReported
	}
	a.say("step %s is deleted; manual rules are kept", step)
	return nil
}

// confirmDelete is protect delete's question, on stderr in both output
// modes: each flow of the step with its active rules (or that it lacks
// it), then, when stdin is a terminal, the question and one line read from
// stdin. It reports whether the answer is y or yes, in any case; any
// other answer prints "nothing deleted". Without a terminal it asks
// nothing and refuses: a script passes --yes.
func (a *adminRun) confirmDelete(s protectedStep) bool {
	present := 0
	for i, name := range s.names {
		if s.views[i] == nil {
			fmt.Fprintf(a.stderr, "no flow %s\n", name)
			continue
		}
		present++
		fmt.Fprintf(a.stderr, "flow %s: %d active rules\n", name, s.rules[i])
	}
	if !stdinIsTerminal(a.stdin) {
		fmt.Fprintf(a.stderr, "signalgate admin %s: no terminal to confirm on; pass --yes\n", a.cmd)
		return false
	}
	fmt.Fprintf(a.stderr, "delete step %s: these %d flows and their %d active mined rules? manual rules stay. [y/N] ",
		s.name, present, s.totalRules())
	line, err := bufio.NewReader(a.stdin).ReadString('\n')
	if err != nil {
		// No newline came (end of input): end the question's line.
		fmt.Fprintln(a.stderr)
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true
	}
	fmt.Fprintln(a.stderr, "nothing deleted")
	return false
}
