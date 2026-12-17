package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/SignalGate/signalgate/docs/recipes"
	"github.com/SignalGate/signalgate/internal/adminclient"
	"github.com/SignalGate/signalgate/internal/cli/redact"
	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
)

var flowColumns = []column{
	col("NAME", "name"), col("ENABLED", "enabled"), col("METHOD", "spec.method"), col("TARGET", "spec.target_method"),
	col("ACTION", "spec.action"), col("STRATEGY", "spec.strategy"), col("SCHEDULE", "spec.schedule"),
	col("LAST_RUN_STATUS", "last_run_status"), col("LAST_RUN_AT", "last_run_at"),
}

// flowMembers is the order describe prints a flow in: the last run first,
// as `flows get` is how an operator reads it.
var flowMembers = []string{"name", "enabled", "last_run_status", "last_error", "last_run_at", "last_run_metrics", "spec", "created_at", "updated_at"}

// flowNameArg checks a flow name given as an argument offline.
func flowNameArg(name string) error {
	if !flowNameRe.MatchString(name) {
		return usagef("%q is not a flow name (3 to 64 characters of a-z, 0-9 and -)", name)
	}
	return nil
}

func flowsList(a *adminRun, args []string) error {
	fs := a.flags()
	p := addPageFlags(fs)
	if _, err := a.parse(fs, args, 0, 0); err != nil {
		return err
	}
	return a.list(a.tenantPath("flows"), nil, p, flowColumns)
}

func flowsGet(a *adminRun, args []string) error {
	pos, err := a.parse(a.flags(), args, 1, 1)
	if err != nil {
		return err
	}
	if err := flowNameArg(pos[0]); err != nil {
		return err
	}
	data, err := a.do("GET", a.tenantPath("flows", pos[0]), nil, nil)
	if err != nil {
		return err
	}
	return a.printData(data, flowMembers...)
}

// keysNamedElsewhere are the create-body members `flows create` takes from
// its arguments, never from --set.
var keysNamedElsewhere = map[string]string{
	"name": "the name argument", "method": "--method", "target_method": "--target",
	"tenant_id": "--tenant", "enabled": "--disabled",
}

// specSets parses --set KEY=VALUE arguments into spec members: the value
// is JSON when it parses and a string otherwise; included_fields also
// takes a comma-separated list. A key twice is a usage error.
func specSets(sets []string, named map[string]string) (map[string]any, error) {
	return parseSets(sets, func(key string) error {
		if where, taken := named[key]; taken {
			return usagef("--set %s: give it with %s", key, where)
		}
		return nil
	}, false)
}

// parseSets is the parser of specSets and of protect's --set: each
// KEY=VALUE is split at its first "=", a key refuse refuses is its usage
// error, and the value is decoded as specSets says. A key given twice is a
// usage error, or with lastWins (protect) takes its last value.
func parseSets(sets []string, refuse func(key string) error, lastWins bool) (map[string]any, error) {
	out := map[string]any{}
	for _, s := range sets {
		key, value, ok := strings.Cut(s, "=")
		if !ok || key == "" {
			return nil, usagef("--set %q: write KEY=VALUE", s)
		}
		if err := refuse(key); err != nil {
			return nil, err
		}
		if _, dup := out[key]; dup && !lastWins {
			return nil, usagef("--set %s is given twice", key)
		}
		if key == "included_fields" && !strings.HasPrefix(strings.TrimSpace(value), "[") {
			list, err := stringList(value)
			if err != nil {
				return nil, err
			}
			out[key] = list
			continue
		}
		out[key] = jsonOrString(value)
	}
	return out, nil
}

// readBodyFile reads a JSON request body from a file, or stdin for "-".
func readBodyFile(a *adminRun, path string) (json.RawMessage, error) {
	var raw []byte
	var err error
	if path == "-" {
		raw, err = io.ReadAll(io.LimitReader(a.stdin, maxBodyFile+1))
	} else {
		raw, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, usagef("--file: %v", redact.Error(err))
	}
	if len(raw) > maxBodyFile {
		return nil, usagef("--file: larger than %d bytes", maxBodyFile)
	}
	if !json.Valid(raw) {
		return nil, usagef("--file: not JSON")
	}
	return json.RawMessage(raw), nil
}

// maxBodyFile is the admin plane's body limit (1 MiB).
const maxBodyFile = 1 << 20

func flowsCreate(a *adminRun, args []string) error {
	fs := a.flags()
	method := fs.String("method", "", "the method the flow mines")
	target := fs.String("target", "", "the target_method")
	disabled := fs.Bool("disabled", false, "create the flow paused")
	file := fs.String("file", "", "a create body in JSON")
	var sets multiFlag
	fs.Var(&sets, "set", "KEY=VALUE spec member, repeated")
	pos, err := a.parse(fs, args, 0, 1)
	if err != nil {
		return err
	}
	var body any
	if *file != "" {
		if len(pos) != 0 || *method != "" || *target != "" || *disabled || len(sets) != 0 {
			return usagef("--file takes the whole body: no name, --method, --target, --set or --disabled with it")
		}
		if body, err = readBodyFile(a, *file); err != nil {
			return err
		}
	} else {
		if len(pos) != 1 {
			return usagef("name the flow")
		}
		if err := flowNameArg(pos[0]); err != nil {
			return err
		}
		if *method == "" || *target == "" {
			return usagef("--method and --target are required")
		}
		spec, err := specSets(sets, keysNamedElsewhere)
		if err != nil {
			return err
		}
		spec["name"], spec["method"], spec["target_method"] = pos[0], *method, *target
		if *disabled {
			spec["enabled"] = false
		}
		body = spec
	}
	data, err := a.do("POST", a.tenantPath("flows"), nil, body)
	if err != nil {
		return err
	}
	return a.printData(data, flowMembers...)
}

// flowsApply is `flows apply`: the recipe expanded for the method pair,
// one flow create (POST) per flow, in the recipe's order. A flow whose name
// the tenant already uses (409 CONFLICT) is read back: when its stored spec
// and enabled equal the expansion (with the flow-spec defaults the server
// applies) it is "unchanged" and counts as applied, so a re-run succeeds;
// when they differ the flow is a failure that names the differing keys and
// --replace, unless --replace is given, which PUTs the expansion (a full
// replace: a changed method is still refused by the server). Every flow is
// tried; any failure is exit 1. The closing hint names only the applied
// flows that run in shadow mode (enabled, action dry_run_block), and the
// paused ones apart.
func flowsApply(a *adminRun, args []string) error {
	fs := a.flags()
	name := fs.String("recipe", "", "an embedded recipe")
	file := fs.String("recipe-file", "", "a recipe file")
	method := fs.String("method", "", "the method the flows mine")
	target := fs.String("target", "", "the target_method")
	prefix := fs.String("prefix", "", "the flow-name prefix (default: the method)")
	replace := fs.Bool("replace", false, "replace a flow that exists and differs from the recipe")
	if _, err := a.parse(fs, args, 0, 0); err != nil {
		return err
	}
	var r recipes.Recipe
	var err error
	switch {
	case (*name == "") == (*file == ""):
		names, _ := recipes.Names()
		return usagef("give one of --recipe NAME (%s) and --recipe-file PATH", strings.Join(names, ", "))
	case *name != "":
		if r, err = recipes.Load(*name); err != nil {
			return usagef("--recipe: %v", redact.Quoted(err))
		}
	default:
		raw, rerr := os.ReadFile(*file)
		if rerr != nil {
			return usagef("--recipe-file: %v", redact.Error(rerr))
		}
		if r, err = recipes.Parse(raw); err != nil {
			return usagef("--recipe-file: %v", redact.Quoted(err))
		}
	}
	states, err := applyRecipe(a, r, *method, *target, *prefix, applyOptions{replace: *replace})
	if err != nil {
		return err
	}
	a.applyHint(states)
	return nil
}

// applyOptions are applyRecipe's choices: replace is --replace, the others
// are protect's.
type applyOptions struct {
	replace bool
	// keepMode keeps each flow's action and enabled (protect).
	keepMode bool
	// settings are protect's --set values: step-level spec keys that go
	// into every flow's body, checked offline before any request
	// (withSettings). With analysis_window among them, a light flow whose
	// create the server refuses on that key stops the run (aboveRetention).
	settings map[string]any
}

// applyRecipe is the body of `flows apply` and `protect`: r expanded for
// the method pair, then applyFlow per flow in the recipe's order, every
// flow tried. It prints each flow's outcome (table) or the applied flows
// (json), and on any failure the count, and returns errReported; else the
// applied flows' enabled and action. With keepMode (protect) a flow's
// action and enabled are its own: a stored flow that differs from the
// recipe only there is unchanged and its line names its mode, and
// --replace keeps them. The one flow that is not always tried: with
// protect's --set analysis_window, when the server refuses the first
// flow's create because the window is above its retention, no other flow
// is tried (the same value would be refused for each).
func applyRecipe(a *adminRun, r recipes.Recipe, method, target, prefix string, opt applyOptions) ([]appliedFlow, error) {
	if method == "" || target == "" {
		return nil, usagef("--method and --target are required")
	}
	// Without --prefix the flow names are built from the method, and every
	// line of the output names them, so a method pair that may hold a
	// secret (a URL with user info, a key typed in the wrong place) is
	// refused before anything is built from it: lower-casing and dashes
	// would hide it from the redactor, not remove it. With --prefix the
	// pair is sent as typed and stored as the flows' method and target;
	// the messages of this command quote it only through the redactor, and
	// -o json prints the flows as the server answers them.
	if prefix == "" {
		for _, f := range []struct{ flag, value string }{{"--method", method}, {"--target", target}} {
			if redact.Sensitive(f.value) {
				return nil, usagef("%s %q holds an \"@\", \"://\", sga_ or sgk_, as a secret may and a method name does not; "+
					"without --prefix such a --method or --target is refused (the flow names are built from --method): pass --prefix", f.flag, f.value)
			}
		}
	}
	bodies, err := r.Expand(prefix, method, target)
	if err != nil {
		// The error quotes the flow name built from --prefix (or the
		// method) and the method: redacted when sensitive.
		return nil, usagef("%v", redact.Quoted(err))
	}
	if len(opt.settings) > 0 {
		if bodies, err = withSettings(a.tenant.value, bodies, opt.settings); err != nil {
			return nil, err
		}
	}
	_, windowSet := opt.settings["analysis_window"]
	applied := make([]json.RawMessage, 0, len(bodies))
	printApplied := func() error {
		if a.output != outputJSON {
			return nil
		}
		out, err := marshalJSON(applied)
		if err != nil {
			return err
		}
		return writeJSON(a.stdout, out)
	}
	var states []appliedFlow
	failed := 0
	for i, b := range bodies {
		data, outcome, err := a.applyFlow(b, opt.replace, opt.keepMode)
		if err != nil {
			failed++
			// With --prefix the method pair is sent as typed, and both the
			// comparison below and a server's refusal may quote it: every
			// quoted value that may hold a secret prints as <redacted>.
			fmt.Fprintf(a.stderr, "signalgate admin %s: flow %s: %v\n", a.cmd, b.Name, redact.Quoted(err))
			if i == 0 && windowSet && aboveRetention(err) {
				fmt.Fprintf(a.stderr, "signalgate admin %s: analysis_window is above this server's bound (CH_RETENTION_DAYS); no other flow was tried\n", a.cmd)
				if err := printApplied(); err != nil {
					return nil, err
				}
				return nil, errReported
			}
			continue
		}
		state := appliedState(b.Name, data)
		applied = append(applied, data)
		states = append(states, state)
		if opt.keepMode && outcome != appliedCreated {
			a.say("%s flow %s%s", outcome, b.Name, state.modeNote())
		} else {
			a.say("%s flow %s", outcome, b.Name)
		}
	}
	if err := printApplied(); err != nil {
		return nil, err
	}
	if failed > 0 {
		fmt.Fprintf(a.stderr, "signalgate admin %s: %d of %d flows were not applied\n", a.cmd, failed, len(bodies))
		return nil, errReported
	}
	return states, nil
}

// Outcomes of one flow of `flows apply`.
const (
	appliedCreated   = "created"
	appliedUnchanged = "unchanged"
	appliedReplaced  = "replaced"
)

// applyFlow applies one expanded flow: POST, and on a taken name the
// comparison with the stored flow (and with replace, the PUT). With
// keepMode the comparison leaves out action and enabled, and the PUT
// carries the stored flow's. It returns the flow's answer data and the
// outcome.
func (a *adminRun) applyFlow(b recipes.FlowBody, replace, keepMode bool) (json.RawMessage, string, error) {
	data, err := a.do("POST", a.tenantPath("flows"), nil, json.RawMessage(b.Body))
	if err == nil {
		return data, appliedCreated, nil
	}
	if !adminclient.IsCode(err, http.StatusConflict, "CONFLICT") {
		return nil, "", err
	}
	stored, err := doAs[json.RawMessage](a, "GET", a.tenantPath("flows", b.Name), nil, nil)
	if err != nil {
		return nil, "", fmt.Errorf("the tenant has this flow already, and reading it failed: %w", err)
	}
	want, err := expandedFlow(a.tenant.value, b)
	if err != nil {
		return nil, "", err
	}
	diff, err := want.diff(stored, keepMode, nil)
	if err != nil {
		return nil, "", err
	}
	if len(diff) == 0 {
		return stored, appliedUnchanged, nil
	}
	if !replace {
		switch {
		case keepMode && diff.hasStepKey():
			// A step-level key: the step's --set values, or their defaults.
			return nil, "", fmt.Errorf("the tenant has this flow already, and it differs from the recipe in %s: pass --replace to put the recipe's values back; its action and enabled stay, and its method cannot change "+
				"(give the same --set values to keep the step's settings; --replace without them puts the defaults back)", diff)
		case keepMode:
			return nil, "", fmt.Errorf("the tenant has this flow already, and it differs from the recipe in %s: pass --replace to put the recipe's values back (its action and enabled stay; its method cannot change)",
				diff)
		}
		return nil, "", fmt.Errorf("the tenant has this flow already, and it differs from the recipe in %s: pass --replace to replace it with the recipe's (its method cannot change)",
			diff)
	}
	put := want.put
	if keepMode {
		if put, err = want.putKeeping(appliedState(b.Name, stored)); err != nil {
			return nil, "", err
		}
	}
	data, err = a.do("PUT", a.tenantPath("flows", b.Name), nil, put)
	if err != nil {
		return nil, "", err
	}
	return data, appliedReplaced, nil
}

// putKeeping is the replace body with a stored flow's enabled and action
// in place of the recipe's: protect --replace restores the other members
// and never moves a step between shadow mode and live.
func (e expansion) putKeeping(mode appliedFlow) (json.RawMessage, error) {
	var body map[string]json.RawMessage
	if err := json.Unmarshal(e.put, &body); err != nil {
		return nil, err
	}
	body["enabled"], _ = json.Marshal(mode.enabled)
	if mode.action != "" {
		body["action"], _ = json.Marshal(mode.action)
	}
	return marshalJSON(body)
}

// expansion is one expanded flow as the server would store it.
type expansion struct {
	name    string
	enabled bool
	spec    flowspec.FlowSpec
	// put is the replace body: the expansion's flat body with enabled set.
	put json.RawMessage
}

// expandedFlow decodes one expanded flow of the tenant with the flow-spec
// defaults the server applies to a create (flowspec.Decode).
func expandedFlow(tenant string, b recipes.FlowBody) (expansion, error) {
	var body map[string]json.RawMessage
	if err := json.Unmarshal(b.Body, &body); err != nil {
		return expansion{}, fmt.Errorf("the recipe's flow %s: %v", b.Name, redact.Quoted(err))
	}
	e := expansion{name: b.Name, enabled: flowspec.DefaultEnabled}
	if v, ok := body["enabled"]; ok {
		if err := json.Unmarshal(v, &e.enabled); err != nil {
			return expansion{}, fmt.Errorf("the recipe's flow %s: enabled is true or false", b.Name)
		}
	}
	delete(body, "enabled")
	specRaw, err := json.Marshal(body)
	if err != nil {
		return expansion{}, err
	}
	key := flowspec.FlowKey{TenantID: tenant, Name: b.Name}
	if e.spec, err = flowspec.Decode(key, specRaw); err != nil {
		// The error may quote a value of the method pair.
		return expansion{}, fmt.Errorf("the recipe's flow %s: %v", b.Name, redact.Quoted(err))
	}
	body["enabled"], _ = json.Marshal(e.enabled)
	if e.put, err = marshalJSON(body); err != nil {
		return expansion{}, err
	}
	return e, nil
}

// memberDiff is one member of a stored flow that differs from the
// expansion: its key and its "key: stored X, recipe Y" text.
type memberDiff struct {
	key, text string
}

// memberDiffs are the differing members of one flow.
type memberDiffs []memberDiff

// String joins the members' texts with "; ".
func (d memberDiffs) String() string {
	texts := make([]string, len(d))
	for i, m := range d {
		texts[i] = m.text
	}
	return strings.Join(texts, "; ")
}

// hasStepKey reports whether a step-level key (protect --set) differs.
func (d memberDiffs) hasStepKey() bool {
	for _, m := range d {
		if slices.Contains(stepKeys, m.key) {
			return true
		}
	}
	return false
}

// diff compares the expansion with a stored flow's answer data and returns
// one "key: stored X, recipe Y" entry per member that differs (enabled and
// the spec keys, in the stored order), each value through diffValue. With
// keepMode, enabled and action are left out: they are the flow's mode,
// which protect keeps. The keys of skip are left out too (protect status
// leaves out a step's settings).
func (e expansion) diff(stored json.RawMessage, keepMode bool, skip map[string]bool) (memberDiffs, error) {
	var view struct {
		Enabled bool            `json:"enabled"`
		Spec    json.RawMessage `json:"spec"`
	}
	if err := json.Unmarshal(stored, &view); err != nil {
		return nil, fmt.Errorf("the stored flow %s is not a flow: %v", e.name, redact.Quoted(err))
	}
	got, err := flowspec.Decode(e.spec.Key(), view.Spec)
	if err != nil {
		// The error may quote a stored value, the method pair's included.
		return nil, fmt.Errorf("the stored flow %s: %v", e.name, redact.Quoted(err))
	}
	var out memberDiffs
	if !keepMode && view.Enabled != e.enabled {
		out = append(out, memberDiff{"enabled", fmt.Sprintf("enabled: stored %t, recipe %t", view.Enabled, e.enabled)})
	}
	gotKeys, err := canonicalMembers(got)
	if err != nil {
		return nil, err
	}
	wantKeys, err := canonicalMembers(e.spec)
	if err != nil {
		return nil, err
	}
	for _, k := range flowspec.Keys() {
		if keepMode && k == "action" || skip[k] {
			continue
		}
		if !bytes.Equal(gotKeys[k], wantKeys[k]) {
			out = append(out, memberDiff{k, fmt.Sprintf("%s: stored %s, recipe %s", k, diffValue(gotKeys[k]), diffValue(wantKeys[k]))})
		}
	}
	return out, nil
}

// diffValue is one side of a differing member as diff prints it: its
// canonical JSON, or redact.Redacted when the value may hold a secret (an
// "@", "://", sga_ or sgk_ in the JSON text or in the string it encodes).
// With --prefix the method pair is sent as typed, so the stored or the
// expanded method and target_method may be a URL with user info or a key
// typed in the wrong place.
func diffValue(raw json.RawMessage) string {
	if redact.Sensitive(string(raw)) {
		return redact.Redacted
	}
	var s string
	if json.Unmarshal(raw, &s) == nil && redact.Sensitive(s) {
		return redact.Redacted
	}
	return string(raw)
}

// canonicalMembers is a spec's canonical JSON by member.
func canonicalMembers(s flowspec.FlowSpec) (map[string]json.RawMessage, error) {
	raw, err := flowspec.Canonical(s)
	if err != nil {
		return nil, err
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return m, nil
}

// appliedFlow is what the closing hint of `flows apply` reads of one
// applied flow; protect's also reads its last run in view.
type appliedFlow struct {
	name    string
	enabled bool
	action  string
	view    json.RawMessage
}

// appliedState reads the enabled and action of an applied flow's answer
// (the name is the expansion's).
func appliedState(name string, data json.RawMessage) appliedFlow {
	var view struct {
		Enabled bool `json:"enabled"`
		Spec    struct {
			Action string `json:"action"`
		} `json:"spec"`
	}
	_ = json.Unmarshal(data, &view)
	return appliedFlow{name: name, enabled: view.Enabled, action: view.Spec.Action, view: data}
}

// modeNote is what protect adds to the line of a flow that was there
// already: " (paused)" when it is disabled, " (live)" when it blocks, and
// nothing in shadow mode, the recipe's.
func (s appliedFlow) modeNote() string {
	switch {
	case !s.enabled:
		return " (paused)"
	case s.action == string(rule.ActionBlock):
		return " (live)"
	}
	return ""
}

// applyHint ends `flows apply` (table output): the go-live command for the
// applied flows still in shadow mode (enabled, dry_run_block), and the
// paused ones apart. Flows already live in block need nothing.
func (a *adminRun) applyHint(states []appliedFlow) {
	var shadow, paused []string
	for _, s := range states {
		switch {
		case !s.enabled:
			paused = append(paused, s.name)
		case s.action == string(rule.ActionDryRunBlock):
			shadow = append(shadow, s.name)
		}
	}
	if len(shadow) > 0 {
		a.say("these flows run in shadow mode (dry_run_block); take them live together with\n  %s flows action %s block", a.hintCommand(), strings.Join(shadow, " "))
	}
	a.pausedHint(paused)
}

// pausedHint names the paused flows (table output) and the command that
// starts one; it prints nothing without one. flows apply, protect status
// and protect live and shadow end with it.
func (a *adminRun) pausedHint(paused []string) {
	if len(paused) > 0 {
		a.say("these flows are paused (enabled false); start one with\n  %s flows enable <name>   (%s)", a.hintCommand(), strings.Join(paused, ", "))
	}
}

func flowsEnable(a *adminRun, args []string) error  { return flowsPatchEnabled(a, args, true) }
func flowsDisable(a *adminRun, args []string) error { return flowsPatchEnabled(a, args, false) }

func flowsPatchEnabled(a *adminRun, args []string, enabled bool) error {
	pos, err := a.parse(a.flags(), args, 1, 1)
	if err != nil {
		return err
	}
	if err := flowNameArg(pos[0]); err != nil {
		return err
	}
	data, err := a.do("PATCH", a.tenantPath("flows", pos[0]), nil, map[string]any{"enabled": enabled})
	if err != nil {
		return err
	}
	if a.output == outputJSON {
		return writeJSON(a.stdout, data)
	}
	if enabled {
		a.say("enabled flow %s", pos[0])
	} else {
		a.say("paused flow %s (the worker removes its mined rules)", pos[0])
	}
	return nil
}

func flowsDelete(a *adminRun, args []string) error {
	pos, err := a.parse(a.flags(), args, 1, 1)
	if err != nil {
		return err
	}
	if err := flowNameArg(pos[0]); err != nil {
		return err
	}
	if _, err := a.do("DELETE", a.tenantPath("flows", pos[0]), nil, nil); err != nil {
		return err
	}
	a.say("deleted flow %s and its mined rules", pos[0])
	return nil
}

// flowsAction is `flows action <name>... block|dry_run_block [--force]`:
// one PATCH {action} per flow (the go-live and rollback step), with
// ?force=true past a tripped guard. Every flow is tried; any failure is
// exit 1.
func flowsAction(a *adminRun, args []string) error {
	fs := a.flags()
	force := fs.Bool("force", false, "go live although the last run tripped the guard")
	pos, err := a.parse(fs, args, 2, -1)
	if err != nil {
		return err
	}
	names, action := pos[:len(pos)-1], pos[len(pos)-1]
	if !validFlowAction(action) {
		return usagef("the last argument is the action, block or dry_run_block (got %q)", action)
	}
	for _, n := range names {
		if err := flowNameArg(n); err != nil {
			return err
		}
	}
	_, err = setFlowActions(a, names, action, *force)
	return err
}

// setFlowActions is the loop of `flows action`, `protect live` and
// `protect shadow`: one PATCH {action} per flow, with ?force=true past a
// tripped guard, every flow tried. It prints each flow's line (table) or
// the updated flows (json); any failure is printed and errReported. It
// returns each updated flow's enabled and action, as the PATCH answered,
// with errReported too: the flows that were switched before or after a
// failure.
func setFlowActions(a *adminRun, names []string, action string, force bool) ([]appliedFlow, error) {
	var q url.Values
	if force {
		q = url.Values{"force": {"true"}}
	}
	updated := make([]json.RawMessage, 0, len(names))
	var states []appliedFlow
	failed := 0
	for _, n := range names {
		data, err := a.do("PATCH", a.tenantPath("flows", n), q, map[string]any{"action": action})
		if err != nil {
			failed++
			fmt.Fprintf(a.stderr, "signalgate admin %s: flow %s: %v\n", a.cmd, n, err)
			if adminclient.IsCode(err, 409, "GUARD_TRIPPED") && !force {
				fmt.Fprintf(a.stderr, "  the last run of %s tripped the blast-radius guard; preview the flow, or pass --force to go live anyway\n", n)
			}
			continue
		}
		updated = append(updated, data)
		states = append(states, appliedState(n, data))
		a.say("flow %s: action %s", n, action)
	}
	if a.output == outputJSON {
		out, err := marshalJSON(updated)
		if err != nil {
			return nil, err
		}
		if err := writeJSON(a.stdout, out); err != nil {
			return nil, err
		}
	}
	if failed > 0 {
		return states, errReported
	}
	return states, nil
}

func validFlowAction(s string) bool {
	for _, act := range flowspec.FlowActions() {
		if rule.Action(s) == act {
			return true
		}
	}
	return false
}

// previewPoll is how often `flows preview --wait` reads the preview (a
// test seam).
var previewPoll = time.Second

// defaultPreviewWait bounds `flows preview --wait`.
const defaultPreviewWait = 30 * time.Minute

// previewState is what `flows preview` reads of a preview.
type previewState struct {
	Name        string    `json:"name"`
	RequestedAt time.Time `json:"requested_at"`
	Status      string    `json:"status"`
	Error       *string   `json:"error"`
}

func flowsPreview(a *adminRun, args []string) error {
	fs := a.flags()
	wait := fs.Bool("wait", false, "wait for the worker's pass and print its result")
	waitTimeout := fs.Duration("wait-timeout", defaultPreviewWait, "how long --wait waits")
	last := fs.Bool("last", false, "print the latest preview without a new request")
	var sets multiFlag
	fs.Var(&sets, "set", "KEY=VALUE override, repeated")
	pos, err := a.parse(fs, args, 1, 1)
	if err != nil {
		return err
	}
	name := pos[0]
	if err := flowNameArg(name); err != nil {
		return err
	}
	if *waitTimeout <= 0 {
		return usagef("--wait-timeout must be positive")
	}
	path := a.tenantPath("flows", name, "preview")
	if *last {
		if *wait || len(sets) > 0 {
			return usagef("--last reads the stored preview: no --set or --wait with it")
		}
		data, err := a.do("GET", path, nil, nil)
		if err != nil {
			return err
		}
		return a.printPreview(data)
	}
	override, err := specSets(sets, map[string]string{
		"name": "the name argument (a preview cannot rename the flow)", "tenant_id": "--tenant",
		"method": "a new flow (a preview cannot change the method)",
	})
	if err != nil {
		return err
	}
	body := map[string]any{}
	if len(override) > 0 {
		body["override"] = override
	}
	data, err := a.do("POST", path, nil, body)
	if err != nil {
		return err
	}
	var req previewState
	if err := json.Unmarshal(data, &req); err != nil {
		return fmt.Errorf("POST %s: %v", path, err)
	}
	if !*wait {
		if a.output == outputJSON {
			return writeJSON(a.stdout, data)
		}
		a.say("requested a preview of flow %s at %s; the worker runs it once.\nread it with: %s flows preview %s --last (or request with --wait)",
			name, req.RequestedAt.UTC().Format(time.RFC3339), a.hintCommand(), name)
		return nil
	}
	deadline := time.Now().Add(*waitTimeout)
	for {
		time.Sleep(previewPoll)
		data, err = a.do("GET", path, nil, nil)
		if err != nil {
			return err
		}
		var cur previewState
		if err := json.Unmarshal(data, &cur); err != nil {
			return fmt.Errorf("GET %s: %v", path, err)
		}
		if !cur.RequestedAt.Equal(req.RequestedAt) {
			return fmt.Errorf("a newer preview request of flow %s (at %s) replaced this one", name, cur.RequestedAt.UTC().Format(time.RFC3339Nano))
		}
		if cur.Status != "pending" {
			if err := a.printPreview(data); err != nil {
				return err
			}
			if !previewHasResult(cur.Status) {
				return errReported
			}
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the preview of flow %s is still pending after %s (is the worker running?); read it later with --last", name, *waitTimeout)
		}
	}
}

func previewHasResult(status string) bool {
	switch status {
	case "ok", "zero_rules", "guard_tripped":
		return true
	}
	return false
}

// printPreview writes a preview: JSON, or its status, the summary line
// ("would mine 12 rules · block 8.3% of signup and signup_verified events ·
// conversion 0.40% → 3.1%"), the guard and the strongest candidates.
func (a *adminRun) printPreview(data json.RawMessage) error {
	if a.output == outputJSON {
		return writeJSON(a.stdout, data)
	}
	v, err := decodeValue(data)
	if err != nil {
		return err
	}
	p, _ := v.(map[string]any)
	fmt.Fprintf(a.stdout, "preview of flow %s: %s (requested %s", formatValue(p["name"]), formatValue(p["status"]), formatValue(p["requested_at"]))
	if p["ran_at"] != nil {
		fmt.Fprintf(a.stdout, ", ran %s", formatValue(p["ran_at"]))
	}
	fmt.Fprintln(a.stdout, ")")
	if o, ok := p["override"].(map[string]any); ok && len(o) > 0 {
		fmt.Fprintf(a.stdout, "override: %s\n", compact(o))
	}
	if e := p["error"]; e != nil {
		fmt.Fprintf(a.stdout, "error: %s\n", formatValue(e))
	}
	res, ok := p["result"].(map[string]any)
	if !ok {
		if formatValue(p["status"]) == "pending" {
			fmt.Fprintln(a.stdout, "the worker has not run it yet")
		}
		return nil
	}
	fmt.Fprintln(a.stdout, previewSummary(p, res))
	if g, _ := res["guard"].(map[string]any); g != nil && g["tripped"] == true {
		fmt.Fprintf(a.stdout, "guard tripped: %s (a scheduled run with this spec would store no rules)\n", formatValue(g["message"]))
	}
	if res["budget_cut"] == true {
		fmt.Fprintln(a.stdout, "the pass ran out of its wall_clock_budget; the candidates are what it found until then")
	}
	cands, _ := res["candidates"].([]any)
	if len(cands) == 0 {
		return nil
	}
	shown := cands
	if len(shown) > previewCandidatesShown {
		shown = shown[:previewCandidatesShown]
	}
	fmt.Fprintf(a.stdout, "strongest candidates (%d of %s):\n", len(shown), formatValue(res["candidates_total"]))
	return writeTable(a.stdout, []column{
		col("SUPPORT", "support"),
		{header: "CONVERSION", cell: func(m map[string]any) string { return percent(lookup(m, "conversion")) }},
		{header: "PREDICATES", cell: func(m map[string]any) string { return formatStoredPredicates(m["predicates"]) }},
	}, shown)
}

// previewCandidatesShown is how many candidates the table output lists.
const previewCandidatesShown = 10

func previewSummary(p, res map[string]any) string {
	m, _ := res["metrics"].(map[string]any)
	spec, _ := p["spec"].(map[string]any)
	rules := formatValue(lookup(m, "rules_mined"))
	noun := "rules"
	if rules == "1" {
		noun = "rule"
	}
	return fmt.Sprintf("would mine %s %s · block %s of %s and %s events · conversion %s → %s",
		rules, noun, percent(lookup(m, "prediction_if_block.blocked_fraction")),
		formatValue(spec["method"]), formatValue(spec["target_method"]),
		percent(lookup(m, "base_conversion")), percent(lookup(m, "prediction_if_block.survivor_conversion")))
}

// percent prints a fraction as a percentage: one decimal from 1%, two
// significant digits below; "n/a" for null.
func percent(v any) string {
	n, ok := v.(json.Number)
	if !ok {
		return "n/a"
	}
	f, err := n.Float64()
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return "n/a"
	}
	pct := f * 100
	if pct == 0 || math.Abs(pct) >= 1 {
		return strconv.FormatFloat(pct, 'f', 1, 64) + "%"
	}
	return strconv.FormatFloat(pct, 'g', 2, 64) + "%"
}

// formatStoredPredicates prints mined predicates (an in value is a JSON
// array in text) like formatPredicates.
func formatStoredPredicates(v any) string {
	m, ok := v.(map[string]any)
	if !ok {
		return "-"
	}
	shown := map[string]any{}
	for field, raw := range m {
		p, _ := raw.(map[string]any)
		if p == nil {
			continue
		}
		q := map[string]any{"operator": p["operator"]}
		if s, ok := p["value"].(string); ok {
			var list []any
			if p["operator"] == "in" && json.Unmarshal([]byte(s), &list) == nil {
				q["values"] = list
			} else {
				q["value"] = s
			}
		}
		shown[field] = q
	}
	return formatPredicates(shown)
}
