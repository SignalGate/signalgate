package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
)

// flowNameRe is the flow-name format of the flow API (pinned against the
// admin plane's FlowNamePattern by a test).
var flowNameRe = regexp.MustCompile(`^[a-z0-9-]{3,64}$`)

var ruleColumns = []column{
	col("ID", "id"), col("TYPE", "type"), col("METHOD", "method"), col("ACTION", "action"),
	col("PRIORITY", "priority"), col("ACTIVE", "active"), col("SOURCE_FLOW", "source_flow"),
	{header: "PREDICATES", cell: func(m map[string]any) string { return formatPredicates(m["predicates"]) }},
}

var ruleMembers = []string{"id", "type", "method", "action", "priority", "enabled", "active", "predicates", "description",
	"source_flow", "expires_at", "created_at", "updated_at", "deleted_at"}

// defaultManualPriority is the priority the server gives a manual rule; a
// flow's default is 20, so a manual allow at this priority outranks a
// flow's block.
const defaultManualPriority = rule.DefaultManualPriority

// maxRulePriority is the highest manual rule priority (10000), above every
// flow's (at most 1000), so allow --like can outrank any auto rule.
const maxRulePriority = rule.MaxManualPriority

func rulesList(a *adminRun, args []string) error {
	fs := a.flags()
	p := addPageFlags(fs)
	typ := fs.String("type", "", "auto or manual")
	flow := fs.String("flow", "", "rules mined by this flow")
	method := fs.String("method", "", "rules of this method")
	active := fs.String("active", "", "true or false")
	if _, err := a.parse(fs, args, 0, 0); err != nil {
		return err
	}
	q := url.Values{}
	switch *typ {
	case "":
	case "auto", "manual":
		q.Set("type", *typ)
	default:
		return usagef("--type must be auto or manual (got %q)", *typ)
	}
	if *flow != "" {
		if err := flowNameArg(*flow); err != nil {
			return err
		}
		q.Set("flow", *flow)
	}
	if *method != "" {
		q.Set("method", *method)
	}
	switch *active {
	case "":
	case "true", "false":
		q.Set("active", *active)
	default:
		return usagef("--active must be true or false (got %q)", *active)
	}
	return a.list(a.tenantPath("rules"), q, p, ruleColumns)
}

func rulesGet(a *adminRun, args []string) error {
	pos, err := a.parse(a.flags(), args, 1, 1)
	if err != nil {
		return err
	}
	if err := idArg("a rule", pos[0]); err != nil {
		return err
	}
	data, err := a.do("GET", a.tenantPath("rules", pos[0]), nil, nil)
	if err != nil {
		return err
	}
	return a.printData(data, ruleMembers...)
}

func rulesRemove(a *adminRun, args []string) error {
	pos, err := a.parse(a.flags(), args, 1, 1)
	if err != nil {
		return err
	}
	if err := idArg("a rule", pos[0]); err != nil {
		return err
	}
	if _, err := a.do("DELETE", a.tenantPath("rules", pos[0]), nil, nil); err != nil {
		return err
	}
	a.say("deleted rule %s", pos[0])
	return nil
}

// ruleOptions are the flags a manual rule create shares with allow --like.
type ruleOptions struct {
	priority    int
	prioritySet bool
	description string
	expiresAt   string
}

func addRuleOptions(fs *flag.FlagSet) *ruleOptions {
	o := &ruleOptions{}
	fs.Func("priority", "0 to 10000", func(v string) error {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > maxRulePriority {
			return fmt.Errorf("--priority must be an integer from 0 to %d", maxRulePriority)
		}
		o.priority, o.prioritySet = n, true
		return nil
	})
	fs.StringVar(&o.description, "description", "", "why the rule exists")
	fs.StringVar(&o.expiresAt, "expires-at", "", "RFC 3339 expiry")
	return o
}

func rulesAdd(a *adminRun, args []string) error {
	fs := a.flags()
	o := addRuleOptions(fs)
	method := fs.String("method", "", "the rule's method")
	action := fs.String("action", "", "allow, dry_run_block or block")
	file := fs.String("file", "", "a create body in JSON")
	var preds multiFlag
	fs.Var(&preds, "pred", "FIELD=OPERATOR[:VALUE], repeated")
	if _, err := a.parse(fs, args, 0, 0); err != nil {
		return err
	}
	var body any
	if *file != "" {
		if *method != "" || *action != "" || len(preds) > 0 || o.prioritySet || o.description != "" || o.expiresAt != "" {
			return usagef("--file takes the whole body: no other rule flag with it")
		}
		raw, err := readBodyFile(a, *file)
		if err != nil {
			return err
		}
		body = raw
	} else {
		if *method == "" || *action == "" || o.description == "" || len(preds) == 0 {
			return usagef("--method, --action, --description and at least one --pred are required")
		}
		if !rule.Action(*action).Valid() {
			return usagef("--action must be allow, dry_run_block or block (got %q)", *action)
		}
		predicates, err := parsePreds(preds)
		if err != nil {
			return err
		}
		b := map[string]any{"method": *method, "predicates": predicates, "action": *action, "description": o.description}
		if err := o.into(b); err != nil {
			return err
		}
		body = b
	}
	data, err := a.do("POST", a.tenantPath("rules"), nil, body)
	if err != nil {
		return err
	}
	return a.printData(data, ruleMembers...)
}

func (o *ruleOptions) into(b map[string]any) error {
	if o.prioritySet {
		b["priority"] = o.priority
	}
	if o.expiresAt != "" {
		if err := checkRFC3339("expires-at", o.expiresAt); err != nil {
			return err
		}
		b["expires_at"] = o.expiresAt
	}
	return nil
}

// parsePreds parses --pred FIELD=OPERATOR[:VALUE] arguments into the rules
// API's predicate shapes: {operator: in, values} (VALUE a JSON array of
// strings or a comma-separated list), {operator: missing} (no VALUE) and
// {operator, value} for every other operator.
func parsePreds(preds []string) (map[string]any, error) {
	out := map[string]any{}
	for _, p := range preds {
		field, rest, ok := strings.Cut(p, "=")
		if !ok || field == "" || rest == "" {
			return nil, usagef("--pred %q: write FIELD=OPERATOR:VALUE (or FIELD=missing)", p)
		}
		if _, dup := out[field]; dup {
			return nil, usagef("--pred %s is given twice (a rule has one predicate per field)", field)
		}
		op, value, hasValue := strings.Cut(rest, ":")
		switch rule.Operator(op) {
		case rule.OpMissing:
			if hasValue {
				return nil, usagef("--pred %s=missing takes no value", field)
			}
			out[field] = map[string]any{"operator": op}
		case rule.OpIn:
			if !hasValue {
				return nil, usagef("--pred %s=in needs values: in:a,b or in:[\"a\",\"b\"]", field)
			}
			list, err := stringList(value)
			if err != nil {
				return nil, err
			}
			out[field] = map[string]any{"operator": op, "values": list}
		default:
			if !knownOperator(op) {
				return nil, usagef("--pred %s: unknown operator %q (%s)", field, op, operatorNames())
			}
			if !hasValue {
				return nil, usagef("--pred %s=%s needs a value: %s=%s:VALUE", field, op, field, op)
			}
			out[field] = map[string]any{"operator": op, "value": value}
		}
	}
	return out, nil
}

func knownOperator(op string) bool {
	for _, o := range rule.Operators() {
		if string(o) == op {
			return true
		}
	}
	return false
}

func operatorNames() string {
	ops := rule.Operators()
	names := make([]string, len(ops))
	for i, op := range ops {
		names[i] = string(op)
	}
	return strings.Join(names, ", ")
}

// likeRule is what `rules allow --like` reads of the rule it starts from.
type likeRule struct {
	ID         string                     `json:"id"`
	Type       string                     `json:"type"`
	Method     string                     `json:"method"`
	Priority   int                        `json:"priority"`
	SourceFlow string                     `json:"source_flow"`
	Predicates map[string]json.RawMessage `json:"predicates"`
}

// rulesAllow is `rules allow --like <id>`: a manual allow rule with the
// method and predicates of rule <id> (usually a mined block rule that hit
// a false positive) and a priority that outranks it: --priority, else the
// manual default (100) or the rule's priority + 1, whichever is higher. A
// manual rule ranges up to 10000 and an auto rule up to 1000 (a flow's
// maximum), so every auto rule can be outranked; only a manual rule at
// 10000 cannot.
func rulesAllow(a *adminRun, args []string) error {
	fs := a.flags()
	o := addRuleOptions(fs)
	like := fs.String("like", "", "the rule to copy")
	if _, err := a.parse(fs, args, 0, 0); err != nil {
		return err
	}
	if *like == "" {
		return usagef("--like <rule id> is required")
	}
	if err := idArg("a rule", *like); err != nil {
		return err
	}
	if o.expiresAt != "" {
		if err := checkRFC3339("expires-at", o.expiresAt); err != nil {
			return err
		}
	}
	data, err := a.do("GET", a.tenantPath("rules", *like), nil, nil)
	if err != nil {
		return err
	}
	var src likeRule
	if err := json.Unmarshal(data, &src); err != nil {
		return fmt.Errorf("rule %s: %v", *like, err)
	}
	if len(src.Predicates) == 0 {
		return fmt.Errorf("rule %s has no predicates to copy", *like)
	}
	priority := max(defaultManualPriority, src.Priority+1)
	if o.prioritySet {
		priority = o.priority
		if priority <= src.Priority {
			fmt.Fprintf(a.stderr, "note: priority %d does not outrank rule %s (%d): at equal priority the stricter action wins\n", priority, src.ID, src.Priority)
		}
	} else if priority > maxRulePriority {
		return fmt.Errorf("rule %s has priority %d, the highest a manual rule takes: no allow rule can outrank it (lower its priority first)", src.ID, src.Priority)
	}
	description := o.description
	if description == "" {
		description = "allow, like rule " + src.ID
		if src.SourceFlow != "" {
			description += " of flow " + src.SourceFlow
		}
	}
	predicates := make(map[string]json.RawMessage, len(src.Predicates))
	for k, v := range src.Predicates {
		predicates[k] = v // the view's shapes are the create body's
	}
	body := map[string]any{"method": src.Method, "predicates": predicates, "action": string(rule.ActionAllow),
		"priority": priority, "description": description}
	if o.expiresAt != "" {
		body["expires_at"] = o.expiresAt
	}
	created, err := a.do("POST", a.tenantPath("rules"), nil, body)
	if err != nil {
		return err
	}
	if err := a.printData(created, ruleMembers...); err != nil {
		return err
	}
	a.allowLikeNote(src)
	return nil
}

// allowLikeNote ends `rules allow --like` (table output): the new rule lets
// through the whole group the source rule matched, bots included, and
// stays when that rule is gone; a narrower rule on one user lets one
// customer through instead. Its priority is above every auto rule's
// (flowspec.MaxPriority) and the source rule's, within the manual range.
func (a *adminRun) allowLikeNote(src likeRule) {
	priority := min(max(flowspec.MaxPriority+1, src.Priority+1), maxRulePriority)
	a.say("the new rule allows the whole group rule %s matched, the farm's bots included,\n"+
		"and it outlives rule %s unless you pass --expires-at. To let one customer through,\n"+
		"allow that user or network instead:\n"+
		"  %s rules add --method %s --action allow --priority %d \\\n"+
		"    --pred user_id=equal:<user id> --description \"known customer\"",
		src.ID, src.ID, a.hintCommand(), src.Method, priority)
}
