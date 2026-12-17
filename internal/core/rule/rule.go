// Package rule holds the rule contract shared by the server and the worker:
// the stored Rule and Predicate shapes, the action and operator vocabularies,
// the validation of a stored rule (validate.go), the engine partition key and
// the rule_invalidation channel grammar.
//
// The worker writes rules (UPSERT into the Postgres `rules` table) and the
// server reads them back into its in-memory engine, so this package is the
// one definition both sides compile against.
package rule

import "time"

// Action is the verdict a matching rule asks for.
type Action string

// The three actions a stored rule may carry. When several rules match, the
// highest priority wins and a tie goes to the stricter action.
const (
	// ActionBlock rejects the request.
	ActionBlock Action = "block"
	// ActionDryRunBlock records that the rule would have blocked, without
	// blocking (shadow mode).
	ActionDryRunBlock Action = "dry_run_block"
	// ActionAllow lets a high-priority rule override a lower-priority block.
	ActionAllow Action = "allow"
)

// Actions returns every valid rule action, in a fixed order.
func Actions() []Action {
	return []Action{ActionBlock, ActionDryRunBlock, ActionAllow}
}

// Valid reports whether a is one of the rule actions.
func (a Action) Valid() bool {
	switch a {
	case ActionBlock, ActionDryRunBlock, ActionAllow:
		return true
	}
	return false
}

// Operator is how a predicate compares an event field with its value.
type Operator string

// The predicate operators. The engine evaluates all of them; the stored value
// of each one is checked by ParsePredicate.
const (
	// OpEqual matches a value equal to Value, ignoring case.
	OpEqual Operator = "equal"
	// OpPrefix matches a value that starts with Value, ignoring case.
	OpPrefix Operator = "prefix"
	// OpMask matches an IP address inside the CIDR Value.
	OpMask Operator = "mask"
	// OpIn matches a value equal to one of the strings of Value, ignoring
	// case. Value is a compact JSON array of strings (FormatInValues,
	// ParseInValues); there is no comma-separated form.
	OpIn Operator = "in"
	// OpRegex matches a value against the RE2 pattern Value, unanchored and
	// case-sensitive.
	OpRegex Operator = "regex"
	// OpGT matches a value that parses as a number greater than Value.
	OpGT Operator = "gt"
	// OpLT matches a value that parses as a number less than Value.
	OpLT Operator = "lt"
	// OpMissing matches when the field is absent from the event: NULL, ''
	// or an empty array. It takes no value and is stored as
	// {"operator":"missing"}. Every other operator fails on an absent field.
	OpMissing Operator = "missing"
)

// Operators returns every operator, in a fixed order.
func Operators() []Operator {
	return []Operator{OpEqual, OpPrefix, OpMask, OpIn, OpRegex, OpGT, OpLT, OpMissing}
}

// The rule types, the values of the `rules.rule_type` column (its CHECK
// allows exactly these). RuleTypeAuto marks a rule written by the worker's
// miners: the partial unique index on `rules` and the flow cascade delete
// both key on it. RuleTypeManual marks an operator's rule, written through
// the admin API.
const (
	RuleTypeAuto   = "auto"
	RuleTypeManual = "manual"
)

// The priority bounds of a manual rule. A manual rule ranges wider than a
// flow (and so an auto rule), whose priority is 0 to 1000
// (flowspec.MaxPriority), so that a manual allow can always be placed
// strictly above any auto rule: the highest priority wins and a tie goes
// to the stricter action. DefaultManualPriority (100) is above a flow's
// default (20).
const (
	MinManualPriority     = 0
	MaxManualPriority     = 10000
	DefaultManualPriority = 100
)

// RuleTypes returns every rule type, in a fixed order.
func RuleTypes() []string {
	return []string{RuleTypeAuto, RuleTypeManual}
}

// Predicate is one condition of a rule, stored in the predicates JSONB map
// under the event field name it tests. Value is omitted when empty, so a
// `missing` predicate is stored as {"operator":"missing"}; every other
// operator needs a non-empty value (see ParsePredicate).
type Predicate struct {
	Operator Operator `json:"operator"`
	Value    string   `json:"value,omitempty"`
}

// Rule is one row of the `rules` table. The JSON tags are the stored and
// cached wire shape; their names and order are pinned by
// testdata/rule-contract.v1.json.
type Rule struct {
	ID             string               `json:"id"`
	RuleType       string               `json:"rule_type"`
	Description    string               `json:"description"`
	CreatedAt      time.Time            `json:"created_at"`
	TenantID       string               `json:"tenant_id"`
	Method         string               `json:"method"`
	Predicates     map[string]Predicate `json:"predicates"`
	Action         Action               `json:"action"`
	Priority       int                  `json:"priority"`
	Enabled        bool                 `json:"enabled"`
	ExpirationTime *time.Time           `json:"expiration_time,omitempty"`
	UpdatedAt      time.Time            `json:"updated_at"`

	// SourceFlow names the flow that mined this rule (the `source_flow`
	// column). Deleting a flow deletes its rules with one statement scoped
	// to it, and two flows that mine the same predicate set each own their
	// row: the UPSERT identity is (rule_type, tenant_id, method, predicates,
	// source_flow), with the predicates compared through their SHA-256
	// digest (the rules.predicates_digest column). Manual rules carry "".
	SourceFlow string `json:"source_flow"`
}

// PartitionKey returns the engine partition a rule for (tenantID, method)
// lives in: "tenant:method". The same string is the partial-reload message on
// the rule_invalidation channel (see FormatInvalidation).
func PartitionKey(tenantID, method string) string {
	return tenantID + ":" + method
}

// PartitionKey returns the engine partition key of this rule.
func (r *Rule) PartitionKey() string {
	return PartitionKey(r.TenantID, r.Method)
}
