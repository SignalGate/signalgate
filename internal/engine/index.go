package engine

import (
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/SignalGate/signalgate/internal/core/fields"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/model"
	"github.com/SignalGate/signalgate/internal/obs"

	"github.com/RoaringBitmap/roaring"
)

// scanPredEntry holds a compiled predicate that must be scanned linearly.
type scanPredEntry struct {
	FieldName string
	RuleIdx   uint32
	Pred      CompiledPredicate
}

// cidrEntry holds a CIDR rule for IP matching.
type cidrEntry struct {
	FieldName string
	RuleIdx   uint32
	Prefix    netip.Prefix
}

// RuleSet is the second level of the two-level index.
// It holds all valid rules for a single (tenant_id, method) partition
// and provides fast matching via inverted indices.
//
// Index classes: exact (equal, in) in a roaring bitmap per field and
// lower-cased value; CIDR (mask) checked linearly; scan (prefix, regex, gt,
// lt) checked linearly; missing, a bitmap per field, hit only when the event
// lacks the field. Every class but missing skips an absent field.
type RuleSet struct {
	rules           []rule.Rule
	predicateCounts []uint16
	// requestOnly[i] is true when every predicate of rules[i] names a
	// request field (fields.IsRequestField).
	requestOnly []bool

	// exactIndex[fieldName][value] → bitmap of rule indices
	exactIndex map[string]map[string]*roaring.Bitmap

	// missingIndex[fieldName] → bitmap of rule indices with a `missing`
	// predicate on that field
	missingIndex map[string]*roaring.Bitmap

	// cidrPreds holds CIDR predicates for linear IP matching
	cidrPreds []cidrEntry

	// scanPreds holds predicates that can't be inverted-indexed (regex, prefix, gt, lt)
	scanPreds []scanPredEntry

	// invalid counts the input rules rejected at build time.
	invalid int

	// pool for hit counter slices
	hitsPool sync.Pool
}

// pendingEntry is one predicate of a rule that compiled, waiting until every
// predicate of the rule has compiled before it is indexed.
type pendingEntry struct {
	parsed rule.Parsed
	scan   CompiledPredicate // set for the scan class only
}

// BuildRuleSet compiles a set of rules into an indexed RuleSet.
//
// Every predicate of a rule is compiled before any of it is indexed. A rule
// that fails (an invalid predicate, an unknown operator or field, an action
// other than allow, dry_run_block or block, no predicates; see
// rule.ParseRule) is dropped whole: none of its predicates is indexed, so it
// can never match on fewer fields than it has. Each dropped rule is logged
// once at WARN and counted once in rules_invalid_total{reason}. For each
// rule it keeps it records whether every predicate names a request field,
// which Match reports as MatchedRule.RequestOnly.
func BuildRuleSet(rules []rule.Rule) *RuleSet {
	rs := &RuleSet{
		rules:           make([]rule.Rule, 0, len(rules)),
		predicateCounts: make([]uint16, 0, len(rules)),
		requestOnly:     make([]bool, 0, len(rules)),
		exactIndex:      make(map[string]map[string]*roaring.Bitmap),
		missingIndex:    make(map[string]*roaring.Bitmap),
	}

	for i := range rules {
		r := &rules[i]
		entries, err := compileRule(r)
		if err != nil {
			rs.invalid++
			reportInvalid(r, err)
			continue
		}

		idx := uint32(len(rs.rules))
		rs.rules = append(rs.rules, *r)
		rs.predicateCounts = append(rs.predicateCounts, uint16(len(entries)))
		requestOnly := true

		for _, e := range entries {
			p := e.parsed
			if !fields.IsRequestField(p.Field) {
				requestOnly = false
			}
			switch p.Operator {
			case rule.OpEqual:
				rs.addExact(p.Field, strings.ToLower(p.Value), idx)
			case rule.OpIn:
				for _, v := range p.Values {
					rs.addExact(p.Field, strings.ToLower(v), idx)
				}
			case rule.OpMask:
				rs.cidrPreds = append(rs.cidrPreds, cidrEntry{
					FieldName: p.Field,
					RuleIdx:   idx,
					Prefix:    p.Prefix,
				})
			case rule.OpMissing:
				bm, ok := rs.missingIndex[p.Field]
				if !ok {
					bm = roaring.New()
					rs.missingIndex[p.Field] = bm
				}
				bm.Add(idx)
			default: // prefix, regex, gt, lt
				rs.scanPreds = append(rs.scanPreds, scanPredEntry{
					FieldName: p.Field,
					RuleIdx:   idx,
					Pred:      e.scan,
				})
			}
		}
		rs.requestOnly = append(rs.requestOnly, requestOnly)
	}

	n := len(rs.rules)
	rs.hitsPool = sync.Pool{
		New: func() interface{} {
			s := make([]uint16, n)
			return &s
		},
	}

	return rs
}

// compileRule checks a rule with the shared rule validation (fields from the
// field table's predicate set, fields.IsPredicateField, which is the set
// Event.FieldValue resolves) and compiles its scan-class predicates. It indexes
// nothing; the caller indexes the entries only when the whole rule compiled.
func compileRule(r *rule.Rule) ([]pendingEntry, error) {
	parsed, err := rule.ParseRule(r, fields.IsPredicateField)
	if err != nil {
		return nil, err
	}
	entries := make([]pendingEntry, len(parsed))
	for i, p := range parsed {
		entries[i] = pendingEntry{parsed: p}
		switch p.Operator {
		case rule.OpPrefix, rule.OpRegex, rule.OpGT, rule.OpLT:
			entries[i].scan = compileParsed(p)
		}
	}
	return entries, nil
}

// logger returns the logger dropped rules are reported on (a test seam; the
// process default otherwise).
var logger = slog.Default

// reportInvalid logs a dropped rule once and counts it under its reason.
func reportInvalid(r *rule.Rule, err error) {
	reason := rule.ReasonOf(err)
	if reason == "" {
		reason = "unknown"
	}
	obs.M.RulesInvalid.Inc(string(reason))
	var field, operator string
	var ie *rule.InvalidError
	if errors.As(err, &ie) {
		field, operator = ie.Field, string(ie.Operator)
	}
	logger().Warn("rule dropped at load: an invalid rule never matches",
		slog.String("rule_id", r.ID),
		slog.String("tenant_id", r.TenantID),
		slog.String("method", r.Method),
		slog.String("field", field),
		slog.String("operator", operator),
		slog.String("reason", string(reason)),
		slog.String("err", err.Error()),
	)
}

// addExact adds a rule index to the exact match index for a field+value.
func (rs *RuleSet) addExact(field, value string, ruleIdx uint32) {
	byValue, ok := rs.exactIndex[field]
	if !ok {
		byValue = make(map[string]*roaring.Bitmap)
		rs.exactIndex[field] = byValue
	}
	bm, ok := byValue[value]
	if !ok {
		bm = roaring.New()
		byValue[value] = bm
	}
	bm.Add(ruleIdx)
}

// Match evaluates an event against all rules in this set at the current
// time. Returns all matched rules with their actions and priorities.
func (rs *RuleSet) Match(event *model.Event) []MatchedRule {
	return rs.MatchAt(event, time.Now())
}

// MatchAt evaluates an event against all rules in this set as of now. A rule
// whose expiration_time is at or before now does not match, whether or not a
// reload has removed it yet.
func (rs *RuleSet) MatchAt(event *model.Event, now time.Time) []MatchedRule {
	if len(rs.rules) == 0 {
		return nil
	}

	// Get hit counter from pool
	hitsPtr := rs.hitsPool.Get().(*[]uint16)
	hits := *hitsPtr
	// Ensure correct size (pool might return wrong size after rebuild)
	if len(hits) < len(rs.rules) {
		hits = make([]uint16, len(rs.rules))
		*hitsPtr = hits
	}

	// 1. Exact match lookups — O(1) per field
	for field, byValue := range rs.exactIndex {
		val, ok := event.FieldValue(field)
		if !ok {
			continue
		}
		bm, ok := byValue[strings.ToLower(val)]
		if !ok {
			continue
		}
		iter := bm.Iterator()
		for iter.HasNext() {
			hits[iter.Next()]++
		}
	}

	// 2. Missing — a hit only when the event lacks the field (NULL, '' or
	// an empty array: FieldValue reports ok == false)
	for field, bm := range rs.missingIndex {
		if _, ok := event.FieldValue(field); ok {
			continue
		}
		iter := bm.Iterator()
		for iter.HasNext() {
			hits[iter.Next()]++
		}
	}

	// 3. CIDR match for IP fields
	for _, entry := range rs.cidrPreds {
		val, ok := event.FieldValue(entry.FieldName)
		if !ok {
			continue
		}
		addr, err := netip.ParseAddr(val)
		if err != nil {
			continue
		}
		if entry.Prefix.Contains(addr) {
			hits[entry.RuleIdx]++
		}
	}

	// 4. Scan predicates (regex, prefix, gt, lt) — linear scan
	for _, entry := range rs.scanPreds {
		val, ok := event.FieldValue(entry.FieldName)
		if !ok {
			continue
		}
		if entry.Pred.Match(val) {
			hits[entry.RuleIdx]++
		}
	}

	// Collect rules where all predicates matched and that have not expired
	var matches []MatchedRule
	for i, count := range hits[:len(rs.rules)] {
		if count == 0 || count != rs.predicateCounts[i] {
			continue
		}
		if exp := rs.rules[i].ExpirationTime; exp != nil && !now.Before(*exp) {
			continue
		}
		matches = append(matches, MatchedRule{
			RuleID:      rs.rules[i].ID,
			Action:      rs.rules[i].Action,
			Priority:    rs.rules[i].Priority,
			RequestOnly: rs.requestOnly[i],
		})
	}

	// Clear and return hits to pool
	clear(hits[:len(rs.rules)])
	rs.hitsPool.Put(hitsPtr)

	return matches
}

// RuleCount returns the number of valid rules in this set (the rules a
// verdict can use). Rejected rules are counted by InvalidCount.
func (rs *RuleSet) RuleCount() int {
	return len(rs.rules)
}

// InvalidCount returns the number of input rules BuildRuleSet rejected.
func (rs *RuleSet) InvalidCount() int {
	return rs.invalid
}
