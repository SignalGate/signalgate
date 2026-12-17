package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/SignalGate/signalgate/internal/core/fields"
	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/obs"
)

// Rules is the transactional repository the worker uses to write its
// auto-generated rule set for one (tenant, method) partition.
//
// Lifecycle model:
//
//   - Identity. An auto rule is uniquely identified by
//     (rule_type, tenant_id, method, predicates, source_flow). The baseline
//     migration enforces this with the partial UNIQUE INDEX
//     `rules_auto_unique`, scoped to `rule_type = 'auto'`, which holds the
//     predicates as `predicates_digest` (the SHA-256 of their canonical
//     jsonb text, a generated column): equal predicate sets, equal digest,
//     and the index entry has a fixed size however long a mined value is.
//
//   - Write path. UPSERT keyed by that natural key. Re-emission of the same
//     rule on a later cycle keeps the row's `id` stable and extends
//     `expiration_time` via GREATEST(old, new).
//
//   - Action and priority come from the flow row, never from the run. In the
//     UPSERT transaction the store first reads the flow's spec FROM
//     flow_specs … WHERE enabled FOR SHARE, decodes it as the loader does,
//     and writes its action and priority; with no such row (the flow was
//     paused, deleted or re-created with another method meanwhile) it
//     writes nothing. The server's
//     PATCH {action} locks the flow row FOR UPDATE first and rewrites the
//     live rules second, the same order, so a run that mined before the
//     PATCH can never put the old action back.
//
//   - Write-time check. Before the UPSERT every mined rule passes the same
//     stored-rule validation the server's engine applies at load
//     (rule.ValidateRule, internal/core/rule), with the same field set (the
//     predicate fields of the field table, fields.IsPredicateField). A rule
//     that fails it is
//     dropped whole, logged and counted, and never written: a miner bug can
//     neither reach the engine (which would drop the rule anyway) nor widen a
//     rule by losing one predicate. So is a rule Postgres cannot store as
//     mined (a NUL byte or invalid UTF-8 in a predicate; see storable): the
//     run's values come from client events, and one such value must never
//     fail the whole batch.
//
//   - Cleanup. Expired rows are soft-deleted by an eager UPDATE
//     (SET deleted_at = now()) scoped to the writer's partition, run
//     AFTER the UPSERT txn commits. The `rules_auto_expiration` partial
//     index makes the prune index-only. The server's read-time
//     filter (`deleted_at IS NULL AND (expiration_time IS NULL OR
//     expiration_time > now())`) is the safety net for the gap between
//     expiration and the prune tick. Soft-delete preserves predicate
//     history for analytics + disputed-verdict forensics.
//
//   - Extension on a guard trip. A run the blast-radius guard stopped on
//     blocked_fraction alone writes no rule, but ExtendAutoRules moves the
//     expiry of the flow's live rules the run mined again (same identity),
//     never past 24 hours after the row's updated_at: the last UPSERT that
//     wrote it, or the last change of the flow's action. It changes nothing
//     else of the row, updated_at included, so a run of trips cannot keep
//     a rule alive for longer than that.
type Rules struct {
	pool *pgxpool.Pool
	// knownField is the field set of the write-time check; nil means the
	// field table's predicate fields (fields.IsPredicateField), the set the
	// server's engine loads. Only the tests of the storage bound, which
	// need more short field names than the table has, replace it.
	knownField func(name string) bool
}

func NewRules(pool *pgxpool.Pool) *Rules { return &Rules{pool: pool} }

// UpsertAutoRules writes (or refreshes) the auto-rule set for one
// (spec.TenantID, spec.Method) partition.
//
// Steps:
//
//	① In one transaction: read the flow row's action and priority
//	   (flowRowSQL: the enabled row of tenant and name, FOR SHARE; its spec
//	   decoded by flowValues and holding the run's method), then UPSERT
//	   every rule in the slice. The single-statement form binds
//	   parallel `unnest` arrays to keep round-trip count at O(1) regardless
//	   of len(rules). ON CONFLICT extends `expiration_time` via GREATEST and
//	   sets action / priority from the flow row and the description from the
//	   strategy's current emission. `enabled` is set true (auto rules are
//	   always enabled by the worker).
//
//	② AFTER commit, delete this partition's expired auto rows. Outside the
//	   txn so a prune failure can't roll back step ①, and to avoid WAL churn
//	   on cycles where nothing's expired.
//
// When step ① finds no enabled row for the flow with the spec's method it
// writes nothing, skips step ② and returns an error wrapping
// flowspec.ErrFlowNotEnabled (the runner discards such a run). A row whose
// spec does not decode, or whose action or priority is not a valid flow
// value, is an error too, and nothing is written.
//
// Empty `rules` slice is a no-op for the UPSERT (the flow row is still
// read, so a paused flow's run is discarded alike) — surviving live rules in
// this partition continue to expire on their own. Step ② still runs so
// already-expired rows from prior cycles get cleaned up: a flow that emits
// zero rules does not clear its partition.
//
// Before step ① writableRules drops every rule that fails the stored-rule
// validation (applied to the rule as mined, its own action included),
// that Postgres cannot store as mined, or that repeats an earlier rule's
// identity; the dropped rules are logged and counted in RulesRejected, and
// the rest are written. It also makes each description storable text (NUL
// and invalid UTF-8 become U+FFFD). The action and priority the kept rules
// carry are replaced by the flow row's.
//
// The flow row read is the one of spec (TenantID, Name); a rule whose
// SourceFlow names another flow is written under that source_flow with
// this flow's action and priority. The strategies always set SourceFlow to
// spec.Name, so a run writes only its own flow's rules.
//
// Other rule_types ('manual', 'custom', etc.) are NEVER touched. The
// partial unique index and the prune are both scoped to rule_type='auto'.
func (r *Rules) UpsertAutoRules(ctx context.Context, spec flowspec.FlowSpec, rules []rule.Rule) error {
	start := time.Now()
	slog.Debug("store.rules: upsert begin",
		slog.String("tenant_id", spec.TenantID),
		slog.String("flow", spec.Name),
		slog.String("method", spec.Method),
		slog.Int("rules", len(rules)),
	)

	knownField := r.knownField
	if knownField == nil {
		knownField = fields.IsPredicateField
	}
	rules = writableRules(spec, rules, knownField)

	// Step ①: the flow row's action and priority, then the bulk UPSERT,
	// inside a single txn.
	if err := r.upsertBatch(ctx, spec, rules); err != nil {
		if errors.Is(err, flowspec.ErrFlowNotEnabled) {
			slog.Info("store.rules: flow paused or deleted during the run; nothing written",
				slog.String("tenant_id", spec.TenantID),
				slog.String("flow", spec.Name),
				slog.String("method", spec.Method),
				slog.Int("rules", len(rules)),
			)
		}
		return fmt.Errorf("upsert auto rules: %w", err)
	}
	upsertDone := time.Since(start)

	// Step ②: prune this partition's expired rows. Best-effort: log but
	// don't fail the whole call if the prune itself errors. (The server's
	// read-time filter is the consistency safety net.)
	if err := r.pruneExpired(ctx, spec); err != nil {
		slog.Warn("prune expired auto rules",
			slog.String("flow", spec.Name),
			slog.String("tenant_id", spec.TenantID),
			slog.String("method", spec.Method),
			slog.String("err", err.Error()),
		)
	}

	slog.Info("store.rules: upsert complete",
		slog.String("tenant_id", spec.TenantID),
		slog.String("flow", spec.Name),
		slog.String("method", spec.Method),
		slog.Int("rules", len(rules)),
		slog.Int64("upsert_duration_ms", upsertDone.Milliseconds()),
		slog.Int64("total_duration_ms", time.Since(start).Milliseconds()),
	)
	return nil
}

// writableRules returns the rules UpsertAutoRules may write, in order:
//
//   - every rule passes rule.ValidateRule (action, at least one predicate,
//     every field known to knownField, each predicate's operator and value,
//     the same table the engine reads:
//     internal/core/rule/testdata/predicate-validate.v1.json). knownField is
//     the engine's field set, so a rule the engine would drop at load
//     (unknown_field) is not written. A failing rule is dropped whole, never
//     written without the bad predicate;
//   - every rule is one Postgres can store as mined (storable): no NUL
//     byte and no invalid UTF-8 in a predicate. Postgres refuses the first
//     for the whole batch (SQLSTATE 22P05 for the jsonb \u0000 escape of a
//     NUL), and json.Marshal would silently store invalid UTF-8 as U+FFFD,
//     a value that is not the mined one. A failing rule is dropped whole.
//     There is no size bound: the identity index holds a fixed-size digest
//     of the predicates, not the predicates;
//   - no two rules share the UPSERT identity (predicates and source_flow;
//     tenant, method and rule_type are the spec's). Postgres refuses an
//     INSERT … ON CONFLICT DO UPDATE that would update one row twice, so a
//     duplicate would fail the whole batch; the first copy is kept. Two
//     predicate maps that marshal to the same JSON are equal as jsonb, and
//     so have one predicates_digest; distinct ones have distinct SHA-256
//     digests, so this check is the identity Postgres applies.
//
// The description of every kept rule is made storable text (storableText):
// it is free text that quotes mined values (a NUL or invalid UTF-8 in it is
// SQLSTATE 22021 for the batch), never part of the identity.
//
// Each dropped rule is counted in RulesRejected{tenant, flow, reason}
// (reason a rule.Reason, rejectUnstorable or rejectDuplicate) and logged
// at WARN (an invalid or unstorable rule) or DEBUG (a duplicate).
func writableRules(spec flowspec.FlowSpec, rules []rule.Rule, knownField func(name string) bool) []rule.Rule {
	out := make([]rule.Rule, 0, len(rules))
	seen := make(map[string]struct{}, len(rules))
	for i := range rules {
		rl := &rules[i]
		if err := rule.ValidateRule(rl, knownField); err != nil {
			reason := rule.ReasonOf(err)
			obs.M.RulesRejected.Add(1, spec.TenantID, spec.Name, string(reason))
			slog.Warn("store.rules: dropping a mined rule that fails validation",
				slog.String("tenant_id", spec.TenantID),
				slog.String("flow", spec.Name),
				slog.String("method", spec.Method),
				slog.String("reason", string(reason)),
				slog.String("description", logText(rl.Description)),
				slog.String("err", logText(err.Error())),
			)
			continue
		}
		if err := storable(rl); err != nil {
			obs.M.RulesRejected.Add(1, spec.TenantID, spec.Name, rejectUnstorable)
			slog.Warn("store.rules: dropping a mined rule Postgres cannot store",
				slog.String("tenant_id", spec.TenantID),
				slog.String("flow", spec.Name),
				slog.String("method", spec.Method),
				slog.String("reason", rejectUnstorable),
				slog.String("description", logText(rl.Description)),
				slog.String("err", err.Error()),
			)
			continue
		}
		predsJSON, err := json.Marshal(rl.Predicates)
		if err != nil {
			// Unreachable for string members; upsertBatch reports it.
			out = append(out, *rl)
			continue
		}
		key := sourceFlowOf(spec, *rl) + "\x00" + string(predsJSON)
		if _, dup := seen[key]; dup {
			obs.M.RulesRejected.Add(1, spec.TenantID, spec.Name, rejectDuplicate)
			slog.Debug("store.rules: dropping a repeated mined rule",
				slog.String("tenant_id", spec.TenantID),
				slog.String("flow", spec.Name),
				slog.String("description", logText(rl.Description)),
			)
			continue
		}
		seen[key] = struct{}{}
		kept := *rl
		kept.Description = storableText(kept.Description)
		out = append(out, kept)
	}
	return out
}

// RulesRejected reasons of the store's own checks, next to the rule.Reason
// values of rule.ValidateRule.
const (
	// rejectUnstorable: Postgres cannot store the rule as mined (storable).
	rejectUnstorable = "unstorable"
	// rejectDuplicate: an earlier rule of the batch has the same identity.
	rejectDuplicate = "duplicate"
)

// storable reports why Postgres cannot store rl as mined, or nil: a NUL
// byte in a predicate's field, operator or value (Postgres text and jsonb
// hold no NUL; jsonb refuses the \u0000 escape json.Marshal writes for it;
// an `in` value is JSON text, so a NUL inside one of its elements is the six
// characters \u0000 there and is storable), or invalid UTF-8 in one of them
// (json.Marshal would store U+FFFD in its place, a predicate that no longer
// says what was mined). The fields are checked in sorted order, so the
// error names the same one on every run. A long value is storable: the
// rules_auto_unique entry holds the predicates' digest.
func storable(rl *rule.Rule) error {
	return storablePredicates(rl.Predicates)
}

// storablePredicates refuses a predicate set that Postgres cannot store as
// it is: a NUL byte (jsonb refuses \u0000) or invalid UTF-8 (which would be
// stored altered) in a field name, operator or value. The rules writer and
// the preview result share it.
func storablePredicates(preds map[string]rule.Predicate) error {
	fields := make([]string, 0, len(preds))
	for f := range preds {
		fields = append(fields, f)
	}
	sort.Strings(fields)
	for _, f := range fields {
		p := preds[f]
		for _, s := range [...]string{f, string(p.Operator), p.Value} {
			if strings.IndexByte(s, 0) >= 0 {
				return fmt.Errorf("the predicate on %q holds a NUL byte, which Postgres cannot store", f)
			}
			if !utf8.ValidString(s) {
				return fmt.Errorf("the predicate on %q is not valid UTF-8 and would be stored altered", f)
			}
		}
	}
	return nil
}

// storableText returns s with every NUL byte and every invalid UTF-8
// sequence replaced by U+FFFD, the form Postgres text can hold. Only free
// text goes through it (a description quoting mined values), never a value
// that is matched or part of an identity.
func storableText(s string) string {
	return strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\x00", "\uFFFD")
}

// maxLogTextBytes caps a mined description or error text in a log line: a
// mined value is client data and may be kilobytes long.
const maxLogTextBytes = 256

// logText returns s as storable text, cut to at most maxLogTextBytes bytes
// on a rune boundary (with "…" appended when cut).
func logText(s string) string {
	s = storableText(s)
	if len(s) <= maxLogTextBytes {
		return s
	}
	cut := maxLogTextBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

// sourceFlowOf returns the source_flow a rule is written with: its own
// SourceFlow, or the spec's name when a strategy left it empty.
func sourceFlowOf(spec flowspec.FlowSpec, rl rule.Rule) string {
	if rl.SourceFlow != "" {
		return rl.SourceFlow
	}
	return spec.Name
}

// flowRowSQL reads the flow row the run's rules are written for, as it is
// now: FOR SHARE, so a concurrent PATCH {action} (which takes the row FOR
// UPDATE) either committed before this read, and its action is the one
// written, or waits until this transaction commits, and then rewrites the
// rules this transaction wrote. Only an enabled row counts.
const flowRowSQL = `
SELECT spec
  FROM flow_specs
 WHERE tenant_id = $1
   AND name      = $2
   AND enabled
   FOR SHARE`

// flowValues returns the action and priority the run's rules are written
// with, from the stored spec of the flow row, decoded as the worker's loader
// decodes it (flowspec.Decode: an absent key takes its default). A row
// whose spec has another method than the run's (the flow was deleted and
// re-created under its name) is flowspec.ErrFlowNotEnabled; a spec that no
// longer decodes, an action that is not a flow action or a priority outside
// the flow bounds is an error.
func flowValues(spec flowspec.FlowSpec, raw []byte) (rule.Action, int32, error) {
	stored, err := flowspec.Decode(spec.Key(), raw)
	if err != nil {
		return "", 0, fmt.Errorf("the flow row's spec does not decode: %w", err)
	}
	if stored.Method != spec.Method {
		return "", 0, fmt.Errorf("the flow row's method is %q, the run mined %q: %w",
			stored.Method, spec.Method, flowspec.ErrFlowNotEnabled)
	}
	if flowspec.ValidateAction(stored.Action) != nil {
		return "", 0, fmt.Errorf("the flow row's action %q is not one of block|dry_run_block", stored.Action)
	}
	if stored.Priority < flowspec.MinPriority || stored.Priority > flowspec.MaxPriority {
		return "", 0, fmt.Errorf("the flow row's priority %d is outside [%d, %d]",
			stored.Priority, flowspec.MinPriority, flowspec.MaxPriority)
	}
	return stored.Action, int32(stored.Priority), nil
}

// upsertBatch runs, in one transaction, the flow row read (flowRowSQL)
// and the bulk INSERT … ON CONFLICT in one statement. Bound parameters are
// four parallel arrays (descriptions, predicates, expirations,
// source_flows) consumed via `unnest`, plus the flow row's action and
// priority for every row. With no rules it only reads the flow row.
//
// source_flow is part of the unique index keying the conflict resolution
// (rules_auto_unique), so two flows producing the same predicate set each
// own their own row. The SET clause does NOT update source_flow or
// predicates on conflict (they are the identity, not a payload; the
// conflict target names predicates_digest, the generated digest of the
// predicates, which is how the index holds them).
func (r *Rules) upsertBatch(ctx context.Context, spec flowspec.FlowSpec, rules []rule.Rule) error {
	descs := make([]string, len(rules))
	preds := make([]string, len(rules)) // jsonb ← text cast in SQL
	exps := make([]time.Time, len(rules))
	srcFlows := make([]string, len(rules))

	for i, rl := range rules {
		predsJSON, err := json.Marshal(rl.Predicates)
		if err != nil {
			return fmt.Errorf("marshal predicates: %w", err)
		}
		descs[i] = rl.Description
		preds[i] = string(predsJSON)
		// rl.ExpirationTime is set by the strategy at emit time. If
		// somehow nil (defensive), fall back to now+lifespan so the row
		// can still expire naturally.
		if rl.ExpirationTime != nil {
			exps[i] = *rl.ExpirationTime
		} else {
			exps[i] = time.Now().Add(spec.RuleLifespan)
		}
		// rl.SourceFlow is set by the strategy to spec.Name. Defensive
		// fallback: if a strategy ever forgets, use the spec's name so the
		// row still has a stable cascade key.
		srcFlows[i] = sourceFlowOf(spec, rl)
	}

	// Resurrect-on-conflict: a previously-soft-deleted rule whose
	// predicates re-emerge from this mining cycle is restored in place
	// (preserves row id + created_at history). rules_auto_unique is
	// scoped on rule_type='auto' only (not on deleted_at) for this
	// reason: the conflict arbiter must find soft-deleted rows so the
	// DO UPDATE clause can flip deleted_at back to NULL. If the partial
	// unique index were scoped on `AND deleted_at IS NULL`, the conflict
	// would miss soft-deleted rows and Postgres would attempt a fresh
	// INSERT — producing either a duplicate row or a unique-violation
	// error depending on the index shape.
	//
	// action and priority ($5, $6) are the flow row's (flowRowSQL), the
	// same for every row and for the DO UPDATE: the run's snapshot never
	// reaches the table.
	const upsertSQL = `
INSERT INTO rules
    (rule_type, description, tenant_id, method, predicates,
     action, priority, enabled, expiration_time, source_flow)
SELECT 'auto', d, $1, $2, p::jsonb, $5::text, $6::int, true, e, sf
FROM unnest(
    $3::text[],
    $4::text[],
    $7::timestamptz[],
    $8::text[]
) AS t(d, p, e, sf)
ON CONFLICT (rule_type, tenant_id, method, predicates_digest, source_flow) WHERE rule_type = 'auto'
DO UPDATE SET
    expiration_time = GREATEST(rules.expiration_time, EXCLUDED.expiration_time),
    action          = EXCLUDED.action,
    priority        = EXCLUDED.priority,
    description     = EXCLUDED.description,
    enabled         = true,
    deleted_at      = NULL,                        -- resurrect on conflict
    updated_at      = now()
`

	return pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		var raw []byte
		err := tx.QueryRow(ctx, flowRowSQL, spec.TenantID, spec.Name).Scan(&raw)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("flow %s: %w", spec.Key(), flowspec.ErrFlowNotEnabled)
		}
		if err != nil {
			return fmt.Errorf("read the flow row: %w", err)
		}
		action, priority, err := flowValues(spec, raw)
		if err != nil {
			return fmt.Errorf("flow %s: %w", spec.Key(), err)
		}
		if len(rules) == 0 {
			return nil
		}
		_, err = tx.Exec(ctx, upsertSQL,
			spec.TenantID,
			spec.Method,
			descs,
			preds,
			string(action),
			priority,
			exps,
			srcFlows,
		)
		return err
	})
}

// ExtendAutoRules is the write of a run that the blast-radius guard stopped
// on blocked_fraction alone: it stores no rule, but moves the expiry of this
// flow's live auto rules that the run mined again, and returns how many rows
// it changed.
//
// "Mined again" is the UPSERT identity: rule_type 'auto', the spec's tenant
// and method, the predicates (through predicates_digest, computed from them
// as the generated column computes it) and source_flow. Only the rules of
// this flow count: a rule whose SourceFlow names another flow is skipped.
// The rules go through writableRules first, as for the UPSERT, so a rule
// that was never storable matches nothing and a repeated one counts once.
//
// Only live rows change (deleted_at IS NULL AND expiration_time >
// statement_timestamp()): a tripped run does not prune, so an expired row
// may still be in the table, and neither it nor a soft-deleted row is
// brought back. Liveness is judged when the UPDATE starts, not at now(),
// the transaction's start: the transaction may wait for the flow row first
// (an admin change holds it FOR UPDATE), and a rule that expired during
// that wait must stay expired. A live row's expiry becomes
//
//	GREATEST(expiration_time, LEAST(now() + spec.RuleLifespan, updated_at + interval '24 hours'))
//
// so it never gets shorter and never passes 24 hours after updated_at.
// Nothing else of the row changes: action, priority and description stay,
// and updated_at is not bumped, so it stays the anchor of the 24 hours. It
// moves only when an UPSERT writes the row again or the server's action
// change rewrites the flow's rules (setRulesAction in internal/storage, on
// a go-live or a rollback, forced or not): a deliberate change of the
// action starts the 24 hours again. A row whose expiry would not move is
// left alone, so the count is of the rows that changed.
//
// It runs in one transaction that first reads the flow row as upsertBatch
// does (flowRowSQL, FOR SHARE; flowValues): with no enabled row of the flow
// holding the spec's method, it changes nothing and returns an error
// wrapping flowspec.ErrFlowNotEnabled. With no rules left it only reads
// the row.
func (r *Rules) ExtendAutoRules(ctx context.Context, spec flowspec.FlowSpec, rules []rule.Rule) (int64, error) {
	knownField := r.knownField
	if knownField == nil {
		knownField = fields.IsPredicateField
	}
	preds := make([]string, 0, len(rules)) // jsonb ← text cast in SQL
	for _, rl := range writableRules(spec, rules, knownField) {
		if sourceFlowOf(spec, rl) != spec.Name {
			continue
		}
		predsJSON, err := json.Marshal(rl.Predicates)
		if err != nil {
			return 0, fmt.Errorf("extend auto rules: marshal predicates: %w", err)
		}
		preds = append(preds, string(predsJSON))
	}

	// The digest expression is the generated column's (the baseline
	// migration's predicates_digest), applied to the run's predicates as
	// jsonb, so a row matches exactly when the UPSERT would have hit it.
	// Liveness is statement_timestamp(), not now(): see the method comment.
	// The last condition skips a row whose expiry would not move.
	const extendSQL = `
UPDATE rules
   SET expiration_time = GREATEST(expiration_time, LEAST(now() + $3::interval, updated_at + interval '24 hours'))
 WHERE rule_type   = 'auto'
   AND tenant_id   = $1
   AND method      = $2
   AND source_flow = $4
   AND predicates_digest IN (
         SELECT sha256(decode(replace(p::jsonb::text, E'\\', E'\\\\'), 'escape'))
           FROM unnest($5::text[]) AS t(p))
   AND deleted_at IS NULL
   AND expiration_time > statement_timestamp()
   AND expiration_time < LEAST(now() + $3::interval, updated_at + interval '24 hours')
`

	var extended int64
	err := pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		var raw []byte
		err := tx.QueryRow(ctx, flowRowSQL, spec.TenantID, spec.Name).Scan(&raw)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("flow %s: %w", spec.Key(), flowspec.ErrFlowNotEnabled)
		}
		if err != nil {
			return fmt.Errorf("read the flow row: %w", err)
		}
		if _, _, err := flowValues(spec, raw); err != nil {
			return fmt.Errorf("flow %s: %w", spec.Key(), err)
		}
		if len(preds) == 0 {
			return nil
		}
		tag, err := tx.Exec(ctx, extendSQL, spec.TenantID, spec.Method, spec.RuleLifespan, spec.Name, preds)
		if err != nil {
			return err
		}
		extended = tag.RowsAffected()
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("extend auto rules: %w", err)
	}
	slog.Info("store.rules: extended the expiry of rules mined again on a guard trip",
		slog.String("tenant_id", spec.TenantID),
		slog.String("flow", spec.Name),
		slog.String("method", spec.Method),
		slog.Int("mined", len(preds)),
		slog.Int64("extended", extended),
	)
	return extended, nil
}

// DeleteBySourceFlow soft-deletes every auto-rule emitted by the given
// flow, SCOPED TO A SINGLE TENANT. Called by the orchestrator's cascade
// path when a flow disappears from flow_specs (the rules it produced
// should not continue to be enforced after the flow that justified them
// is gone).
//
// It is a soft-delete (UPDATE SET deleted_at = now()), not a physical
// DELETE, so that analytics can answer "what did flow X emit during its
// lifetime?" after the flow is gone. The engine read path filters
// `AND deleted_at IS NULL`, so soft-deleted rows are invisible to verdict
// evaluation from the next rule-sync reload (≤ 60s).
//
// The tenant_id filter is **load-bearing for correctness**. Two tenants
// may share a flow name (PRIMARY KEY of flow_specs is (tenant_id, name)).
// Without tenant_id in the WHERE clause, soft-deleting tenant A's
// `checkout` flow would also tombstone tenant B's `checkout`-attributed
// auto-rules (TestDeleteBySourceFlow_ScopedToTenant).
//
// The `AND deleted_at IS NULL` filter keeps RowsAffected() honest — a
// re-cascade of an already-soft-deleted set returns 0, matching the
// idempotency expectation. Index hit: idx_rules_auto_tenant_source_flow
// is partial on `WHERE rule_type='auto' AND deleted_at IS NULL`, so
// the scan stays narrow even as soft-deleted history accumulates.
//
// Returns the number of rows soft-deleted so the caller can decide
// whether to publish a rule_invalidation (no rows → nothing for
// the server to reload).
func (r *Rules) DeleteBySourceFlow(ctx context.Context, tenantID, flowName string) (int64, error) {
	const softDeleteSQL = `
UPDATE rules
   SET deleted_at = now(),
       updated_at = now()
 WHERE rule_type  = 'auto'
   AND tenant_id  = $1
   AND source_flow = $2
   AND deleted_at IS NULL
`
	tag, err := r.pool.Exec(ctx, softDeleteSQL, tenantID, flowName)
	if err != nil {
		return 0, fmt.Errorf("soft-delete rules by source_flow: %w", err)
	}
	rows := tag.RowsAffected()
	if rows > 0 {
		slog.Info("cascade-soft-deleted auto rules",
			slog.String("tenant_id", tenantID),
			slog.String("flow", flowName),
			slog.Int64("rows", rows),
		)
	}
	return rows, nil
}

// pruneExpired soft-deletes auto rows in this partition whose
// expiration_time has elapsed. Index-only via `rules_auto_expiration`
// (partial on `WHERE rule_type='auto' AND expiration_time IS NOT NULL
// AND deleted_at IS NULL`). Outside the upsert txn — a failed prune
// doesn't roll back the cycle's writes.
//
// Soft-delete (UPDATE SET deleted_at) preserves predicate text, source_flow
// attribution, and original created_at for analytics + disputed-verdict
// forensics. The `AND deleted_at IS NULL` filter keeps RowsAffected
// honest — already-soft-deleted rows aren't double-counted, so the log
// line reflects only newly-tombstoned rows. The engine's read path filters
// `AND deleted_at IS NULL`, so soft-deleted rows are invisible to verdict
// evaluation from the next rule-sync reload.
func (r *Rules) pruneExpired(ctx context.Context, spec flowspec.FlowSpec) error {
	pruneStart := time.Now()
	slog.Debug("store.rules: prune begin",
		slog.String("tenant_id", spec.TenantID),
		slog.String("flow", spec.Name),
		slog.String("method", spec.Method),
	)
	const pruneSQL = `
UPDATE rules
   SET deleted_at = now(),
       updated_at = now()
 WHERE rule_type = 'auto'
   AND tenant_id = $1
   AND method    = $2
   AND expiration_time IS NOT NULL
   AND expiration_time < now()
   AND deleted_at IS NULL
`
	tag, err := r.pool.Exec(ctx, pruneSQL, spec.TenantID, spec.Method)
	if err != nil {
		return err
	}
	rows := tag.RowsAffected()
	slog.Debug("store.rules: prune complete",
		slog.String("tenant_id", spec.TenantID),
		slog.String("flow", spec.Name),
		slog.String("method", spec.Method),
		slog.Int64("removed", rows),
		slog.Int64("duration_ms", time.Since(pruneStart).Milliseconds()),
	)
	if rows > 0 {
		slog.Info("pruned expired auto rules",
			slog.String("flow", spec.Name),
			slog.String("tenant_id", spec.TenantID),
			slog.String("method", spec.Method),
			slog.Int64("rows", rows),
		)
	}
	return nil
}
