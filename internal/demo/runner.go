package demo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SignalGate/signalgate/internal/adminclient"
	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/envelope"
)

// settings are the demo's fixed parameters. The tests shorten the waits
// and the traffic; every run of the command uses defaultSettings.
type settings struct {
	traffic Traffic
	// senders is the number of parallel /v1/log senders.
	senders int
	// poll is the interval of the status and flow polls.
	poll time.Duration
	// drainWait bounds the wait for the event sink to write the traffic.
	drainWait time.Duration
	// rulesWait bounds the wait, from the flow's creation, for its rules
	// to reach the server's rule index.
	rulesWait time.Duration
	// explainPoll and explainWait pace and bound the retries of explain
	// while a check is not yet visible.
	explainPoll, explainWait time.Duration
	// rearmPause is the pause between the delete and the new create of a
	// re-arm, so the worker stops the old runner first and the new flow
	// gets a runner of its own (which mines at once).
	rearmPause time.Duration
	// cleanupWait bounds the cleanup.
	cleanupWait time.Duration
	newTenantID func() (string, error)
	now         func() time.Time
}

// defaultSettings are the settings of `signalgate demo`.
func defaultSettings() settings {
	return settings{
		traffic:     Generate(Seed),
		senders:     8,
		poll:        500 * time.Millisecond,
		drainWait:   30 * time.Second,
		rulesWait:   45 * time.Second,
		explainPoll: 250 * time.Millisecond,
		explainWait: 5 * time.Second,
		rearmPause:  time.Second,
		cleanupWait: 30 * time.Second,
		newTenantID: newTenantID,
		now:         time.Now,
	}
}

// runner is one run of the demo: its options, its clients and what it has
// made so far (for the cleanup).
type runner struct {
	o     options
	s     settings
	out   io.Writer
	admin *adminclient.Client
	data  *adminclient.Client // with the run's API key, once made
	seal  *envelope.Sealer
	start time.Time

	tenant  string // the tenant the run works on, once made
	keyID   string // the API key the run made
	flowSet bool   // the run created the flow
}

func newRunner(o options, s settings, out io.Writer) *runner {
	return &runner{o: o, s: s, out: out, admin: adminclient.New(o.adminURL, o.token, o.timeout)}
}

// say prints one line of progress, stamped with the time since the start.
func (r *runner) say(format string, a ...any) {
	fmt.Fprintf(r.out, "[%5.1fs] %s\n", r.s.now().Sub(r.start).Seconds(), fmt.Sprintf(format, a...))
}

// fail reports a failed check: with --assert it is the run's error;
// without, it is printed as a warning and the run goes on.
func (r *runner) fail(format string, a ...any) error {
	msg := fmt.Sprintf(format, a...)
	if r.o.assert {
		return &assertError{msg: msg}
	}
	r.say("warning: %s", msg)
	return nil
}

// partitionKey is the rule-index partition of the demo method.
func (r *runner) partitionKey() string { return r.tenant + ":" + Method }

// run runs the steps of the demo in order; the caller runs the cleanup.
func (r *runner) run(ctx context.Context) error {
	r.start = r.s.now()
	fmt.Fprintf(r.out, "SignalGate demo: data plane %s, admin plane %s\n", adminclient.Display(r.o.dataURL), adminclient.Display(r.o.adminURL))
	if err := r.setUpTenant(ctx); err != nil {
		return err
	}
	if err := r.issueKey(ctx); err != nil {
		return err
	}
	if err := r.loadCollectorConfig(ctx); err != nil {
		return err
	}
	before, err := r.status(ctx)
	if err != nil {
		return err
	}
	if err := r.send(ctx); err != nil {
		return err
	}
	if err := r.awaitDrain(ctx); err != nil {
		return err
	}
	if err := r.createFlow(ctx); err != nil {
		return err
	}
	if err := r.awaitRules(ctx); err != nil {
		return err
	}
	if err := r.verdicts(ctx); err != nil {
		return err
	}
	after, err := r.status(ctx)
	if err != nil {
		return err
	}
	if a, b := after.dropped(), before.dropped(); a > b {
		if err := r.fail("the event sink dropped %d rows during the demo (sink.dropped_total rose)", a-b); err != nil {
			return err
		}
	}
	r.say("done in %.1fs", r.s.now().Sub(r.start).Seconds())
	return nil
}

// tenantAnswer is the part of a tenant the demo reads.
type tenantAnswer struct {
	ID string `json:"id"`
}

// setUpTenant creates a fresh demo tenant. An id that exists or existed
// (ids are never handed out twice) is a 409, which fails the run; the
// cleanup leaves that tenant alone.
func (r *runner) setUpTenant(ctx context.Context) error {
	id, err := r.s.newTenantID()
	if err != nil {
		return err
	}
	body := map[string]string{"id": id, "name": "SignalGate demo"}
	t, err := adminclient.Do[tenantAnswer](ctx, r.admin, http.MethodPost, "/admin/v1/tenants", nil, body)
	var refused *adminclient.Error
	if err != nil && !errors.As(err, &refused) {
		// No answer, or one that did not decode: the tenant may exist, so
		// the cleanup deletes it (a 404 there is fine).
		r.tenant = id
	}
	if err != nil {
		return err
	}
	r.tenant = t.ID
	r.say("created tenant %s (methods %s and %s)", r.tenant, Method, TargetMethod)
	return nil
}

// issueKey makes the run's API key and the data-plane client that sends
// it.
func (r *runner) issueKey(ctx context.Context) error {
	k, err := adminclient.Do[struct {
		ID  string `json:"id"`
		Key string `json:"key"`
	}](ctx, r.admin, http.MethodPost, adminclient.TenantPath(r.tenant, "api-keys"), nil, map[string]string{"name": "demo"})
	if err != nil {
		return err
	}
	r.keyID = k.ID
	if err := credential.Check(credential.APIKey, k.Key); err != nil {
		return fmt.Errorf("the API key the server made is not usable: %v", err)
	}
	r.data = adminclient.NewPooled(r.o.dataURL, k.Key, r.o.timeout, r.s.senders)
	return nil
}

// loadCollectorConfig reads the tenant's public collector config, which
// the demo seals every envelope with (as the browser collector does).
func (r *runner) loadCollectorConfig(ctx context.Context) error {
	c, err := adminclient.Do[struct {
		TenantID string `json:"tenant_id"`
		KID      string `json:"kid"`
		Config   string `json:"config"`
	}](ctx, r.admin, http.MethodGet, adminclient.TenantPath(r.tenant, "collector-config"), nil, nil)
	if err != nil {
		return err
	}
	if c.TenantID != r.tenant {
		return fmt.Errorf("the collector config is tenant %q's, not %q's", c.TenantID, r.tenant)
	}
	if r.seal, err = envelope.NewSealer(c.Config); err != nil {
		return fmt.Errorf("the tenant's collector config: %v", err)
	}
	r.say("made an API key and read the collector config (key %s); every envelope is sealed with it", c.KID)
	return nil
}

// statusAnswer is the part of the status the demo reads.
type statusAnswer struct {
	Sink struct {
		QueueDepth   int               `json:"queue_depth"`
		DroppedTotal map[string]uint64 `json:"dropped_total"`
	} `json:"sink"`
	Engine struct {
		Partitions []struct {
			Key   string `json:"key"`
			Rules int    `json:"rules"`
		} `json:"partitions"`
	} `json:"engine"`
}

// dropped is the sum of the sink's drop counters.
func (s statusAnswer) dropped() uint64 {
	var n uint64
	for _, v := range s.Sink.DroppedTotal {
		n += v
	}
	return n
}

// rules is the rule count of one partition of the rule index (0 when it
// is not there).
func (s statusAnswer) rules(key string) int {
	for _, p := range s.Engine.Partitions {
		if p.Key == key {
			return p.Rules
		}
	}
	return 0
}

// status reads the server's status for the run's tenant.
func (r *runner) status(ctx context.Context) (statusAnswer, error) {
	return adminclient.Do[statusAnswer](ctx, r.admin, http.MethodGet, "/admin/v1/status", url.Values{"tenant": {r.tenant}}, nil)
}

// dataRequest is the body of /v1/log and /v1/check.
type dataRequest struct {
	UserID    string `json:"user_id"`
	IP        string `json:"ip"`
	Method    string `json:"method"`
	Timestamp string `json:"timestamp"`
	Envelope  string `json:"envelope"`
}

// request seals ev's fingerprint now, with a fresh nonce, and returns its
// request body, stamped now.
func (r *runner) request(ev Event) (dataRequest, error) {
	env, err := r.seal.Seal(ev.FP, envelope.SealOptions{})
	if err != nil {
		return dataRequest{}, fmt.Errorf("seal the envelope of %s: %v", ev.UserID, err)
	}
	return dataRequest{UserID: ev.UserID, IP: ev.IP, Method: ev.Method,
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano), Envelope: env}, nil
}

// send POSTs every event of the traffic to /v1/log from the parallel
// senders; each must answer 202. The first failure stops the others.
func (r *runner) send(ctx context.Context) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	jobs := make(chan Event)
	var wg sync.WaitGroup
	var sent atomic.Int64
	for range max(r.s.senders, 1) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ev := range jobs {
				body, err := r.request(ev)
				if err == nil {
					var status int
					status, _, err = r.data.Call(ctx, http.MethodPost, "/v1/log", nil, body)
					if err == nil && status != http.StatusAccepted {
						err = fmt.Errorf("POST /v1/log: %d, want 202", status)
					}
				}
				if err != nil {
					cancel(err)
					continue // drain the queue
				}
				sent.Add(1)
			}
		}()
	}
	start := r.s.now()
feed:
	for _, ev := range r.s.traffic.Events {
		select {
		case jobs <- ev:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	if err := context.Cause(ctx); err != nil {
		return err
	}
	tr := r.s.traffic
	r.say("sent %d events to /v1/log in %.1fs: %d humans (%d of them verified) and %d bots in %d device farms",
		sent.Load(), r.s.now().Sub(start).Seconds(), tr.Humans, tr.Converted, tr.Bots, Farms)
	return nil
}

// sleep waits d or until ctx ends.
func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// awaitDrain waits until the event sink has written the traffic: two
// status polls in a row show a queue_depth of 0 (no row left to write:
// none queued, and none in a batch being inserted or waiting for a retry)
// and the same drop counters. A flow created earlier could run on part of
// the traffic, and its next run would come a whole schedule later.
func (r *runner) awaitDrain(ctx context.Context) error {
	deadline := r.s.now().Add(r.s.drainWait)
	var prev *statusAnswer
	for {
		st, err := r.status(ctx)
		if err != nil {
			return err
		}
		if st.Sink.QueueDepth == 0 && prev != nil && prev.Sink.QueueDepth == 0 && prev.dropped() == st.dropped() {
			r.say("the event sink has written them (no row was left to write for %s)", r.s.poll)
			return nil
		}
		if r.s.now().After(deadline) {
			return r.fail("the event sink still has %d rows to write after %s", st.Sink.QueueDepth, r.s.drainWait)
		}
		prev = &st
		if err := sleep(ctx, r.s.poll); err != nil {
			return err
		}
	}
}

// flowPath is the path of the demo flow.
func (r *runner) flowPath() string { return adminclient.TenantPath(r.tenant, "flows", FlowName) }

// createFlow creates the demo flow. The server tells the worker at once
// (flows_changed), and a flow created a moment ago runs at once.
func (r *runner) createFlow(ctx context.Context) error {
	if _, _, err := r.admin.Call(ctx, http.MethodPost, adminclient.TenantPath(r.tenant, "flows"), nil, FlowBody()); err != nil {
		return err
	}
	r.flowSet = true
	r.say("created flow %s: %s on %s, every %s, action %s", FlowName, flowStrategy, strings.Join(IncludedFields, ", "), flowSchedule, flowAction)
	return nil
}

// flowAnswer is the part of a flow the demo reads.
type flowAnswer struct {
	LastRunAt      *time.Time `json:"last_run_at"`
	LastRunStatus  string     `json:"last_run_status"`
	LastError      string     `json:"last_error"`
	LastRunMetrics *struct {
		RowsTotal         int64 `json:"rows_total"`
		RulesMined        int   `json:"rules_mined"`
		PredictionIfBlock struct {
			BlockedEvents   int64   `json:"blocked_events"`
			BlockedFraction float64 `json:"blocked_fraction"`
		} `json:"prediction_if_block"`
	} `json:"last_run_metrics"`
}

// rowsTotal is the rows the last run loaded (0 without metrics).
func (f flowAnswer) rowsTotal() int64 {
	if f.LastRunMetrics == nil {
		return 0
	}
	return f.LastRunMetrics.RowsTotal
}

// awaitRules polls the flow and the status until the flow's run has
// finished on the whole traffic and the server's rule index holds its rules
// for the demo method; only the index shows that verdicts will change (the
// rules API reads Postgres, and the index reloads after it). A first run
// that mined no rule or saw fewer rows than were sent (events that reached
// ClickHouse after it started) re-arms the flow once: delete it and create
// it again, so a fresh runner mines at once instead of a schedule later.
func (r *runner) awaitRules(ctx context.Context) error {
	deadline := r.s.now().Add(r.s.rulesWait)
	sent := int64(len(r.s.traffic.Events))
	rearmed, runOK := false, false
	last := "none yet"
	for {
		if !runOK {
			f, err := adminclient.Do[flowAnswer](ctx, r.admin, http.MethodGet, r.flowPath(), nil, nil)
			if err != nil {
				return err
			}
			if f.LastRunAt != nil {
				last = f.LastRunStatus
				switch {
				case f.LastRunStatus == "guard_tripped":
					return r.fail("the run of flow %s tripped the blast-radius guard: %s", FlowName, f.LastError)
				case f.LastRunStatus == "zero_rules" || f.LastRunStatus == "ok" && f.rowsTotal() < sent:
					what := fmt.Sprintf("saw %d of the %d events sent", f.rowsTotal(), sent)
					if f.LastRunStatus == "zero_rules" {
						what = fmt.Sprintf("mined no rule from %d rows", f.rowsTotal())
					}
					if rearmed {
						return r.fail("the run of flow %s %s, also after the re-arm", FlowName, what)
					}
					r.say("the first run %s: re-arming the flow once (delete, create)", what)
					if err := r.rearm(ctx); err != nil {
						return err
					}
					rearmed, last = true, "none yet after the re-arm"
					continue
				case f.LastRunStatus == "ok":
					runOK = true
					m := f.LastRunMetrics
					r.say("its run mined %d rules from %d rows (blocking them would stop %d events, %.1f%%)",
						m.RulesMined, m.RowsTotal, m.PredictionIfBlock.BlockedEvents, 100*m.PredictionIfBlock.BlockedFraction)
				default: // error, timeout, invalid
					return r.fail("the run of flow %s ended %s: %s", FlowName, f.LastRunStatus, f.LastError)
				}
			}
		}
		if runOK {
			st, err := r.status(ctx)
			if err != nil {
				return err
			}
			if n := st.rules(r.partitionKey()); n > 0 {
				r.say("the server's rule index holds %d rules for %s", n, r.partitionKey())
				return nil
			}
		}
		if r.s.now().After(deadline) {
			return r.fail("no rule of flow %s reached the server's rule index within %s (last run: %s)", FlowName, r.s.rulesWait, last)
		}
		if err := sleep(ctx, r.s.poll); err != nil {
			return err
		}
	}
}

// rearm deletes the flow and creates it again after a pause, so the worker
// stops the old runner (on the delete's flows_changed) before the new flow
// arrives; the new flow then gets a runner of its own, which mines at once.
// A create that the worker saw together with the delete could instead be
// swapped into the old runner, which would wait for its next scheduled
// tick.
func (r *runner) rearm(ctx context.Context) error {
	if _, _, err := r.admin.Call(ctx, http.MethodDelete, r.flowPath(), nil, nil); err != nil && !adminclient.IsCode(err, http.StatusNotFound, "NOT_FOUND") {
		return err
	}
	r.flowSet = false
	if err := sleep(ctx, r.s.rearmPause); err != nil {
		return err
	}
	return r.createFlow(ctx)
}

// checkAnswer is the data of a verdict.
type checkAnswer struct {
	CheckID          string `json:"check_id"`
	Action           string `json:"action"`
	ProcessingTimeUs int64  `json:"processing_time_us"`
	EnvelopeError    string `json:"envelope_error"`
}

// check seals ev now and POSTs it to /v1/check.
func (r *runner) check(ctx context.Context, ev Event) (checkAnswer, error) {
	body, err := r.request(ev)
	if err != nil {
		return checkAnswer{}, err
	}
	return adminclient.Do[checkAnswer](ctx, r.data, http.MethodPost, "/v1/check", nil, body)
}

// predicate is a predicate as the rules API shows it.
type predicate struct {
	Operator string   `json:"operator"`
	Value    string   `json:"value"`
	Values   []string `json:"values"`
}

// explainAnswer is the part of an explanation the demo reads.
type explainAnswer struct {
	CheckID string `json:"check_id"`
	Verdict string `json:"verdict"`
	Matched []struct {
		RuleID string `json:"rule_id"`
		Rule   *struct {
			Type       string               `json:"type"`
			SourceFlow string               `json:"source_flow"`
			Action     string               `json:"action"`
			Predicates map[string]predicate `json:"predicates"`
		} `json:"rule"`
	} `json:"matched"`
}

// explain reads the explanation of a check, retrying while the check is
// not yet visible (the event sink writes in batches), for at most
// explainWait. A NOT_YET_VISIBLE answer is always retried once before the
// deadline is checked, so one slow first round trip does not end the
// wait.
func (r *runner) explain(ctx context.Context, checkID string) (explainAnswer, bool, error) {
	deadline := r.s.now().Add(r.s.explainWait)
	for try := 1; ; try++ {
		e, err := adminclient.Do[explainAnswer](ctx, r.admin, http.MethodGet, adminclient.TenantPath(r.tenant, "checks", checkID), nil, nil)
		if !adminclient.IsCode(err, http.StatusNotFound, "NOT_YET_VISIBLE") {
			return e, err == nil, err
		}
		if try > 1 && r.s.now().After(deadline) {
			return e, false, nil
		}
		if err := sleep(ctx, r.s.explainPoll); err != nil {
			return e, false, err
		}
	}
}

// describe writes the rules an explanation matched, or "no rule matched".
func (e explainAnswer) describe() string {
	if len(e.Matched) == 0 {
		return "no rule matched"
	}
	var parts []string
	for _, m := range e.Matched {
		if m.Rule == nil {
			parts = append(parts, "rule "+m.RuleID)
			continue
		}
		var preds []string
		for _, field := range slices.Sorted(maps.Keys(m.Rule.Predicates)) {
			p := m.Rule.Predicates[field]
			switch {
			case p.Operator == "missing":
				preds = append(preds, field+" missing")
			case p.Operator == "in":
				preds = append(preds, fmt.Sprintf("%s in %q", field, p.Values))
			default:
				preds = append(preds, fmt.Sprintf("%s %s %q", field, p.Operator, p.Value))
			}
		}
		from := m.Rule.Type + " rule"
		if m.Rule.SourceFlow != "" {
			from = "rule of flow " + m.Rule.SourceFlow
		}
		parts = append(parts, fmt.Sprintf("%s %s (%s): %s", from, m.RuleID, m.Rule.Action, strings.Join(preds, " and ")))
	}
	return strings.Join(parts, "; ")
}

// verdicts checks the fresh bot and the fresh human, explains both checks
// and prints the outcome; with --assert a wrong verdict, an envelope error
// or a check explain cannot find fails the run.
func (r *runner) verdicts(ctx context.Context) error {
	type outcome struct {
		who, want string
		check     checkAnswer
		explained bool
		explain   explainAnswer
	}
	tr := r.s.traffic
	outcomes := []*outcome{{who: "bot", want: "block"}, {who: "human", want: "allow"}}
	for i, ev := range []Event{tr.FreshBot, tr.FreshHuman} {
		c, err := r.check(ctx, ev)
		if err != nil {
			return err
		}
		outcomes[i].check = c
	}
	var problems []string
	for _, o := range outcomes {
		e, found, err := r.explain(ctx, o.check.CheckID)
		if err != nil {
			return err
		}
		o.explain, o.explained = e, found
		line := fmt.Sprintf("%-5s -> %-5s (check %s)", o.who, strings.ToUpper(o.check.Action), o.check.CheckID)
		if o.explained {
			line += ": " + e.describe()
		} else {
			line += ": not explained yet"
		}
		r.say("%s", line)
		if o.check.Action != o.want {
			problems = append(problems, fmt.Sprintf("the fresh %s got %s, want %s", o.who, o.check.Action, o.want))
		}
		if o.check.EnvelopeError != "" {
			problems = append(problems, fmt.Sprintf("the fresh %s's envelope was refused (%s)", o.who, o.check.EnvelopeError))
		}
		if !o.explained {
			problems = append(problems, fmt.Sprintf("explain did not find the %s's check %s within %s", o.who, o.check.CheckID, r.s.explainWait))
		}
	}
	if len(problems) > 0 {
		return r.fail("%s", strings.Join(problems, "; "))
	}
	return nil
}

// cleanup undoes the run unless --keep: it disables the flow, revokes the
// run's key and deletes the tenant (which also revokes any other key and
// removes the flow and its rules). It runs on a context of its own, so an
// interrupted run is cleaned up too. With --keep it prints the tenant it
// kept.
func (r *runner) cleanup(ctx context.Context) {
	if r.tenant == "" {
		return
	}
	if r.o.keep {
		fmt.Fprintf(r.out, "kept tenant %s, its API key and flow %s\n", r.tenant, FlowName)
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.s.cleanupWait)
	defer cancel()
	var done, failed []string
	step := func(what, method, path string, body any) {
		_, _, err := r.admin.Call(ctx, method, path, nil, body)
		if err != nil && !adminclient.IsCode(err, http.StatusNotFound, "NOT_FOUND") {
			failed = append(failed, fmt.Sprintf("%s: %v", what, err))
			return
		}
		done = append(done, what)
	}
	if r.flowSet {
		step("flow "+FlowName+" disabled", http.MethodPatch, r.flowPath(), json.RawMessage(`{"enabled":false}`))
	}
	if r.keyID != "" {
		step("API key revoked", http.MethodDelete, adminclient.TenantPath(r.tenant, "api-keys", r.keyID), nil)
	}
	step("tenant "+r.tenant+" deleted", http.MethodDelete, adminclient.TenantPath(r.tenant), nil)
	if len(done) > 0 {
		fmt.Fprintf(r.out, "cleaned up: %s\n", strings.Join(done, ", "))
	}
	for _, f := range failed {
		fmt.Fprintf(r.out, "cleanup failed: %s (delete the tenant with: %s tenants delete %s)\n", f, r.o.command, r.tenant)
	}
}
