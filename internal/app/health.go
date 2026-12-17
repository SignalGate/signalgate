package app

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/migrate"
	"github.com/SignalGate/signalgate/internal/server/admin"
	"github.com/SignalGate/signalgate/internal/server/dataplane"
	chschema "github.com/SignalGate/signalgate/migrations/clickhouse"
)

// The dependency checks behind /readyz and GET /admin/v1/status.
//
// Each dependency has one check: Postgres a ping and then its schema
// version, Valkey a ping, ClickHouse the schema check on a fresh connection
// (the status also reads ClickHouse's memory-limit errors, on a connection
// of its own, and Valkey's memory and evictions). The checks of one call
// run at the same time, each in its own goroutine with its own deadline, so
// a dependency that hangs costs its own check and never another's: a
// Valkey that accepts connections and never answers reads as down while
// Postgres still reads as reachable and migrated, and a hanging Postgres
// does not make Valkey or ClickHouse read as down.

// healthCheckTimeout bounds each dependency check of one readiness decision
// or status call (the caller's deadline wins when it comes first: /readyz
// gives 2 s). It is a second under the status route's deadline, which is
// left for the answer: the status reports every check's own result, never
// the route's timeout.
const healthCheckTimeout = admin.StatusProbeTimeout - time.Second

// probe starts check in a goroutine of its own, with its own deadline
// (healthCheckTimeout, or ctx's when that comes first), and returns the
// channel its result arrives on.
func probe[T any](ctx context.Context, check func(context.Context) T) <-chan T {
	result := make(chan T, 1)
	go func() {
		ctx, cancel := context.WithTimeout(ctx, healthCheckTimeout)
		defer cancel()
		result <- check(ctx)
	}()
	return result
}

// await is a probe's result, or down when ctx ends before it arrives: a
// driver that overstays its deadline is reported down, never waited for.
func await[T any](ctx context.Context, result <-chan T, down T) T {
	select {
	case v := <-result:
		return v
	case <-ctx.Done():
	}
	select {
	case v := <-result:
		return v
	default:
		return down
	}
}

// postgresHealth is the Postgres check: a ping, then the applied schema
// version against this build's.
type postgresHealth struct {
	// reachable: Postgres answered the ping.
	reachable bool
	// version is the applied schema version, also on a mismatch; 0 when
	// it could not be read.
	version uint
	// migrated: the schema is at this build's version, clean.
	migrated bool
}

func checkPostgresHealth(ctx context.Context, pool *pgxpool.Pool) postgresHealth {
	if err := pool.Ping(ctx); err != nil {
		return postgresHealth{}
	}
	v, err := migrate.CheckPostgres(ctx, pool, migrate.PostgresSchemaVersion())
	return postgresHealth{reachable: true, version: v, migrated: err == nil}
}

// pingValkey reports whether Valkey answers a ping (false without a client).
// The client honours context deadlines (replayValkeyOptions).
func pingValkey(ctx context.Context, c *redis.Client) bool {
	return c != nil && c.Ping(ctx).Err() == nil
}

// valkeyMemory is the status's read of Valkey's INFO: each field nil when
// it could not be read.
type valkeyMemory struct {
	// usedMemory is the bytes Valkey's data takes (INFO memory used_memory).
	usedMemory *uint64
	// maxMemory is its maxmemory in bytes, 0 without a limit.
	maxMemory *uint64
	// evictedKeys is the keys it evicted since it started (INFO stats
	// evicted_keys): replay nonces dropped before their TTL.
	evictedKeys *uint64
}

// readValkeyMemory runs INFO memory and INFO stats in one round trip (two
// commands, so a server that takes one section per INFO answers too).
func readValkeyMemory(ctx context.Context, c *redis.Client) valkeyMemory {
	if c == nil {
		return valkeyMemory{}
	}
	pipe := c.Pipeline()
	mem := pipe.Info(ctx, "memory")
	stats := pipe.Info(ctx, "stats")
	_, _ = pipe.Exec(ctx)
	var out valkeyMemory
	if info, err := mem.Result(); err == nil {
		out.usedMemory, out.maxMemory = infoUint(info, "used_memory"), infoUint(info, "maxmemory")
	}
	if info, err := stats.Result(); err == nil {
		out.evictedKeys = infoUint(info, "evicted_keys")
	}
	return out
}

// infoUint is the unsigned integer field name of an INFO answer, nil when
// the answer has no such line or its value is not one.
func infoUint(info, name string) *uint64 {
	for _, line := range strings.Split(info, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok || key != name {
			continue
		}
		n, err := strconv.ParseUint(value, 10, 64)
		if err != nil {
			return nil
		}
		return &n
	}
	return nil
}

// clickHouseHealth is the ClickHouse check of the status.
type clickHouseHealth struct {
	// reachable: ClickHouse answered, also with a schema of another
	// version or none.
	reachable bool
	// migrated: the schema is at this build's version, clean, with every
	// table.
	migrated bool
	// version is the applied schema version, nil when it could not be read.
	version *uint
	// ttlDays is the events table's TTL in days, nil when it is not one
	// signalgate manages or could not be read.
	ttlDays *int
}

func checkClickHouseHealth(ctx context.Context, target migrate.ClickHouse) clickHouseHealth {
	var out clickHouseHealth
	st, err := migrate.CheckClickHouse(ctx, target, migrate.ClickHouseSchemaVersion())
	var mismatch *migrate.VersionMismatchError
	switch {
	case err == nil:
		out.reachable, out.migrated = true, true
		v := st.Version
		out.version = &v
		if ttl, ok := st.TTL[chschema.EventsTable]; ok && ttl.Managed() {
			days := ttl.Days
			out.ttlDays = &days
		}
	case errors.As(err, &mismatch):
		out.reachable = true
		v := mismatch.Applied
		out.version = &v
	case errors.Is(err, migrate.ErrClickHouseNotMigrated), errors.Is(err, migrate.ErrClickHouseSchemaMismatch):
		out.reachable = true
	}
	return out
}

// clickHouseMemory is the status's read of ClickHouse's memory-limit
// errors since it started.
type clickHouseMemory struct {
	// errors is their count, nil when it could not be read.
	errors *uint64
	// last is when the last one happened, in UTC; nil without one.
	last *time.Time
}

func readClickHouseMemory(ctx context.Context, target migrate.ClickHouse) clickHouseMemory {
	got, err := migrate.ClickHouseMemoryLimitErrors(ctx, target)
	if err != nil {
		return clickHouseMemory{}
	}
	out := clickHouseMemory{errors: &got.Count}
	if got.Count > 0 {
		last := got.Last.UTC()
		out.last = &last
	}
	return out
}

// readiness decides /readyz: Postgres answers at the expected schema
// version and the first full rule sync succeeded (else not ready); the
// replay guard failing open (no Valkey, a Valkey error or timeout on the
// last nonce check, until Valkey answers a claim or this probe's ping) or a
// Valkey that does not answer a ping makes it degraded. A client that hung
// up is never one of them.
type readiness struct {
	pool   *pgxpool.Pool
	synced func() bool
	guard  replayState
	valkey *redis.Client // the replay guard's client; nil without Valkey (dev mode)
}

// replayState is what readiness reads and resets of the replay guard
// (*envelope.ReplayGuard; a seam for tests).
type replayState interface {
	FailingOpen() bool
	ValkeyAnswered()
}

var _ replayState = (*envelope.ReplayGuard)(nil)

// readinessFacts are the inputs of the /readyz decision.
type readinessFacts struct {
	postgres postgresHealth
	// valkey answered a ping.
	valkey bool
	// synced: the first full rule sync succeeded.
	synced bool
	// failOpen: the replay guard's nonce check fails open now.
	failOpen bool
}

// state is the /readyz decision from the facts.
func (f readinessFacts) state() dataplane.ReadyState {
	switch {
	case !f.postgres.reachable || !f.postgres.migrated || !f.synced:
		return dataplane.NotReady
	case f.failOpen || !f.valkey:
		return dataplane.Degraded
	}
	return dataplane.Ready
}

// check gathers the facts: the Postgres check and the Valkey ping run at
// the same time, each within its own deadline. A ping the replay guard's
// own client answered clears the guard's fail-open state before it is read
// (decision of ARCHITECTURE 7.5: degraded while the guard fails open, ready
// again once Valkey answers), so a server that saw a Valkey outage and then
// gets no envelope is not left degraded.
func (r readiness) check(ctx context.Context) readinessFacts {
	pg := probe(ctx, func(ctx context.Context) postgresHealth { return checkPostgresHealth(ctx, r.pool) })
	valkey := probe(ctx, func(ctx context.Context) bool { return pingValkey(ctx, r.valkey) })
	facts := readinessFacts{
		postgres: await(ctx, pg, postgresHealth{}),
		valkey:   await(ctx, valkey, false),
		synced:   r.synced(),
	}
	if facts.valkey {
		r.guard.ValkeyAnswered()
	}
	facts.failOpen = r.guard.FailingOpen()
	return facts
}

func (r readiness) Ready(ctx context.Context) dataplane.ReadyState {
	return r.check(ctx).state()
}

// serveHealth gathers the admin status's view of serve's dependencies: the
// readiness facts, Valkey's memory and evictions and, with
// EVENT_SINK=clickhouse, the ClickHouse check and its memory-limit errors,
// all at the same time. Ready is the /readyz decision from the same facts,
// so nothing is probed twice; /readyz itself never reads ClickHouse or
// Valkey's INFO.
type serveHealth struct {
	ready readiness
	// clickhouse is the schema's ClickHouse database; nil with
	// EVENT_SINK=none (serve does not use ClickHouse then).
	clickhouse *migrate.ClickHouse
}

func (h serveHealth) Health(ctx context.Context) admin.Health {
	var (
		ch  <-chan clickHouseHealth
		mem <-chan clickHouseMemory
	)
	if h.clickhouse != nil {
		target := *h.clickhouse
		ch = probe(ctx, func(ctx context.Context) clickHouseHealth { return checkClickHouseHealth(ctx, target) })
		mem = probe(ctx, func(ctx context.Context) clickHouseMemory { return readClickHouseMemory(ctx, target) })
	}
	vk := probe(ctx, func(ctx context.Context) valkeyMemory { return readValkeyMemory(ctx, h.ready.valkey) })
	facts := h.ready.check(ctx)
	out := admin.Health{
		Ready:             facts.state() != dataplane.NotReady,
		Postgres:          facts.postgres.reachable,
		Valkey:            facts.valkey,
		MigrationsApplied: facts.postgres.migrated,
		FirstRuleSync:     facts.synced,
		ReplayFailOpen:    facts.failOpen,
	}
	if v := facts.postgres.version; v > 0 {
		out.PostgresVersion = &v
	}
	vm := await(ctx, vk, valkeyMemory{})
	out.ValkeyUsedMemory, out.ValkeyMaxMemory, out.ValkeyEvictedKeys = vm.usedMemory, vm.maxMemory, vm.evictedKeys
	if ch != nil {
		c := await(ctx, ch, clickHouseHealth{})
		out.ClickHouse = &c.reachable
		out.ClickHouseVersion, out.ClickHouseTTLDays = c.version, c.ttlDays
		out.MigrationsApplied = out.MigrationsApplied && c.migrated
		m := await(ctx, mem, clickHouseMemory{})
		out.ClickHouseMemoryLimitErrors, out.ClickHouseMemoryLimitErrorLast = m.errors, m.last
	}
	return out
}
