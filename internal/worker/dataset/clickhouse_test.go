package dataset

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/obs"
)

// TestIsTransientCH_Classification pins which error strings count as
// retry-worthy and which must fail fast.
//
// Categories:
//   - Transient (true):     i/o timeout, connection reset, broken pipe, EOF,
//     pool acquire timeout (driver sentinel, wrapped or as text)
//   - Permanent (false):    auth errors, missing table, refused dial, a
//     plain context deadline (the run's own budget)
//   - Edge case (false):    nil
//
// The classifier matches substring, not type — clickhouse-go wraps net
// errors in opaque ways across versions — except for the driver's exported
// acquire-timeout sentinel, which is also matched with errors.Is. See the
// helper's doc comment.
func TestIsTransientCH_Classification(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"i/o timeout", errors.New("read tcp 192.0.2.10:43048->198.51.100.20:9440: i/o timeout"), true},
		{"connection reset", errors.New("read tcp x: connection reset by peer"), true},
		{"broken pipe", errors.New("write tcp x: broken pipe"), true},
		{"EOF (sentinel)", io.EOF, true},
		{"EOF (wrapped string)", errors.New("read: EOF"), true},
		{"acquire conn timeout (sentinel)", clickhouse.ErrAcquireConnTimeout, true},
		{"acquire conn timeout (%w-wrapped sentinel)", fmt.Errorf("cube query: %w", clickhouse.ErrAcquireConnTimeout), true},
		{"acquire conn timeout (raw string)", errors.New("clickhouse: acquire conn timeout. you can increase the number of max open conn or the dial timeout"), true},

		{"auth failed (code 516)", errors.New("code: 516, message: authentication failed"), false},
		{"missing table (code 60)", errors.New("code: 60, message: table events doesn't exist"), false},
		{"connection refused", errors.New("dial tcp x: connection refused"), false},
		{"no route to host", errors.New("dial tcp x: no route to host"), false},
		{"run budget deadline", context.DeadlineExceeded, false},

		{"nil error", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, isTransientCH(tc.err))
		})
	}
}

// TestRetryOnTransient_StopsOnPermanentError: a non-transient error
// must NOT be retried — the operator needs to see auth / schema bugs
// immediately, not after 6+ seconds of pointless backoff.
func TestRetryOnTransient_StopsOnPermanentError(t *testing.T) {
	calls := 0
	permanent := errors.New("code: 516, message: authentication failed")
	err := RetryOnTransient(context.Background(), "test_op", func(context.Context) error {
		calls++
		return permanent
	})
	require.ErrorIs(t, err, permanent)
	assert.Equal(t, 1, calls, "permanent error must NOT trigger retry")
}

// TestRetryOnTransient_RetriesTransientThenSucceeds: a single transient
// failure on the first attempt should be absorbed; second attempt
// succeeds, op returns nil. This is the "server waking from idle" path.
func TestRetryOnTransient_RetriesTransientThenSucceeds(t *testing.T) {
	calls := 0
	err := RetryOnTransient(context.Background(), "test_op", func(context.Context) error {
		calls++
		if calls < 2 {
			return errors.New("read tcp x: i/o timeout")
		}
		return nil
	})
	require.NoError(t, err)
	assert.Equal(t, 2, calls)
}

// ttLockedBuffer is a goroutine-safe log sink for the retry WARN capture.
type ttLockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *ttLockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *ttLockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestRetryOnTransient_AcquireConnTimeoutRetriesThenSucceeds: a pool
// acquire timeout (all connections busy) on the first attempt is retried
// after the backoff and the second attempt succeeds. The WARN retry line
// keeps the driver's own text, so pool pressure stays visible in the logs.
func TestRetryOnTransient_AcquireConnTimeoutRetriesThenSucceeds(t *testing.T) {
	const op = "acquire_timeout_probe_op"
	logs := &ttLockedBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	retriesBefore := obs.M.CHTransientRetries.Get(op)

	calls := 0
	err := RetryOnTransient(context.Background(), op, func(context.Context) error {
		calls++
		if calls < 2 {
			return fmt.Errorf("cube query: %w", clickhouse.ErrAcquireConnTimeout)
		}
		return nil
	})

	require.NoError(t, err)
	assert.Equal(t, 2, calls, "the acquire timeout is retried once, then the query succeeds")
	assert.Equal(t, retriesBefore+1, obs.M.CHTransientRetries.Get(op), "the retry is counted")
	out := logs.String()
	assert.Contains(t, out, "clickhouse: transient retry")
	assert.Contains(t, out, "acquire conn timeout", "the WARN line carries the driver text")
}

// TestRetryOnTransient_ExhaustsAttempts: if every attempt fails with a
// transient error, we eventually give up with a wrapped "after N
// attempts" error. The original error is still chained so callers can
// errors.Is / errors.As against it.
func TestRetryOnTransient_ExhaustsAttempts(t *testing.T) {
	calls := 0
	transient := errors.New("read tcp x: i/o timeout")
	err := RetryOnTransient(context.Background(), "test_op", func(context.Context) error {
		calls++
		return transient
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "after 3 attempts")
	assert.ErrorIs(t, err, transient, "original error chain preserved")
	assert.Equal(t, 3, calls, "all 3 attempts must run before giving up")
}

// TestRetryOnTransient_RespectsCtxCancel: if the per-cycle WallClockBudget
// fires during a backoff sleep, we exit immediately with ctx.Err() and
// don't burn more of the budget on additional attempts.
func TestRetryOnTransient_RespectsCtxCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		// First attempt fails immediately → we enter the 2s backoff sleep.
		// Cancel during that sleep.
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()

	calls := 0
	err := RetryOnTransient(ctx, "test_op", func(context.Context) error {
		calls++
		return errors.New("read tcp x: i/o timeout")
	})
	require.ErrorIs(t, err, context.Canceled)
	assert.LessOrEqual(t, calls, 2,
		"ctx-cancel during backoff must NOT proceed to a 3rd attempt")
}

// TestBuildClickHouseOptions_ParserLimits pins the fix for the block-count
// query overflow. A real high-rule-count flow (internal/worker/cube: buildBlockCountSQL,
// ~654 KiB / ~57k AST nodes at 200 rules × 20 fields) trips TWO successive
// ClickHouse parser defaults, so the worker's read connection must carry all
// three raised protocol settings:
//
//   - max_query_size (default 256 KiB) → code: 62 "Max query size exceeded"
//     (the limit a large flow hits first).
//   - max_ast_elements (default 50000) → code: 168 "AST is too big" (raising
//     only max_query_size just moves the wall here — proven by executing the
//     query against a live server, invisible to a text-length check).
//   - max_expanded_ast_elements — raised in lockstep with max_ast_elements.
//
// Every value MUST be a Go `int` (not int64/string): on the old protocol
// revision the driver's Setting.encode only handles int/bool, so int is the
// one type that encodes on both old and new servers.
func TestBuildClickHouseOptions_ParserLimits(t *testing.T) {
	opts := buildClickHouseOptions(ConnConfig{Host: "ch.example.com", Port: "9440", Database: "signalgate", User: "svc", Password: "pw"})
	require.NotNil(t, opts.Settings, "connection Settings must be set")

	// Every raised limit must be present, an int, and equal its constant.
	for name, want := range map[string]int{
		"max_query_size":            maxQuerySizeBytes,
		"max_ast_elements":          maxASTElements,
		"max_expanded_ast_elements": maxExpandedASTElements,
	} {
		raw, ok := opts.Settings[name]
		require.Truef(t, ok, "%s must be present in connection Settings", name)
		v, ok := raw.(int)
		require.Truef(t, ok, "%s must be an int (encodes on all protocol revisions), got %T", name, raw)
		assert.Equalf(t, want, v, "%s value", name)
	}

	// Each raised limit must clear the ClickHouse default that triggered its
	// error, with real headroom over the bounded worst case (200 rules ×
	// 20 fields): ~654 KiB text, ~57k AST elements.
	assert.Greater(t, opts.Settings["max_query_size"].(int), 256*1024,
		"max_query_size must exceed the 256 KiB default that triggered code: 62")
	assert.Greater(t, opts.Settings["max_query_size"].(int), 200*20*70*2,
		"max_query_size must exceed the bounded worst-case block-count query size (~560 KiB)")
	assert.Greater(t, opts.Settings["max_ast_elements"].(int), 50000,
		"max_ast_elements must exceed the 50000 default that triggered code: 168")
	assert.Greater(t, opts.Settings["max_ast_elements"].(int), 200*20*7*2,
		"max_ast_elements must exceed the bounded worst-case AST node count (~57k)")
}

// TestBuildClickHouseOptions_TLSWiring pins that useTLS threads through the
// extracted builder (ServerName is set for SNI routing) and stays off
// when useTLS=false — behaviour that previously lived inline in
// OpenClickHouseConn.
func TestBuildClickHouseOptions_TLSWiring(t *testing.T) {
	plain := buildClickHouseOptions(ConnConfig{Host: "h", Port: "9000", Database: "signalgate", User: "u", Password: "p"})
	assert.Nil(t, plain.TLS, "no TLS config when useTLS=false")

	secure := buildClickHouseOptions(ConnConfig{Host: "ch.cloud.example", Port: "9440", Database: "signalgate", User: "u", Password: "p", TLS: true})
	require.NotNil(t, secure.TLS, "TLS config must be set when useTLS=true")
	assert.Equal(t, "ch.cloud.example", secure.TLS.ServerName,
		"ServerName must equal host for SNI routing")

	// The raised parser limits survive regardless of TLS mode.
	assert.Equal(t, maxQuerySizeBytes, secure.Settings["max_query_size"])
	assert.Equal(t, maxASTElements, secure.Settings["max_ast_elements"])
	assert.Equal(t, maxExpandedASTElements, secure.Settings["max_expanded_ast_elements"])
}

// TestRetryOnTransient_CountsCHTransientRetriesByOperation: each transient
// failure ticks obs.M.CHTransientRetries under the OPERATION label, and never
// the mining counter CandidatesPruned{"_","_","ch_transient_retry"}, which
// would bury the ClickHouse-health trend. Pins both.
func TestRetryOnTransient_CountsCHTransientRetriesByOperation(t *testing.T) {
	const op = "counter_probe_op"
	retriesBefore := obs.M.CHTransientRetries.Get(op)
	prunedBefore := obs.M.CandidatesPruned.Get("_", "_", "ch_transient_retry")

	transient := errors.New("read tcp x: i/o timeout")
	err := RetryOnTransient(context.Background(), op, func(context.Context) error {
		return transient
	})
	require.Error(t, err)

	assert.Equal(t, retriesBefore+3, obs.M.CHTransientRetries.Get(op),
		"every transient attempt must tick CHTransientRetries{operation}")
	assert.Equal(t, prunedBefore, obs.M.CandidatesPruned.Get("_", "_", "ch_transient_retry"),
		"CandidatesPruned must no longer receive the misfiled ch_transient_retry ticks")
}
