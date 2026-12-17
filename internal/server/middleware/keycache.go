package middleware

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/SignalGate/signalgate/internal/core/tenant"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/storage"
)

// KeyCacheFresh is how long a key the cache read from Postgres answers from
// memory. The first call after that reads Postgres again (a refresh). It is
// also the longest a change made on another server, or directly in SQL,
// takes to reach this server when no api_keys_changed message brings it
// sooner.
const KeyCacheFresh = 30 * time.Second

// KeyCacheStale is how long after Postgres last returned a key the cache
// still answers with it when a refresh fails (Postgres down, stalled past
// the lookup's deadline, or out of connections). Each failed refresh read
// is logged once at WARN, however many calls shared it, and each answer
// from the cache is counted as api_key_lookups_total{result="stale"}. Past
// it, a failed refresh fails closed like an uncached lookup (500). It is
// short because a key revoked on another server keeps getting verdicts here
// while this server cannot read Postgres.
const KeyCacheStale = 5 * time.Minute

// The result labels of api_key_lookups_total, one per call to
// KeyCache.FindWithTenant. A call whose request ended before the answer
// (the client hung up, the server is stopping) is not counted.
const (
	// LookupHit is a fresh cached key, answered without Postgres.
	LookupHit = "hit"
	// LookupMiss is a key that was not cached: Postgres answered, with the
	// key or with no key.
	LookupMiss = "miss"
	// LookupRefresh is a cached key older than KeyCacheFresh: Postgres
	// answered again, with the key or with no key.
	LookupRefresh = "refresh"
	// LookupStale is a cached key whose refresh failed, answered from the
	// cache because Postgres returned it less than KeyCacheStale ago.
	LookupStale = "stale"
	// LookupError is a lookup that failed with no cached key to answer: the
	// call gets 500.
	LookupError = "error"
	// LookupBusy is the lookup of a key that was not cached which found
	// every slot for such lookups taken until its deadline: the call gets
	// 500.
	LookupBusy = "busy"
)

// LookupResults returns the result labels of api_key_lookups_total.
func LookupResults() []string {
	return []string{LookupHit, LookupMiss, LookupRefresh, LookupStale, LookupError, LookupBusy}
}

// errBusy is the error of an uncached lookup that found no free slot.
var errBusy = errors.New("every slot for the lookup of a key that is not cached stayed taken")

// KeyChangeSource delivers the messages of tenant.KeysChangedChannel, one
// tenant id each; *storage.RuleCache implements it. SubscribeKeysChanged
// returns once the subscription is confirmed or has failed, and its channel
// closes when ctx ends or the subscription ends.
type KeyChangeSource interface {
	SubscribeKeysChanged(ctx context.Context) (<-chan string, error)
}

// KeyCache is the data plane's API-key cache: a KeyLookup in front of
// another (serve puts it in front of *storage.APIKeyStore), so a check
// reads Postgres only when its key is not cached or its cached row is older
// than KeyCacheFresh. It caches the row the lookup returns, whatever its
// state: a revoked or expired key, or a key of a deleted tenant, is cached
// too, and APIKeyAuth still checks the status, the expiry and the tenant's
// deletion on every call. It never caches "no such key": an unknown key is
// read from Postgres on every call.
//
// So the cache can tell a key it holds from a key never issued, to a caller
// that already has the key, although the 401 is the same for both: a key
// read in the last KeyCacheFresh answers without a Postgres query, so
// sooner; while every slot below is taken, a revoked or expired key the
// cache holds still gets 401 where a key never issued gets 500; and so does
// one read in the last KeyCacheStale while Postgres cannot be read.
//
// Bounds on Postgres, whatever the callers send:
//   - one read per key hash at a time: the calls for a key that arrive while
//     its read runs share that read (singleflight);
//   - the reads of keys that are not cached, an unknown key's included, run
//     at most a fixed number at a time (serve uses about half the Postgres
//     pool); a call over that waits for a slot within the lookup's deadline,
//     then fails (500);
//   - the refresh of a cached key takes no slot, so a flood of unknown keys
//     cannot starve the keys this server has cached. A key it has not
//     cached yet (after a restart, or after its tenant's keys were dropped)
//     needs a slot like any other.
//
// A refresh that fails answers with the cached row while it is younger than
// KeyCacheStale; an uncached key whose read fails gets the read's error.
//
// InvalidateTenant drops a tenant's keys at once: the admin plane calls it
// after a key revoke, a tenant change and a tenant delete, and Follow calls
// it for each api_keys_changed message, which the other servers publish
// after theirs. It is safe for concurrent use.
type KeyCache struct {
	keys  KeyLookup
	fresh time.Duration
	now   func() time.Time
	// retry is how long Follow waits before it subscribes again.
	retry time.Duration
	// slots holds one token per read of an uncached key in flight.
	slots chan struct{}
	group singleflight.Group

	mu      sync.Mutex
	entries map[string]keyEntry // by key hash
	// gen counts the invalidations. A read that began under an older gen
	// stores nothing, and a call never joins it: its row may predate the
	// change that caused the invalidation.
	gen uint64
}

// keyEntry is one cached row and when the read that returned it began.
type keyEntry struct {
	kt     storage.KeyTenant
	loaded time.Time
}

// row returns a copy of the cached row for one caller.
func (e keyEntry) row() *storage.KeyTenant {
	kt := e.kt
	return &kt
}

// NewKeyCache returns a cache in front of keys whose rows stay fresh for
// fresh (KeyCacheFresh in serve) and which runs at most uncached reads of
// keys that are not cached at a time (at least 1). It panics on a nil
// lookup.
func NewKeyCache(keys KeyLookup, fresh time.Duration, uncached int) *KeyCache {
	return newKeyCache(keys, fresh, uncached, time.Now)
}

// newKeyCache is NewKeyCache on the given clock (a test seam).
func newKeyCache(keys KeyLookup, fresh time.Duration, uncached int, now func() time.Time) *KeyCache {
	if keys == nil {
		panic("middleware.NewKeyCache: the key lookup is required")
	}
	return &KeyCache{
		keys:    keys,
		fresh:   fresh,
		now:     now,
		retry:   KeyCacheFresh,
		slots:   make(chan struct{}, max(uncached, 1)),
		entries: map[string]keyEntry{},
	}
}

// FindWithTenant returns the key whose hash is keyHash with its tenant: the
// cached row while it is fresh, otherwise the row Postgres returns now.
// storage.ErrAPIKeyNotFound means no key has the hash. When the read fails,
// a cached row younger than KeyCacheStale answers (counted as stale; the
// failed read is logged at WARN once for every call that shared it);
// otherwise the error does. The caller must not modify the row.
func (c *KeyCache) FindWithTenant(ctx context.Context, keyHash string) (*storage.KeyTenant, error) {
	c.mu.Lock()
	e, cached := c.entries[keyHash]
	gen := c.gen
	c.mu.Unlock()
	if cached && c.now().Sub(e.loaded) < c.fresh {
		obs.M.APIKeyLookups.Inc(LookupHit)
		return e.row(), nil
	}
	read := LookupMiss
	if cached {
		read = LookupRefresh
	}
	kt, err := c.load(ctx, keyHash, gen, e, cached)
	switch {
	case err == nil, errors.Is(err, storage.ErrAPIKeyNotFound):
		obs.M.APIKeyLookups.Inc(read)
		return kt, err
	case errors.Is(ctx.Err(), context.Canceled):
		// The request ended: nobody reads the answer.
		return nil, err
	case cached && c.now().Sub(e.loaded) < KeyCacheStale:
		obs.M.APIKeyLookups.Inc(LookupStale)
		return e.row(), nil
	case errors.Is(err, errBusy):
		obs.M.APIKeyLookups.Inc(LookupBusy)
	default:
		obs.M.APIKeyLookups.Inc(LookupError)
	}
	return nil, err
}

// load runs the read of keyHash, or joins the one of this generation in
// flight, and waits for its answer. When ctx is cancelled (the request
// ended) it returns at once. When ctx's deadline passes it still takes the
// read's answer, which is due then: a read ends at the deadline of the call
// that started it, no later than that of a call that joined it, and its
// error says what ran out (a slot or Postgres's answer).
func (c *KeyCache) load(ctx context.Context, keyHash string, gen uint64, e keyEntry, cached bool) (*storage.KeyTenant, error) {
	ch := c.group.DoChan(keyHash+"/"+strconv.FormatUint(gen, 10), func() (any, error) {
		return c.read(ctx, keyHash, gen, e, cached)
	})
	var r singleflight.Result
	select {
	case r = <-ch:
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.Canceled) {
			return nil, ctx.Err()
		}
		r = <-ch
	}
	if r.Err != nil {
		return nil, r.Err
	}
	kt := *r.Val.(*storage.KeyTenant)
	return &kt, nil
}

// read is one Postgres read of keyHash, which every call for the key that
// arrives while it runs shares. It runs on a context of its own, so one
// caller's hang-up does not fail it for the others, with the first caller's
// deadline (KeyLookupTimeout, from APIKeyAuth). The read of a key that is
// not cached first takes a slot, within that deadline. It stores what it
// read unless an invalidation ran meanwhile; a read that found no key drops
// the cached row, and a failed one keeps it.
func (c *KeyCache) read(ctx context.Context, keyHash string, gen uint64, e keyEntry, cached bool) (*storage.KeyTenant, error) {
	rctx, cancel := readContext(ctx)
	defer cancel()
	if !cached {
		select {
		case c.slots <- struct{}{}:
			defer func() { <-c.slots }()
		case <-rctx.Done():
			return nil, fmt.Errorf("%w until the lookup's deadline (%d at a time): %w", errBusy, cap(c.slots), rctx.Err())
		}
	}
	began := c.now()
	kt, err := c.find(rctx, keyHash)
	if err == nil && kt == nil {
		err = errors.New("the key lookup returned neither a key nor an error")
	}
	c.mu.Lock()
	if c.gen == gen {
		switch {
		case err == nil:
			c.entries[keyHash] = keyEntry{kt: *kt, loaded: began}
		case errors.Is(err, storage.ErrAPIKeyNotFound):
			delete(c.entries, keyHash)
		}
	}
	c.mu.Unlock()
	if err != nil && cached && !errors.Is(err, storage.ErrAPIKeyNotFound) {
		if age := c.now().Sub(e.loaded); age < KeyCacheStale {
			slog.Warn("api key refresh failed; the cached key answers",
				slog.String("tenant", e.kt.Key.TenantID),
				slog.String("key_id", e.kt.Key.ID),
				slog.Duration("age", age),
				slog.String("err", err.Error()))
		}
	}
	return kt, err
}

// find is one call of the lookup behind the cache. A panic in it (a bug) is
// logged at ERROR with its stack and returned as an error, so the call fails
// like any lookup error: the read runs in a goroutine of its own, outside
// the request's Recovery, and singleflight would re-panic it where nothing
// can recover it, which stops the process.
func (c *KeyCache) find(ctx context.Context, keyHash string) (kt *storage.KeyTenant, err error) {
	defer func() {
		if v := recover(); v != nil {
			slog.Error("panic in the api key lookup",
				slog.String("panic", fmt.Sprint(v)),
				slog.String("stack", string(debug.Stack())))
			kt, err = nil, fmt.Errorf("the key lookup panicked: %v", v)
		}
	}()
	return c.keys.FindWithTenant(ctx, keyHash)
}

// readContext is the context of a shared read: ctx's values without its
// cancellation, and ctx's deadline (KeyLookupTimeout when it has none).
func readContext(ctx context.Context) (context.Context, context.CancelFunc) {
	base := context.WithoutCancel(ctx)
	if deadline, ok := ctx.Deadline(); ok {
		return context.WithDeadline(base, deadline)
	}
	return context.WithTimeout(base, KeyLookupTimeout)
}

// InvalidateTenant drops every cached key of tenantID, so the next call of
// each reads Postgres. A read in flight when it runs stores nothing, and
// the calls that come after it do not join that read.
func (c *KeyCache) InvalidateTenant(tenantID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	for h, e := range c.entries {
		if e.kt.Key.TenantID == tenantID {
			delete(c.entries, h)
		}
	}
}

// Follow drops the cached keys of each tenant named on src's
// api_keys_changed subscription until ctx ends; a message that is not a
// tenant id is ignored. A subscription that fails or ends is logged at WARN
// and tried again after KeyCacheFresh. While none is confirmed, a change
// made on another server reaches this one when the cached row is next read,
// within KeyCacheFresh. It returns when ctx ends.
func (c *KeyCache) Follow(ctx context.Context, src KeyChangeSource) {
	for {
		changes, err := src.SubscribeKeysChanged(ctx)
		if err == nil {
			slog.Debug(tenant.KeysChangedChannel + " subscription confirmed")
			c.drain(ctx, changes)
		}
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			slog.Warn(tenant.KeysChangedChannel+" subscription failed; key changes made on another server reach this one within 30 s, and the subscription is tried again",
				slog.Duration("retry_in", c.retry), slog.String("err", err.Error()))
		} else {
			slog.Warn(tenant.KeysChangedChannel+" subscription ended; key changes made on another server reach this one within 30 s, and the subscription is tried again",
				slog.Duration("retry_in", c.retry))
		}
		t := time.NewTimer(c.retry)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

// drain drops the keys of the tenant each message of changes names, until
// changes closes or ctx ends.
func (c *KeyCache) drain(ctx context.Context, changes <-chan string) {
	for {
		select {
		case <-ctx.Done():
			return
		case id, ok := <-changes:
			if !ok {
				return
			}
			if !tenant.ValidID(id) {
				slog.Debug(tenant.KeysChangedChannel+" message ignored: not a tenant id", slog.Int("bytes", len(id)))
				continue
			}
			c.InvalidateTenant(id)
		}
	}
}
