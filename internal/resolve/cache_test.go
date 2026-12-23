package resolve

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ripmav/golock/internal/cache"
	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/lockdir"
)

// testCacheKey is a fixed 256-bit hex test cache key (64 hex
// characters) for the disk-store tests.
var testCacheKey = strings.Repeat("ab", 32)

// newTestDiskStore opens a disk-mode cache store with an explicit
// cache key, directory and injectable clock.
func newTestDiskStore(t *testing.T, dir string, now func() time.Time) cache.Store {
	t.Helper()
	s, err := cache.Open(cache.Options{
		Mode:   cache.ModeDisk,
		Dir:    dir,
		Getenv: func(name string) string { return map[string]string{cache.KeyEnvVar: testCacheKey}[name] },
		Now:    now,
	})
	if err != nil {
		t.Fatalf("open test cache store: %v", err)
	}
	return s
}

// countingStore wraps a store and counts the interactions; the error
// fields inject failures.
type countingStore struct {
	inner cache.Store
	// mu guards gets/sets: TestCacheStampedeSerializesFetches drives
	// two concurrent engines through one store. The sequential tests
	// read the counters in the same goroutine that wrote them (no lock
	// needed for the read); the stampede test reads them after
	// wg.Wait(), which synchronizes-with the goroutines' locked
	// increments. getErr/setErr are set at construction only.
	mu     sync.Mutex
	gets   int
	sets   int
	getErr error
	setErr error
}

func (s *countingStore) Get(ctx context.Context, key string) (json.RawMessage, bool, error) {
	s.mu.Lock()
	s.gets++
	s.mu.Unlock()
	if s.getErr != nil {
		return nil, false, s.getErr
	}
	return s.inner.Get(ctx, key)
}

func (s *countingStore) Set(ctx context.Context, key string, value any, ttl time.Duration) error {
	s.mu.Lock()
	s.sets++
	s.mu.Unlock()
	if s.setErr != nil {
		return s.setErr
	}
	return s.inner.Set(ctx, key, value, ttl)
}

func (s *countingStore) Delete(ctx context.Context, key string) error {
	return s.inner.Delete(ctx, key)
}

func (s *countingStore) Clear(ctx context.Context) error {
	return s.inner.Clear(ctx)
}

func (s *countingStore) Mode() cache.Mode { return s.inner.Mode() }

// resolveRaw resolves a single-item config with the given options and
// returns the value of item "K" (a fresh temp source file per call).
func resolveRaw(t *testing.T, raw string, opts ...Option) (string, error) {
	t.Helper()
	return resolveRawSource(t, raw, filepath.Join(t.TempDir(), ".env.schema"), opts...)
}

// resolveRawSource is resolveRaw with an explicit item source file:
// the auto cache key folds the item's source in (E9S2 bug review 1,
// bug 1), so tests that resolve the same value repeatedly (hit/miss),
// compare keys across items, or share a stampede lock must control
// the source explicitly.
func resolveRawSource(t *testing.T, raw, source string, opts ...Option) (string, error) {
	t.Helper()
	cfg := &load.Config{Items: map[string]*load.Item{
		"K": {Key: "K", RawValue: raw, Source: source},
	}}
	eng := NewEngine(opts...)
	res, err := eng.Resolve(cfg)
	if err != nil {
		return "", err
	}
	return res["K"], nil
}

// TestCacheResolverNotConfigured: without WithCache the registry is
// unchanged — cache() is an unknown resolver, not a silent passthrough.
func TestCacheResolverNotConfigured(t *testing.T) {
	t.Parallel()
	_, err := resolveRaw(t, `cache($(echo one))`)
	if err == nil || !strings.Contains(err.Error(), "not registered") {
		t.Fatalf("err = %v, want the resolver-not-registered error", err)
	}
}

// TestCacheHitMissAndTTLExpiry is the core acceptance flow: miss
// fetches + stores, hit returns the stored value without a fetch, TTL
// expiry re-fetches.
func TestCacheHitMissAndTTLExpiry(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	inner := newTestDiskStore(t, dir, func() time.Time { return now })
	store := &countingStore{inner: inner}
	opts := []Option{WithCache(CacheOptions{Store: store, LockDir: filepath.Join(dir, "locks")})}
	source := filepath.Join(t.TempDir(), ".env.schema")

	// Miss: fetch + store.
	v, err := resolveRawSource(t, `cache($(echo one),ttl=1h)`, source, opts...)
	if err != nil {
		t.Fatalf("first resolve: %v", err)
	}
	if v != "one" {
		t.Fatalf("value = %q, want %q", v, "one")
	}
	if store.sets != 1 {
		t.Errorf("sets after miss = %d, want 1", store.sets)
	}

	// Hit: no new fetch (no Set), the stored value comes back.
	v, err = resolveRawSource(t, `cache($(echo one),ttl=1h)`, source, opts...)
	if err != nil {
		t.Fatalf("second resolve: %v", err)
	}
	if v != "one" || store.sets != 1 {
		t.Errorf("hit: value %q, sets %d; want %q, 1", v, store.sets, "one")
	}

	// TTL expiry: the entry is gone (lazy delete) and the value is
	// re-fetched.
	now = now.Add(2 * time.Hour)
	v, err = resolveRawSource(t, `cache($(echo one),ttl=1h)`, source, opts...)
	if err != nil {
		t.Fatalf("resolve after expiry: %v", err)
	}
	if v != "one" || store.sets != 2 {
		t.Errorf("after expiry: value %q, sets %d; want %q, 2", v, store.sets, "one")
	}
}

// TestCacheDefaultTTLIsForever: without ttl= the entry lives ~100
// years (cache.ForeverTTL); 50 years later it is still a hit.
func TestCacheDefaultTTLIsForever(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	inner := newTestDiskStore(t, dir, func() time.Time { return now })
	store := &countingStore{inner: inner}
	opts := []Option{WithCache(CacheOptions{Store: store, LockDir: filepath.Join(dir, "locks")})}
	source := filepath.Join(t.TempDir(), ".env.schema")

	if _, err := resolveRawSource(t, `cache($(echo one))`, source, opts...); err != nil {
		t.Fatalf("first resolve: %v", err)
	}
	now = now.Add(50 * 365 * 24 * time.Hour)
	if _, err := resolveRawSource(t, `cache($(echo one))`, source, opts...); err != nil {
		t.Fatalf("resolve 50 years later: %v", err)
	}
	if store.sets != 1 {
		t.Errorf("sets = %d, want 1 (default TTL is forever)", store.sets)
	}
}

// TestCacheAutoInvalidationOnExpressionChange: editing the wrapped
// expression changes the derived cache key, so the new expression
// fetches (the old entry is bypassed); unchanged expressions keep
// hitting; the ttl=/key= options themselves do NOT change the key.
func TestCacheAutoInvalidationOnExpressionChange(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	inner := newTestDiskStore(t, dir, func() time.Time { return now })
	store := &countingStore{inner: inner}
	opts := []Option{WithCache(CacheOptions{Store: store, LockDir: filepath.Join(dir, "locks")})}
	source := filepath.Join(t.TempDir(), ".env.schema")

	// Expression A: fetch.
	if v, err := resolveRawSource(t, `cache($(echo one))`, source, opts...); err != nil || v != "one" {
		t.Fatalf("A: %q %v", v, err)
	}
	// Same expression: hit.
	if _, err := resolveRawSource(t, `cache($(echo one))`, source, opts...); err != nil || store.sets != 1 {
		t.Fatalf("A repeat: sets %d %v", store.sets, err)
	}
	// Changed expression (different command): new key, fresh fetch.
	if v, err := resolveRawSource(t, `cache($(echo two))`, source, opts...); err != nil || v != "two" || store.sets != 2 {
		t.Fatalf("changed expression: %q sets %d %v", v, store.sets, err)
	}
	// Changed ttl only: NOT an expression change — same key, hit.
	if v, err := resolveRawSource(t, `cache($(echo one),ttl=2h)`, source, opts...); err != nil || v != "one" || store.sets != 2 {
		t.Fatalf("ttl-only change: %q sets %d %v", v, store.sets, err)
	}
}

// TestCacheExplicitKeyBypassesAutoInvalidation is the acceptance test
// for key=: the entry is pinned to the explicit key, so a changed
// expression keeps serving the cached value (no auto-invalidation).
func TestCacheExplicitKeyBypassesAutoInvalidation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	inner := newTestDiskStore(t, dir, func() time.Time { return now })
	store := &countingStore{inner: inner}
	opts := []Option{WithCache(CacheOptions{Store: store, LockDir: filepath.Join(dir, "locks")})}

	// First expression fills the pinned key.
	if v, err := resolveRaw(t, `cache($(echo one),key=PINNED)`, opts...); err != nil || v != "one" {
		t.Fatalf("fill: %q %v", v, err)
	}
	// A DIFFERENT expression under the same explicit key: the pinned
	// entry wins — auto-invalidation is bypassed by design.
	if v, err := resolveRaw(t, `cache($(echo two),key=PINNED)`, opts...); err != nil || v != "one" || store.sets != 1 {
		t.Fatalf("pinned key after expression change: %q sets %d %v", v, store.sets, err)
	}
	// The auto key of the changed expression is untouched (miss → its
	// own fetch).
	if v, err := resolveRaw(t, `cache($(echo two))`, opts...); err != nil || v != "two" || store.sets != 2 {
		t.Fatalf("auto key of changed expression: %q sets %d %v", v, store.sets, err)
	}
}

// TestCacheOTPError is the acceptance test for the generateOtp guard:
// cache(generateOtp(...)) fails — at the root, nested inside another
// expression, and case-insensitively — before the store is touched
// (the guard fires even while generateOtp itself is not registered).
func TestCacheOTPError(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := &countingStore{inner: newTestDiskStore(t, dir, time.Now)}
	opts := []Option{WithCache(CacheOptions{Store: store, LockDir: filepath.Join(dir, "locks")})}

	for _, tc := range []struct{ name, raw string }{
		{"root", `cache(generateOtp("BASE32SECRET"))`},
		{"nested in concat", `cache(concat(prefix-,generateOtp(SECRET)))`},
		{"case-insensitive", `cache(generateotp(SECRET))`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := resolveRaw(t, tc.raw, opts...)
			if !errors.Is(err, ErrCacheOTP) {
				t.Fatalf("err = %v, want ErrCacheOTP", err)
			}
		})
	}
	if store.gets != 0 || store.sets != 0 {
		t.Errorf("store touched by rejected expressions: gets %d sets %d", store.gets, store.sets)
	}
}

// TestCacheArgValidation covers the argument grammar of cache().
func TestCacheArgValidation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := &countingStore{inner: newTestDiskStore(t, dir, time.Now)}
	opts := []Option{WithCache(CacheOptions{Store: store, LockDir: filepath.Join(dir, "locks")})}

	for _, tc := range []struct {
		name    string
		raw     string
		wantErr string
	}{
		{"no argument", `cache()`, "requires the expression"},
		{"two positional expressions", `cache($(echo a),$(echo b))`, "at most one"},
		{"unknown option", `cache($(echo a),foo=1)`, `unknown option "foo"`},
		{"duplicate ttl", `cache($(echo a),ttl=1h,ttl=2h)`, "duplicate ttl="},
		{"duplicate key", `cache($(echo a),key=x,key=y)`, "duplicate key="},
		{"zero ttl", `cache($(echo a),ttl=0)`, cache.ErrZeroTTL.Error()},
		{"malformed ttl", `cache($(echo a),ttl=soon)`, "invalid TTL"},
		{"non-literal ttl", `cache($(echo a),ttl=$SOMEVAR)`, "literal duration"},
		{"empty key", `cache($(echo a),key=)`, "must not be empty"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := resolveRaw(t, tc.raw, opts...)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
	// Named options may precede the positional expression.
	if v, err := resolveRaw(t, `cache(ttl=1h,$(echo a))`, opts...); err != nil || v != "a" {
		t.Fatalf("named-first: %q %v", v, err)
	}
}

// TestCacheQuotedTTLParses is the regression test for E9S2 bug review
// 1 (bug 5): the ttl= literal is unquoted like the key= literal, so
// ttl="1h" parses exactly like ttl=1h (before the fix it failed with
// the confusing `invalid TTL "\"1h\""` error while key="PINNED"
// worked).
func TestCacheQuotedTTLParses(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	store := &countingStore{inner: newTestDiskStore(t, dir, func() time.Time { return now })}
	opts := []Option{WithCache(CacheOptions{Store: store, LockDir: filepath.Join(dir, "locks")})}

	// Miss: the quoted TTL parses and the entry is stored.
	if v, err := resolveRaw(t, `cache($(echo one),ttl="1h")`, opts...); err != nil || v != "one" {
		t.Fatalf("quoted ttl: %q %v", v, err)
	}
	if store.sets != 1 {
		t.Fatalf("sets = %d, want 1", store.sets)
	}
	// The TTL is real (not the forever default): after 2h the entry is
	// gone and the value is re-fetched.
	now = now.Add(2 * time.Hour)
	if v, err := resolveRaw(t, `cache($(echo one),ttl="1h")`, opts...); err != nil || v != "one" || store.sets != 2 {
		t.Fatalf("after expiry: %q sets %d %v", v, store.sets, err)
	}
}

// TestCacheSkipCache is the acceptance test for --skip-cache: the
// store is bypassed entirely (no reads, no writes) and the value is
// resolved every time.
func TestCacheSkipCache(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	inner := newTestDiskStore(t, dir, time.Now)
	store := &countingStore{inner: inner}
	opts := []Option{WithCache(CacheOptions{Store: store, SkipCache: true, LockDir: filepath.Join(dir, "locks")})}

	for range 2 {
		if v, err := resolveRaw(t, `cache($(echo one),ttl=1h)`, opts...); err != nil || v != "one" {
			t.Fatalf("resolve: %q %v", v, err)
		}
	}
	if store.gets != 0 || store.sets != 0 {
		t.Errorf("skip-cache touched the store: gets %d sets %d", store.gets, store.sets)
	}
}

// TestCacheLockFailOpen: when the stampede lock cannot be taken within
// the timeout, the resolution fails open — it proceeds (and fetches)
// instead of hanging.
func TestCacheLockFailOpen(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	lockRoot := filepath.Join(dir, "locks")
	store := &countingStore{inner: newTestDiskStore(t, dir, time.Now)}
	opts := []Option{WithCache(CacheOptions{Store: store, LockDir: lockRoot, LockTimeout: 100 * time.Millisecond})}

	// Hold the stampede lock of the very key the resolution derives
	// (same pid → the owner reads as alive to the waiter). The item
	// source must match the resolution's source: the auto key folds it
	// in (bug review 1, bug 1).
	raw := `cache($(echo one),ttl=1h)`
	ex, err := envspec.ParseValueExpr(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	source := filepath.Join(t.TempDir(), ".env.schema")
	ckey := cacheKeyFor(&load.Item{Key: "K", Source: source}, ex.Args[0], "", false)
	holder, err := lockdir.Acquire(t.Context(), lockdir.Options{Dir: lockRoot, Name: ckey, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("hold stampede lock: %v", err)
	}
	defer func() { _ = holder.Release() }()

	start := time.Now()
	v, err := resolveRawSource(t, raw, source, opts...)
	if err != nil || v != "one" {
		t.Fatalf("fail-open resolve: %q %v", v, err)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Errorf("fail-open resolve took %v — it did not fail open", elapsed)
	}
	if store.sets != 1 {
		t.Errorf("sets = %d, want 1 (the fetch happened without the lock)", store.sets)
	}
}

// TestCacheLockStaleReclaim: a stale stampede lock (foreign host,
// heartbeat long gone) is reclaimed and the resolution proceeds.
func TestCacheLockStaleReclaim(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	lockRoot := filepath.Join(dir, "locks")
	store := &countingStore{inner: newTestDiskStore(t, dir, time.Now)}
	opts := []Option{WithCache(CacheOptions{Store: store, LockDir: lockRoot, LockTimeout: 5 * time.Second})}

	raw := `cache($(echo one),ttl=1h)`
	ex, err := envspec.ParseValueExpr(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	source := filepath.Join(t.TempDir(), ".env.schema")
	ckey := cacheKeyFor(&load.Item{Key: "K", Source: source}, ex.Args[0], "", false)

	// Seed a stale lock: acquire it, then rewrite its owner document
	// to a foreign host with a heartbeat from two hours ago (the
	// holder is "dead"; deliberately not released).
	holder, err := lockdir.Acquire(t.Context(), lockdir.Options{Dir: lockRoot, Name: ckey, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("seed stampede lock: %v", err)
	}
	_ = holder
	entries, err := os.ReadDir(lockRoot)
	if err != nil || len(entries) != 1 {
		t.Fatalf("lock root entries: %d %v", len(entries), err)
	}
	lockPath := filepath.Join(lockRoot, entries[0].Name())
	old := time.Now().Add(-2 * time.Hour).UTC().Format(time.RFC3339Nano)
	ownerDoc := fmt.Sprintf(`{"version":1,"pid":424242,"host":"foreign-host","token":"stale","created_at":%q,"heartbeat":%q}`, old, old)
	if err := os.WriteFile(filepath.Join(lockPath, "owner.json"), []byte(ownerDoc), 0o600); err != nil {
		t.Fatalf("write stale owner: %v", err)
	}

	v, err := resolveRawSource(t, raw, source, opts...)
	if err != nil || v != "one" {
		t.Fatalf("resolve over a stale lock: %q %v", v, err)
	}
	if store.sets != 1 {
		t.Errorf("sets = %d, want 1", store.sets)
	}
}

// TestCacheStampedeSerializesFetches: two engines sharing the disk
// store and the lock root resolve the same cache() value
// concurrently; the stampede lock + double-check make exactly ONE
// fetch happen (the loser waits and finds the winner's entry).
func TestCacheStampedeSerializesFetches(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := &countingStore{inner: newTestDiskStore(t, dir, time.Now)}
	mkOpts := func() []Option {
		return []Option{WithCache(CacheOptions{Store: store, LockDir: filepath.Join(dir, "locks")})}
	}
	const raw = `cache($(echo one),ttl=1h)`
	// Both processes resolve the SAME project (one shared source file):
	// the auto key folds the source in (bug review 1, bug 1), so a
	// shared source derives the shared stampede lock the test needs.
	source := filepath.Join(t.TempDir(), ".env.schema")

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for range 2 {
		wg.Go(func() {
			cfg := &load.Config{Items: map[string]*load.Item{
				"K": {Key: "K", RawValue: raw, Source: source},
			}}
			res, err := NewEngine(mkOpts()...).Resolve(cfg)
			if err == nil && res["K"] != "one" {
				err = fmt.Errorf("value = %q, want %q", res["K"], "one")
			}
			if err != nil {
				errs <- err
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent resolve: %v", err)
	}
	if store.sets != 1 {
		t.Errorf("sets = %d, want exactly 1 (the second process must wait, not re-fetch)", store.sets)
	}
}

// TestCacheMemoryStoreTakesNoStampedeLock: memory/disabled stores are
// in-process; the engine resolves sequentially, so no lock directory
// is created for them.
func TestCacheMemoryStoreTakesNoStampedeLock(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	mem, err := cache.Open(cache.Options{Mode: cache.ModeMemory})
	if err != nil {
		t.Fatalf("open memory store: %v", err)
	}
	lockRoot := filepath.Join(dir, "locks")
	opts := []Option{WithCache(CacheOptions{Store: mem, LockDir: lockRoot})}
	if v, err := resolveRaw(t, `cache($(echo one))`, opts...); err != nil || v != "one" {
		t.Fatalf("resolve: %q %v", v, err)
	}
	if _, err := os.Stat(lockRoot); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("memory-mode store created the lock root: %v", err)
	}
}

// TestCacheLazyStoreOpen: the store opens on the first cache()
// resolution — a malformed cache key fails only cache() resolutions,
// and configs without cache() are unaffected.
func TestCacheLazyStoreOpen(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env := map[string]string{cache.KeyEnvVar: testCacheKey}
	getenv := func(name string) string { return env[name] }
	opts := []Option{WithCache(CacheOptions{Dir: dir, Getenv: getenv, LockDir: filepath.Join(dir, "locks")})}

	// A config without cache() never opens the store: even a broken
	// key does not disturb it.
	env[cache.KeyEnvVar] = "not-a-key"
	if v, err := resolveRaw(t, `plain value`, opts...); err != nil || v != "plain value" {
		t.Fatalf("non-cache resolve with broken key: %q %v", v, err)
	}
	if _, err := resolveRaw(t, `cache($(echo one))`, opts...); err == nil {
		t.Fatal("cache() with a malformed cache key succeeded, want a loud failure")
	}

	// A valid key opens the disk store lazily: the entry lands in dir.
	env[cache.KeyEnvVar] = testCacheKey
	if v, err := resolveRaw(t, `cache($(echo one))`, opts...); err != nil || v != "one" {
		t.Fatalf("lazy-open resolve: %q %v", v, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read cache dir: %v", err)
	}
	var cacheFiles int
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") {
			cacheFiles++
		}
	}
	if cacheFiles != 1 {
		t.Errorf("cache files in %s = %d, want 1", dir, cacheFiles)
	}
}

// TestCacheStoreWriteErrorPropagates: a failed store write fails the
// resolution loudly (a requested cache must not silently miss).
func TestCacheStoreWriteErrorPropagates(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := &countingStore{inner: newTestDiskStore(t, dir, time.Now), setErr: errors.New("disk full")}
	opts := []Option{WithCache(CacheOptions{Store: store, LockDir: filepath.Join(dir, "locks")})}
	_, err := resolveRaw(t, `cache($(echo one))`, opts...)
	if err == nil || !strings.Contains(err.Error(), "store value") {
		t.Fatalf("err = %v, want the store-write error", err)
	}
}

// TestCacheStoreReadErrorIsMiss: a failing store read degrades to a
// miss (fail open) — the value still resolves via the fetch.
func TestCacheStoreReadErrorIsMiss(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := &countingStore{inner: newTestDiskStore(t, dir, time.Now), getErr: errors.New("unreadable")}
	opts := []Option{WithCache(CacheOptions{Store: store, LockDir: filepath.Join(dir, "locks")})}
	if v, err := resolveRaw(t, `cache($(echo one))`, opts...); err != nil || v != "one" {
		t.Fatalf("read-error resolve: %q %v", v, err)
	}
}

// TestCacheKeyFor checks the key derivation: explicit vs auto
// namespaces, expression fingerprinting, item namespacing.
func TestCacheKeyFor(t *testing.T) {
	t.Parallel()
	item := &load.Item{Key: "DB_URL"}
	exA, err := envspec.ParseValueExpr(`$(echo one)`)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	exB, err := envspec.ParseValueExpr(`$(echo two)`)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	explicit := cacheKeyFor(item, exA, "PINNED", true)
	if explicit != keyPrefix+"PINNED" {
		t.Errorf("explicit key = %q, want %q", explicit, keyPrefix+"PINNED")
	}
	autoA := cacheKeyFor(item, exA, "", false)
	autoB := cacheKeyFor(item, exB, "", false)
	autoOtherItem := cacheKeyFor(&load.Item{Key: "OTHER"}, exA, "", false)
	if !strings.HasPrefix(autoA, autoKeyPrefix+"DB_URL:") {
		t.Errorf("auto key = %q, want the item-prefixed auto namespace", autoA)
	}
	if autoA == autoB {
		t.Error("changed expression did not change the auto key")
	}
	if autoA == autoOtherItem {
		t.Error("changed item did not change the auto key")
	}
	if autoA == explicit || explicit == autoB {
		t.Error("explicit and auto keys collide")
	}
	// Same expression → same key (stability).
	if cacheKeyFor(item, exA, "", false) != autoA {
		t.Error("same expression mapped to different keys")
	}
}

// TestCacheAutoKeyIsProjectScoped is the regression test for E9S2 bug
// review 1 (bug 1): the auto-invalidation key folds in the item's
// SOURCE FILE, so two projects of the same user (shared
// GOLOCK_CACHE_KEY store) that use the same item key and an identical
// wrapped expression derive DIFFERENT store keys — a
// context-dependent expression ($(git rev-parse HEAD), $(pwd),
// $(date ...)) can no longer receive the first project's cached
// value.
func TestCacheAutoKeyIsProjectScoped(t *testing.T) {
	t.Parallel()
	ex, err := envspec.ParseValueExpr(`$(git rev-parse HEAD)`)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	itemA := &load.Item{Key: "COMMIT", Source: filepath.Join("/proj/a", ".env.schema")}
	itemB := &load.Item{Key: "COMMIT", Source: filepath.Join("/proj/b", ".env.schema")}
	keyA := cacheKeyFor(itemA, ex, "", false)
	keyB := cacheKeyFor(itemB, ex, "", false)
	if keyA == keyB {
		t.Errorf("auto keys of two projects collide: %q", keyA)
	}
	if cacheKeyFor(itemA, ex, "", false) != keyA {
		t.Error("same item + source + expression is not stable")
	}
	other := &load.Item{Key: "OTHER", Source: itemA.Source}
	if cacheKeyFor(other, ex, "", false) == keyA {
		t.Error("a changed item key did not change the auto key")
	}
}

// TestCacheAutoKeyDefaultFlowIsCwdScoped is the regression test for E9S2
// bug review round 2 (bug 1, fix incomplete): the load path keeps the
// item source AS GIVEN and every CLI command defaults the data path to
// ".", so in the default flow (golock run/freeze with no path arg) every
// project's item Source is the same relative ".env.schema". The
// fingerprint must fold in the ABSOLUTE source (resolved against the
// cwd = the project directory) — with the raw relative spelling the two
// projects still collide on one store key.
//
// Deliberately NOT t.Parallel: the test changes the process working
// directory and os.Chdir is process-global; the test runner runs
// non-parallel tests exclusively, so no other test observes the
// changed cwd.
func TestCacheAutoKeyDefaultFlowIsCwdScoped(t *testing.T) {
	ex, err := envspec.ParseValueExpr(`$(git rev-parse HEAD)`)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	// The default flow's item: the source path as given ("." joined
	// with the base file name), identical in every project.
	item := &load.Item{Key: "COMMIT", Source: ".env.schema"}
	absItem := &load.Item{Key: "COMMIT", Source: filepath.Join("/proj", "a", ".env.schema")}
	origDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(origDir) })
	projA, projB := t.TempDir(), t.TempDir()

	if err := os.Chdir(projA); err != nil {
		t.Fatalf("chdir projA: %v", err)
	}
	keyA := cacheKeyFor(item, ex, "", false)
	absKeyA := cacheKeyFor(absItem, ex, "", false)

	if err := os.Chdir(projB); err != nil {
		t.Fatalf("chdir projB: %v", err)
	}
	keyB := cacheKeyFor(item, ex, "", false)
	if keyA == keyB {
		t.Errorf("default-flow auto keys collide across projects: %q (the raw relative source is not cwd-scoped)", keyA)
	}
	// Stability within one cwd.
	if again := cacheKeyFor(item, ex, "", false); again != keyB {
		t.Errorf("same cwd derived different keys: %q vs %q", again, keyB)
	}
	// An already-absolute source is cwd-independent: existing correct
	// entries survive the change.
	if absKeyB := cacheKeyFor(absItem, ex, "", false); absKeyB != absKeyA {
		t.Errorf("absolute-source key changed with the cwd: %q vs %q", absKeyA, absKeyB)
	}
}

// TestCacheNoCrossProjectValueCollision is the behavioral form of bug
// 1: a context-dependent expression — $(cat <marker>) stands in for
// $(git rev-parse HEAD) / $(pwd), whose value depends on the project —
// in two projects that share the store, the item key and the
// expression text. Before the fix both projects derived the same
// store key and the second project silently received the first
// project's cached value.
func TestCacheNoCrossProjectValueCollision(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := &countingStore{inner: newTestDiskStore(t, dir, time.Now)}
	opts := []Option{WithCache(CacheOptions{Store: store, LockDir: filepath.Join(dir, "locks")})}
	marker := filepath.Join(dir, "marker")
	writeMarker := func(v string) {
		if err := os.WriteFile(marker, []byte(v), 0o600); err != nil {
			t.Fatalf("write marker: %v", err)
		}
	}
	writeMarker("value-of-project-A")
	vA, err := resolveRawSource(t, `cache($(cat `+marker+`))`, filepath.Join(dir, "projA", ".env.schema"), opts...)
	if err != nil || vA != "value-of-project-A" {
		t.Fatalf("project A: %q %v", vA, err)
	}
	// The second project: a different source file, the same item key
	// and the same expression text — but its context yields a different
	// value, which must NOT be served from project A's entry.
	writeMarker("value-of-project-B")
	vB, err := resolveRawSource(t, `cache($(cat `+marker+`))`, filepath.Join(dir, "projB", ".env.schema"), opts...)
	if err != nil || vB != "value-of-project-B" {
		t.Fatalf("project B: %q %v (want its own value, not project A's cached one)", vB, err)
	}
	if store.sets != 2 {
		t.Errorf("sets = %d, want 2 (the projects must not share one cache entry)", store.sets)
	}
}

// TestCanonExprNoCollisions checks that structurally different
// expressions get different canonical forms (the fingerprint input).
func TestCanonExprNoCollisions(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ a, b string }{
		{`f(a,b)`, `f(a\,b)`},
		{`f("a")`, `f(a)`},
		{`${X:-y}`, `${X:-z}`},
		{`{k=v}`, `{k=w}`},
		{`[a,b]`, `[a,c]`},
		{`$(echo a)`, `$(echo b)`},
		{`$X`, `$(echo a)`},
		{`concat(a,b)`, `a,b`},
	} {
		exA, err := envspec.ParseValueExpr(tc.a)
		if err != nil {
			t.Fatalf("parse %q: %v", tc.a, err)
		}
		exB, err := envspec.ParseValueExpr(tc.b)
		if err != nil {
			t.Fatalf("parse %q: %v", tc.b, err)
		}
		if canonExpr(exA) == canonExpr(exB) {
			t.Errorf("canonical forms collide: %q vs %q", tc.a, tc.b)
		}
	}
}

// TestContainsOtpCall covers the AST-level generateOtp detection.
func TestContainsOtpCall(t *testing.T) {
	t.Parallel()
	yes := []string{
		`generateOtp(S)`,
		`generateOTP(S)`,
		`concat(a,generateOtp(S))`,
		`{k=generateOtp(S)}`,
		`[generateOtp(S)]`,
		`golock(generateOtp(S))`,
	}
	// A fallback default is Expand-parsed (literal text, never a
	// call), so generateOtp(...) inside ${X:-...} is just text — the
	// guard fires on real call expressions only.
	for _, raw := range yes {
		ex, err := envspec.ParseValueExpr(raw)
		if err != nil {
			t.Fatalf("parse %q: %v", raw, err)
		}
		if !containsOtpCall(ex) {
			t.Errorf("containsOtpCall(%q) = false, want true", raw)
		}
	}
	no := []string{`literal`, `$(echo generateOtp)`, `$GENERATEOTP`, `concat(a,b)`, `f(g(S))`}
	for _, raw := range no {
		ex, err := envspec.ParseValueExpr(raw)
		if err != nil {
			t.Fatalf("parse %q: %v", raw, err)
		}
		if containsOtpCall(ex) {
			t.Errorf("containsOtpCall(%q) = true, want false", raw)
		}
	}
}
