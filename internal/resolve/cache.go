// cache() value resolver (WP E9S2): caches the value of a wrapped
// resolver expression in the E9S1 cache store.
//
// Value syntax (functional analysis §4.5, clean-room per ADR 0002):
//
//		cache(<expression>, ttl=D, key=S)
//
//	  - the first (positional) argument is the expression to cache —
//	    the "resolver to cache" (an exec command, a golock() call, a
//	    ref, any supported expression);
//	  - ttl=D sets the entry TTL (cache.ParseTTL: ms/s/m/h/d/w, bare
//	    number = ms, "forever"); the default is forever;
//	  - key=S pins an explicit cache key (see auto-invalidation below).
//
// Resolution (per cache key):
//
//  1. store hit → return the cached value (no fetch, no lock);
//  2. miss → take the per-value stampede lock (lockdir): a second
//     concurrent process WAITS for the first one's value instead of
//     re-fetching (and re-prompting); on lock timeout the resolve
//     fails open and proceeds without the lock;
//  3. under the lock, re-check the store (the waiter's first process
//     may have filled the entry meanwhile);
//  4. still a miss → evaluate the wrapped expression, store the value
//     with its TTL, return it.
//
// Store errors: a failed READ degrades to a miss (fail open — the
// fetch refills); a failed WRITE fails the resolution loudly (a value
// the user asked to cache must not silently go uncached).
//
// # Auto-invalidation (decision, docs/tasks/E9S2.log.md)
//
// Without key=, the cache key is derived from the item and the wrapped
// expression: item key + a SHA-256 fingerprint over the item's SOURCE
// FILE and the expression's canonical AST serialization. The source
// scopes the key to the project (E9S2 bug review 1, bug 1): the store
// is shared per user (GOLOCK_CACHE_KEY), and a context-dependent
// expression ($(git rev-parse HEAD), $(pwd), $(date ...)) derives a
// different value per project — without the source in the key, two
// projects with the same item key and an identical wrapped expression
// would collide on one store key and the second project would silently
// receive the first project's value. The source is folded in as an
// ABSOLUTE path (bug review round 2): the load path keeps it as given
// and the CLI defaults it to ".", so a raw relative spelling would
// collide across projects in the default flow. Editing the wrapped
// expression (a different command, prompt, ref or argument) changes
// the fingerprint,
// so the new expression reads a different cache key — the old entry is
// bypassed automatically (it expires by TTL in the background). An
// explicit key= BYPASSES auto-invalidation by design: the entry is
// pinned to the given key, so editing the wrapped expression keeps
// serving the cached value until TTL/invalidation (that is the point
// of pinning — e.g. one secret shared by several call sites).
//
// # generateOtp guard (decision, docs/tasks/E9S2.log.md)
//
// cache(generateOtp(...)) is an error: a TOTP value is time-varying by
// construction and must never be cached. Detection is at the AST level
// — any generateOtp call (case-insensitive name) ANYWHERE inside the
// wrapped expression (not only at the root, since an OTP folded into a
// concat is still time-varying) — checked before the store is
// consulted. It fires even while the generateOtp resolver itself is
// not registered yet (E2S4 follow-up).
//
// # Locking (decision, docs/tasks/E9S2.log.md)
//
// The stampede lock is a lockdir directory lock (internal/lockdir:
// atomic mkdir, owner JSON with pid/host/token, liveness check, stale
// reclaim, heartbeat, fail-open on timeout) named after the cache key,
// under <cache dir>/locks. It serializes the miss→fetch→store sequence
// of concurrent processes; the disk store's own read-modify-write is
// serialized separately by the cache package's store lock (E9S1 bug
// review 1, bug 3 — fixed in E9S2). Locking applies to the disk store
// only: memory/disabled stores are in-process and the engine resolves
// sequentially.
//
// The resolver is opt-in: engines built without WithCache do not
// register "cache" (base behavior unchanged). The store is opened
// lazily on the first cache() resolution, so a malformed
// GOLOCK_CACHE_KEY only fails commands that actually use cache().
package resolve

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ripmav/golock/internal/cache"
	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/lockdir"
)

const (
	// CacheResolverName is the registry name of the cache() resolver.
	CacheResolverName = "cache"

	// otpResolverName is the registry name of the TOTP generator whose
	// values must never be cached (E2S4 follow-up resolver; the guard
	// works at the AST level, so it is effective before it lands).
	otpResolverName = "generateOtp"

	// autoKeyPrefix namespaces the derived (auto-invalidating) cache
	// keys; explicit keys use keyPrefix. The split makes the two key
	// kinds collision-free by construction.
	autoKeyPrefix = "resolve:auto:"
	// keyPrefix namespaces explicit key= cache entries.
	keyPrefix = "resolve:key:"

	// autoFingerprintSalt domain-separates the auto-invalidation
	// fingerprint (bump on canonical-form changes; v2 folds the item's
	// source file into the fingerprint input — E9S2 bug review 1,
	// bug 1 — so v1 entries are bypassed, not migrated; round 2 folds
	// it in as an ABSOLUTE path, bypassing relative-spelling entries
	// without a further bump).
	autoFingerprintSalt = "golock-cache-auto-v2"
)

// ErrCacheOTP reports a cache() expression that wraps (or nests) a
// generateOtp() call: one-time passwords are time-varying by
// construction and must never be cached (§4.5).
var ErrCacheOTP = errors.New("generateOtp() values must not be cached")

// CacheOptions configures the cache() resolver (WithCache).
type CacheOptions struct {
	// Store is an opened cache store; when nil, the engine opens one
	// from the environment (Getenv, Dir) lazily on the first cache()
	// resolution.
	Store cache.Store
	// SkipCache forces the disabled store (--skip-cache): cache()
	// resolves every time, no store reads or writes.
	SkipCache bool
	// Dir overrides the cache directory (tests); empty selects
	// cache.Dir(getenv).
	Dir string
	// Getenv reads the environment (GOLOCK_CACHE_KEY,
	// XDG_CONFIG_HOME); nil selects os.Getenv.
	Getenv func(string) string
	// LockDir overrides the stampede-lock root directory; empty
	// selects <Dir>/locks (the cache package's store locks live there
	// too, under distinct names).
	LockDir string
	// LockTimeout caps the wait for the stampede lock; values <= 0
	// select lockdir.DefaultTimeout. On timeout the resolution fails
	// open: it proceeds without the lock rather than hanging.
	LockTimeout time.Duration
}

// WithCache enables the cache() resolver (E9S2): the engine registers
// CacheResolverName and consults the cache store for cache() values.
// Without this option the base registry is unchanged.
func WithCache(o CacheOptions) Option {
	return func(e *Engine) {
		cfg := &cacheConfig{o: o}
		// --skip-cache forces the disabled store regardless of an
		// injected store (the E9S1 Options.SkipCache semantics).
		if !o.SkipCache {
			cfg.store = o.Store
		}
		e.cacheCfg = cfg
		e.registry[CacheResolverName] = cacheResolver
	}
}

// cacheConfig is the cache() resolver configuration carried by the
// Engine. The store opens lazily (one Engine serves sequential
// resolves, so no locking is needed); the zero CacheOptions is valid
// (environment-driven store).
type cacheConfig struct {
	o     CacheOptions
	store cache.Store
}

// get returns the cache store, opening it from the environment on
// first use.
func (c *cacheConfig) get() (cache.Store, error) {
	if c.store != nil {
		return c.store, nil
	}
	s, err := cache.Open(cache.Options{
		SkipCache: c.o.SkipCache,
		Dir:       c.o.Dir,
		Getenv:    c.o.Getenv,
	})
	if err != nil {
		return nil, fmt.Errorf("resolve: cache(): %w", err)
	}
	c.store = s
	return s, nil
}

// lockRoot returns the stampede-lock root directory.
func (c *cacheConfig) lockRoot() (string, error) {
	if c.o.LockDir != "" {
		return c.o.LockDir, nil
	}
	dir := c.o.Dir
	if dir == "" {
		getenv := c.o.Getenv
		if getenv == nil {
			getenv = os.Getenv
		}
		var err error
		if dir, err = cache.Dir(getenv); err != nil {
			return "", fmt.Errorf("resolve: cache(): %w", err)
		}
	}
	return filepath.Join(dir, "locks"), nil
}

// cacheArgs holds the parsed cache() arguments.
type cacheArgs struct {
	wrapped    envspec.Expr
	hasWrapped bool
	ttl        time.Duration
	key        string
	hasKey     bool
}

// parseCacheArgs parses cache() arguments: one positional expression
// to cache plus the named options ttl= and key= (named arguments
// arrive as single-entry objects, the E1S6 representation — a
// single-entry positional object is indistinguishable from a named
// argument, a documented envspec limitation).
func parseCacheArgs(ex envspec.Expr) (cacheArgs, error) {
	ca := cacheArgs{ttl: cache.ForeverTTL}
	seenTTL, seenKey := false, false
	for _, arg := range ex.Args {
		if arg.Kind == envspec.ExprObject && len(arg.Entries) == 1 {
			entry := arg.Entries[0]
			switch entry.Key {
			case "ttl":
				if seenTTL {
					return ca, errors.New("resolve: cache(): duplicate ttl= option")
				}
				seenTTL = true
				if entry.Value.Kind != envspec.ExprLiteral {
					return ca, errors.New("resolve: cache(): ttl= requires a literal duration (e.g. ttl=1h, ttl=forever)")
				}
				// The ttl literal is unquoted like the key= literal
				// (E9S2 bug review 1, bug 5): ttl="1h" parses exactly
				// like ttl=1h.
				ttl, err := cache.ParseTTL(unquoteOuter(entry.Value.Text))
				if err != nil {
					return ca, fmt.Errorf("resolve: cache(): %w", err)
				}
				ca.ttl = ttl
			case "key":
				if seenKey {
					return ca, errors.New("resolve: cache(): duplicate key= option")
				}
				seenKey = true
				if entry.Value.Kind != envspec.ExprLiteral {
					return ca, errors.New("resolve: cache(): key= requires a literal string")
				}
				ca.key = unquoteOuter(entry.Value.Text)
				if ca.key == "" {
					return ca, errors.New("resolve: cache(): key= must not be empty")
				}
				ca.hasKey = true
			default:
				return ca, fmt.Errorf("resolve: cache(): unknown option %q (want ttl= or key=)", entry.Key)
			}
			continue
		}
		if ca.hasWrapped {
			return ca, fmt.Errorf("resolve: cache(): takes at most one expression to cache, got a second %q argument", arg.Name)
		}
		ca.wrapped = arg
		ca.hasWrapped = true
	}
	if !ca.hasWrapped {
		return ca, errors.New("resolve: cache() requires the expression to cache as its first argument")
	}
	return ca, nil
}

// cacheResolver resolves one cache() call (see package comment): hit →
// cached value; miss → stampede-locked fetch + store.
func cacheResolver(s *Scope, ex envspec.Expr, depth int) (string, error) {
	cfg := s.eng.cacheCfg
	if cfg == nil {
		return "", fmt.Errorf("resolve: resolver %q is not configured (use WithCache)", CacheResolverName)
	}
	args, err := parseCacheArgs(ex)
	if err != nil {
		return "", err
	}
	if containsOtpCall(args.wrapped) {
		return "", fmt.Errorf("resolve: cache(): %w", ErrCacheOTP)
	}
	store, err := cfg.get()
	if err != nil {
		return "", err
	}
	ctx := context.Background()
	ckey := cacheKeyFor(s.item, args.wrapped, args.key, args.hasKey)

	// 1. Fast path: a live entry short-circuits everything — no lock,
	// no fetch. A failed read degrades to a miss (fail open); a
	// persistently broken store surfaces via the Set below.
	if v, found := cachedString(ctx, store, ckey); found {
		return v, nil
	}

	// 2. Miss: serialize the fetch against concurrent processes
	// sharing this value (stampede prevention). Only the disk store
	// needs it — memory/disabled stores are in-process and the engine
	// resolves sequentially. Fail open on timeout: proceed without
	// the lock rather than hang.
	//
	// Known bounded stall (E9S2 bug review 1, bug 4 — documented, not
	// "fixed"): a NESTED cache() that derives the SAME key
	// (cache(cache(X, key=K), key=K)) re-enters this Acquire while the
	// outer call already holds the lock: the inner Acquire waits the
	// full LockTimeout, then fails open (proceeds without the lock)
	// and resolves the correct value — a bounded stall, never a
	// deadlock and never a wrong value. Per-process re-entrancy
	// tracking is deliberately NOT implemented: the pathological case
	// does not justify the held-name bookkeeping and release-order
	// machinery it would need.
	if store.Mode() == cache.ModeDisk {
		lockRoot, lerr := cfg.lockRoot()
		if lerr != nil {
			return "", lerr
		}
		lock, aerr := lockdir.Acquire(ctx, lockdir.Options{
			Dir:     lockRoot,
			Name:    ckey,
			Timeout: cfg.o.LockTimeout,
		})
		if aerr != nil {
			// Fail open: no lock, no stampede protection for this
			// run — the value still resolves.
			_ = aerr
		} else {
			defer func() { _ = lock.Release() }()
			// 3. Double-check under the lock: the process we waited
			// for may have filled the entry meanwhile.
			if v, found := cachedString(ctx, store, ckey); found {
				return v, nil
			}
		}
	}

	// 4. Fetch, store, return.
	v, err := s.eval(args.wrapped, depth+1)
	if err != nil {
		return "", err
	}
	if err := store.Set(ctx, ckey, v, args.ttl); err != nil {
		return "", fmt.Errorf("resolve: cache(): store value for %q: %w", ckey, err)
	}
	return v, nil
}

// cachedString reads the cached string value of key. The store errors
// (failed lazy cleanup, unreadable file) and corrupt values degrade to
// "not found" — the caller treats that as a miss and refills (fail
// open); persistent store damage then surfaces via the Set.
func cachedString(ctx context.Context, store cache.Store, key string) (string, bool) {
	raw, found, _ := store.Get(ctx, key)
	if !found {
		return "", false
	}
	var out string
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", false
	}
	return out, true
}

// cacheKeyFor computes the store key of a cache() resolution: an
// explicit key= pins the entry (bypassing auto-invalidation), without
// one the key is derived from the item (key + ABSOLUTE source file) plus
// the fingerprint of the wrapped expression (editing the expression — or
// moving the item to another project file — changes the key; the source
// scopes the auto key to the project, E9S2 bug review 1, bug 1; the
// absolute spelling scopes it in the default flow too, bug review round 2).
func cacheKeyFor(item *load.Item, wrapped envspec.Expr, key string, hasKey bool) string {
	if hasKey {
		return keyPrefix + key
	}
	itemKey, itemSource := "", ""
	if item != nil {
		itemKey = item.Key
		itemSource = item.Source
	}
	// Fold in the ABSOLUTE source path (E9S2 bug review round 2, bug 1
	// fix incomplete): the load path keeps the source AS GIVEN, and every
	// CLI command defaults the data path to ".", so in the default flow
	// (golock run/freeze with no path arg) every project's item Source is
	// the same relative ".env.schema" — a raw relative spelling would
	// still collide across projects. Abs resolves against the cwd (the
	// project directory), so projects diverge; already-absolute spellings
	// are unchanged (existing correct entries survive), and relative-
	// spelling entries written before this change are bypassed
	// automatically (the hash input changes — no extra salt bump needed).
	// An empty Source (hand-built items only; load always sets it)
	// degrades to cwd-scoping.
	if itemSource != "" {
		if abs, err := filepath.Abs(itemSource); err == nil {
			itemSource = abs
		}
	}
	// The fingerprint covers the item's source file as well as the
	// expression: the store is shared per user, and a context-dependent
	// expression must not receive another project's cached value.
	sum := sha256.Sum256([]byte(autoFingerprintSalt + "\x00" + itemSource + "\x00" + canonExpr(wrapped)))
	return autoKeyPrefix + itemKey + ":" + hex.EncodeToString(sum[:])[:16]
}

// containsOtpCall reports whether ex contains a generateOtp call
// (case-insensitive name match) anywhere in its tree — the cache
// guard of §4.5 (see package comment).
func containsOtpCall(ex envspec.Expr) bool {
	switch ex.Kind {
	case envspec.ExprCall:
		if strings.EqualFold(ex.Name, otpResolverName) {
			return true
		}
		if slices.ContainsFunc(ex.Args, containsOtpCall) {
			return true
		}
	case envspec.ExprConcat:
		if slices.ContainsFunc(ex.Parts, containsOtpCall) {
			return true
		}
	case envspec.ExprFallback:
		if ex.Ref != nil && containsOtpCall(*ex.Ref) {
			return true
		}
		if ex.Default != nil && containsOtpCall(*ex.Default) {
			return true
		}
	case envspec.ExprObject:
		for _, e := range ex.Entries {
			if containsOtpCall(e.Value) {
				return true
			}
		}
	case envspec.ExprArray:
		if slices.ContainsFunc(ex.Elements, containsOtpCall) {
			return true
		}
	}
	return false
}

// canonExpr serializes ex into a canonical, deterministic string for
// the auto-invalidation fingerprint: structurally complete (every kind
// and field), with %q-quoted text so embedded separators cannot make
// two different expressions collide.
func canonExpr(ex envspec.Expr) string {
	switch ex.Kind {
	case envspec.ExprLiteral:
		return "lit(" + strconv.Quote(ex.Text) + ")"
	case envspec.ExprRef:
		return "ref(" + strconv.Quote(ex.Text) + ")"
	case envspec.ExprExec:
		return "exec(" + strconv.Quote(ex.Text) + ")"
	case envspec.ExprConcat:
		parts := make([]string, len(ex.Parts))
		for i, p := range ex.Parts {
			parts[i] = canonExpr(p)
		}
		return "concat[" + strings.Join(parts, ",") + "]"
	case envspec.ExprFallback:
		refText, defText := "nil", "nil"
		if ex.Ref != nil {
			refText = canonExpr(*ex.Ref)
		}
		if ex.Default != nil {
			defText = canonExpr(*ex.Default)
		}
		return "fallback{" + refText + ":-" + defText + "}"
	case envspec.ExprCall:
		args := make([]string, len(ex.Args))
		for i, a := range ex.Args {
			args[i] = canonExpr(a)
		}
		return ex.Name + "(" + strings.Join(args, ",") + ")"
	case envspec.ExprObject:
		entries := make([]string, len(ex.Entries))
		for i, e := range ex.Entries {
			entries[i] = e.Key + "=" + canonExpr(e.Value)
		}
		return "obj{" + strings.Join(entries, ",") + "}"
	case envspec.ExprArray:
		elems := make([]string, len(ex.Elements))
		for i, el := range ex.Elements {
			elems[i] = canonExpr(el)
		}
		return "arr[" + strings.Join(elems, ",") + "]"
	}
	return "unknown"
}
