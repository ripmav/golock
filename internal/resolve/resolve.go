// Package resolve implements the resolution engine (WP E2S4): raw item
// values of a merged load.Config are parsed into envspec.Expr ASTs and
// resolved to final string values via a resolver registry (ref, concat,
// exec, fallback), in topological order over the reference dependency
// graph with cycle detection. process.env values override resolved
// values as the highest precedence layer; a recursion depth cap guards
// against endless nested expansion.
//
// Import direction: resolve → load → envspec, resolve → platform
// (no cycles); the golock() value resolver (E5S3, lock.go) additionally
// imports internal/encryption (no cycle). The engine ships the base
// resolvers; call expressions dispatch by function name through the same
// open registry — E5S3 plugs the golock() resolver in via WithLock, E9S2
// plugs the cache() resolver in via WithCache, follow-up utilities
// register additively under new names without engine changes. The
// two-phase resolver contributions (E10S1, RegisterContrib/ContribResolver)
// extend the same registry: their process phase runs before the
// dependency graph, their addDep declarations join the topo order.
// Register refuses a name that carries a contribution (E10S2: the
// phases must not desync); HasResolver is the wiring pre-check probe.
//
// GOLOCK_* builtin references (E12S3): a referenced key that is a
// GOLOCK_* builtin name and is defined neither by process.env nor by
// the config resolves through internal/platform (detected once per
// Resolve run); unreferenced builtins do not exist (opt-in, §4.9).
package resolve

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/platform"
)

// DefaultMaxDepth is the default recursion depth cap for nested
// expressions (nested refs/defaults/parts).
const DefaultMaxDepth = 64

const DefaultExecTimeout = 30 * time.Second

// ResolverFunc resolves one expression node to its string value.
//
// depth counts expression recursion (root = 0); resolvers must pass
// depth+1 when evaluating sub-expressions (via Scope.eval) so the
// engine's recursion cap applies uniformly.
type ResolverFunc func(s *Scope, ex envspec.Expr, depth int) (string, error)

// Registry maps resolver names to resolver functions; an open schema
// (WP E2S4 design note) — follow-up utilities register additively under
// new names without engine changes.
type Registry map[string]ResolverFunc

// Engine resolves configs with a resolver registry and options. An
// Engine is safe for repeated Resolve calls; per-resolve state lives on
// Scope, not on the Engine.
type Engine struct {
	registry    Registry
	envLookup   func(string) (string, bool)
	maxDepth    int
	execTimeout time.Duration
	// contribs holds the two-phase resolver contributions (E10S1,
	// RegisterContrib); the process phase runs over them before the
	// dependency graph is built. Empty: base behavior unchanged.
	contribs map[string]ContribResolver
	// lock is the golock() resolver configuration (E5S3, WithLock); nil:
	// the resolver is not registered (base behavior unchanged).
	lock *Lock
	// cacheCfg is the cache() resolver configuration (E9S2, WithCache);
	// nil: the resolver is not registered (base behavior unchanged).
	cacheCfg *cacheConfig
}

// Option customizes an Engine.
type Option func(*Engine)

// WithEnvLookup replaces the process-environment lookup (testing).
// The default is os.LookupEnv.
func WithEnvLookup(f func(string) (string, bool)) Option {
	return func(e *Engine) { e.envLookup = f }
}

// WithMaxDepth sets the recursion depth cap; values <= 0 keep the
// default (DefaultMaxDepth).
func WithMaxDepth(n int) Option {
	return func(e *Engine) {
		if n > 0 {
			e.maxDepth = n
		}
	}
}

// WithExecTimeout sets the timeout for exec resolvers (DefaultExecTimeout
// unless set; 0 or a negative duration disables the timeout).
func WithExecTimeout(d time.Duration) Option {
	return func(e *Engine) { e.execTimeout = d }
}

// WithResolvers adds resolvers to the registry (additive plug-in point
// for follow-up utilities; later names win).
func WithResolvers(r Registry) Option {
	return func(e *Engine) {
		maps.Copy(e.registry, r)
	}
}

// NewEngine returns an Engine with the base resolver registry
// (ref/concat/exec/fallback) and default options.
func NewEngine(opts ...Option) *Engine {
	e := &Engine{
		registry:    baseRegistry(),
		envLookup:   os.LookupEnv,
		maxDepth:    DefaultMaxDepth,
		execTimeout: DefaultExecTimeout,
	}
	for _, opt := range opts {
		opt(e)
	}
	return e
}

// Register adds or replaces a resolver under name (open registry). A
// name that carries a two-phase contribution (E10S1) is refused: the
// contribution's process phase would keep validating its own call shape
// while resolution dispatched to fn — a phase desync (E10S2 wiring
// constraint 1). Replace a contribution through RegisterContrib.
// Construction-time options (WithResolvers, WithLock, WithCache) write
// the registry directly before any contribution exists, so they cannot
// collide.
func (e *Engine) Register(name string, fn ResolverFunc) error {
	if _, ok := e.contribs[name]; ok {
		return fmt.Errorf("resolve: resolver %q has a two-phase contribution; Register would desync its phases (use RegisterContrib)", name)
	}
	e.registry[name] = fn
	return nil
}

// HasResolver reports whether name is registered (base, option or
// contribution resolver). The plugin registry's wiring pre-check uses
// it to refuse a collision before applying anything (abort-on-error).
func (e *Engine) HasResolver(name string) bool {
	_, ok := e.registry[name]
	return ok
}

// Result maps config item keys to their resolved string values.
type Result map[string]string

// Scope carries the per-resolve state (the values resolved so far)
// through the resolver calls.
type Scope struct {
	eng    *Engine
	values Result
	// item is the config item currently being resolved (E5S3: the
	// golock() resolver needs its Source/RawValue for write-back).
	item *load.Item
	// pending collects golock() write-backs (E5S3), keyed by source
	// file path; committed by Resolve only after the whole batch
	// resolved successfully — a cancelled prompt aborts the batch
	// without any partial write-back.
	pending map[string][]pendingEdit
	// info caches the per-run platform detection (E12S3): the env
	// snapshot is fixed during a run, so detection happens once,
	// lazily, on the first GOLOCK_* builtin reference (keeps
	// $-heavy schemas cheap).
	info *platform.Info
}

func (s *Scope) eval(ex envspec.Expr, depth int) (string, error) {
	if depth > s.eng.maxDepth {
		return "", fmt.Errorf("resolve: recursion depth cap (%d) exceeded", s.eng.maxDepth)
	}
	name, ok := kindResolverName[ex.Kind]
	if !ok {
		if ex.Kind == envspec.ExprCall {
			// Call expressions dispatch by function name through the open
			// registry (E5S3: golock()).
			if ex.Name == "" {
				return "", errors.New("resolve: call expression without a name")
			}
			name = ex.Name
		} else {
			return "", fmt.Errorf("resolve: expression kind %d is not supported by the base resolvers (utility resolution is a follow-up)", ex.Kind)
		}
	}
	fn, ok := s.eng.registry[name]
	if !ok {
		return "", fmt.Errorf("resolve: resolver %q is not registered", name)
	}
	return fn(s, ex, depth)
}

// lookup resolves a referenced key: process.env first (highest layer),
// then the resolved config value, then the GOLOCK_* builtins (E12S3:
// computed by internal/platform, detected once per run); unknown keys
// yield *UnknownRefError (fallback resolvers react to it, plain refs
// propagate it).
//
// Precedence note (E12S3, recorded deviation): a schema item named
// `GOLOCK_*` shadows the builtin via the values layer — strict §4.9
// "reserved" semantics are a follow-up candidate, not this story.
func (s *Scope) lookup(key string) (string, error) {
	if v, ok := s.eng.envLookup(key); ok {
		return v, nil
	}
	if v, ok := s.values[key]; ok {
		return v, nil
	}
	if v, ok := s.builtin(key); ok {
		return v, nil
	}
	return "", &UnknownRefError{Key: key}
}

// builtin resolves one GOLOCK_* builtin reference (E12S3): the platform
// detection runs once per Resolve run (the env snapshot is fixed) and
// is cached in the Scope. An existing builtin with an empty computed
// value resolves to "" (not an error) — builtins exist once referenced
// (§4.9 opt-in semantics), so `${GOLOCK_BRANCH:-dev}` falls back.
func (s *Scope) builtin(key string) (string, bool) {
	if !platform.IsBuiltinName(key) {
		return "", false
	}
	if s.info == nil {
		i := platform.Detect(s.eng.envLookup)
		s.info = &i
	}
	return s.info.Builtin(key)
}

// Eval evaluates ex as a sub-expression of the current resolve (WP
// E10S1: the two-phase resolver contributions). Callers pass depth+1
// (the ResolverFunc convention) so the engine's recursion cap applies
// uniformly.
func (s *Scope) Eval(ex envspec.Expr, depth int) (string, error) {
	return s.eval(ex, depth)
}

// Lookup resolves a referenced key with the engine's precedence
// (process.env > resolved values > GOLOCK_* builtins; WP E10S1: the
// two-phase resolver contributions read their declared dependencies'
// values through it). Unknown keys yield *UnknownRefError.
func (s *Scope) Lookup(key string) (string, error) {
	return s.lookup(key)
}

// kindResolverName maps Expr kinds to base resolver names. ExprCall/
// ExprObject/ExprArray have no base resolver (utility resolution is a
// follow-up); they yield an error if reached.
var kindResolverName = map[envspec.ExprKind]string{envspec.ExprLiteral: "literal",
	envspec.ExprRef:      "ref",
	envspec.ExprConcat:   "concat",
	envspec.ExprFallback: "fallback",
	envspec.ExprExec:     "exec",
}

func baseRegistry() Registry {
	return Registry{
		"literal":  literalResolver,
		"ref":      refResolver,
		"concat":   concatResolver,
		"fallback": fallbackResolver,
		"exec":     execResolver,
	}
}

// Resolve resolves all items of cfg (WP E2S4 scope items 1–4):
//
//  1. every raw value is parsed via envspec.ParseValueExpr;
//  2. the process phase runs over every call to a registered resolver
//     contribution (E10S1): static validation + addDep declarations —
//     a dependency graph over the reference targets AND the declared
//     contribution dependencies is built and topologically ordered
//     (deterministic: keys visited in sorted order); a reference cycle
//     is an error carrying the chain (analogous to E2S2 import cycles);
//  3. items are resolved in that order via the resolver registry;
//  4. process.env (highest layer) overrides resolved values in the
//     result — and ref lookups consult the environment first, so refs
//     see the overridden value;
//  5. the collected golock() write-backs (E5S3) are committed — only
//     now, after the whole batch resolved.
//
// The input Config is treated as read-only.
func (e *Engine) Resolve(cfg *load.Config) (Result, error) {
	if cfg == nil {
		return Result{}, nil
	}
	keys := sortedKeys(cfg.Items)

	exprs := make(map[string]envspec.Expr, len(keys))
	for _, key := range keys {
		ex, err := envspec.ParseValueExpr(cfg.Items[key].RawValue)
		if err != nil {
			return nil, fmt.Errorf("resolve: item %q: parse raw value %q: %w", key, cfg.Items[key].RawValue, err)
		}
		exprs[key] = ex
	}

	var contribDeps map[string][]string
	if len(e.contribs) > 0 {
		var err error
		contribDeps, err = e.processContribs(keys, exprs)
		if err != nil {
			return nil, err
		}
	}

	order, err := topoOrder(keys, exprs, contribDeps)
	if err != nil {
		return nil, err
	}

	s := &Scope{eng: e, values: make(Result, len(keys)), pending: map[string][]pendingEdit{}}
	for _, key := range order {
		s.item = cfg.Items[key]
		v, err := s.eval(exprs[key], 0)
		if err != nil {
			s.item = nil
			return nil, fmt.Errorf("resolve: item %q: %w", key, err)
		}
		s.values[key] = v
	}
	s.item = nil

	for _, key := range keys {
		if v, ok := e.envLookup(key); ok {
			s.values[key] = v
		}
	}

	// Step 5 (E5S3): commit the write-backs — only now, after the whole
	// batch resolved; any error leaves the remaining files untouched,
	// per file the write is atomic.
	if err := s.commitWriteBacks(); err != nil {
		return nil, err
	}
	return s.values, nil
}

// scheduleWriteBack records one golock() value replacement for the
// item's source file (E5S3); commitWriteBacks applies them after the
// batch resolved.
func (s *Scope) scheduleWriteBack(path, key, oldValue, newValue string) {
	if s.pending == nil {
		s.pending = map[string][]pendingEdit{}
	}
	s.pending[path] = append(s.pending[path], pendingEdit{key: key, oldValue: oldValue, newValue: newValue})
}

// commitWriteBacks applies the pending write-backs file by file (each
// file in one atomic write); files are processed in sorted order for
// determinism.
func (s *Scope) commitWriteBacks() error {
	paths := make([]string, 0, len(s.pending))
	for path := range s.pending {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		if err := applyEdits(path, s.pending[path]); err != nil {
			return fmt.Errorf("resolve: write-back: %w", err)
		}
	}
	return nil
}

// UnknownRefError reports a reference to a key that exists neither in
// process.env nor in the resolved config.
type UnknownRefError struct{ Key string }

func (e *UnknownRefError) Error() string {
	return fmt.Sprintf("resolve: unknown reference %q", e.Key)
}

// IsUnknownRef reports whether err is (or wraps) an *UnknownRefError.
func IsUnknownRef(err error) bool {
	var target *UnknownRefError
	return errors.As(err, &target)
}

// collectRefs appends the ExprRef names of ex recursively; exec
// commands do not create config dependencies (command text is opaque
// to the graph).
func collectRefs(ex envspec.Expr, out []string) []string {
	switch ex.Kind {
	case envspec.ExprRef:
		out = append(out, ex.Text)
	case envspec.ExprConcat:
		for _, p := range ex.Parts {
			out = collectRefs(p, out)
		}
	case envspec.ExprFallback:
		if ex.Ref != nil {
			out = collectRefs(*ex.Ref, out)
		}
		if ex.Default != nil {
			out = collectRefs(*ex.Default, out)
		}
	}
	return out
}

// topoOrder returns the config keys in an order where every referenced
// key precedes its referrers, detecting cycles with a DFS stack; the
// cycle error carries the chain (analogous to E2S2 import cycles).
// extraDeps holds the additional per-key dependencies declared by
// resolver contributions during the process phase (E10S1; nil or
// missing entries contribute nothing).
func topoOrder(keys []string, exprs map[string]envspec.Expr, extraDeps map[string][]string) ([]string, error) {
	const (
		unvisited = 0
		onStack   = 1
		done      = 2
	)
	state := make(map[string]int, len(keys))
	deps := make(map[string][]string, len(keys))
	for _, key := range keys {
		seen := map[string]bool{}
		var list []string
		add := func(ref string) {
			if seen[ref] {
				return
			}
			seen[ref] = true
			list = append(list, ref)
		}
		for _, ref := range collectRefs(exprs[key], nil) {
			add(ref)
		}
		for _, dep := range extraDeps[key] {
			add(dep)
		}
		deps[key] = list
	}

	var order []string
	var stack []string
	var visit func(key string) error
	visit = func(key string) error {
		switch state[key] {
		case onStack:
			// Cycle: chain from the first stack occurrence of key.
			for i, k := range stack {
				if k == key {
					chain := append(append([]string{}, stack[i:]...), key)
					return fmt.Errorf("resolve: resolution cycle: %s", strings.Join(chain, " -> "))
				}
			}
		case done:
			return nil
		}
		state[key] = onStack
		stack = append(stack, key)
		for _, dep := range deps[key] {
			// Only keys that exist in the config create graph edges;
			// unknown refs resolve via process.env or fail at eval.
			if _, ok := exprs[dep]; !ok {
				continue
			}
			if err := visit(dep); err != nil {
				return err
			}
		}
		stack = stack[:len(stack)-1]
		state[key] = done
		order = append(order, key)
		return nil
	}
	for _, key := range keys {
		if err := visit(key); err != nil {
			return nil, err
		}
	}
	return order, nil
}

func sortedKeys(items map[string]*load.Item) []string {
	keys := make([]string, 0, len(items))
	for k := range items {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
