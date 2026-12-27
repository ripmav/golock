package resolve

import (
	"errors"
	"fmt"
	"slices"

	"github.com/ripmav/golock/internal/envspec"
)

// ContribResolver is the two-phase resolver contribution seam (WP
// E10S1, functional analysis §7.5 — behavioral inspiration, clean-room
// per ADR 0002): Process statically validates a call expression (no
// value resolution) and may declare item dependencies via addDep;
// Resolve produces the value during the resolution order.
//
// The engine runs the process phase over every call expression of a
// config before the dependency graph is built (Resolve step 2); the
// declared dependencies join the collectRefs edges of topoOrder, so a
// dependency resolves before its referrer (an unknown key creates no
// edge, as with references). Dispatch goes through the same resolver
// registry as the base resolvers — contributions extend the engine,
// they never shadow (RegisterContrib refuses occupied names).
type ContribResolver interface {
	// Process statically validates the call expression ex found in the
	// raw value of item key — structure and arguments, never values.
	// addDep declares that item key depends on another config item (the
	// dependency must resolve first); a non-nil error fails the resolve.
	// Calls are processed outermost-first, arguments in source order.
	Process(key string, ex envspec.Expr, addDep func(item string)) error
	// Resolve produces the value of ex. Sub-expression evaluation goes
	// through Scope.Eval with depth+1 (the ResolverFunc convention, so
	// the recursion cap applies); referenced values through Scope.Lookup.
	Resolve(s *Scope, ex envspec.Expr, depth int) (string, error)
}

// RegisterContrib adds a two-phase resolver contribution under name
// (WP E10S1). A name that is already registered — a base resolver,
// another contribution, or an engine resolver (cache(), golock()) — is
// an error: contributions never shadow. Wiring-time API: not safe
// against a concurrent Resolve (the same class as Register).
func (e *Engine) RegisterContrib(name string, cr ContribResolver) error {
	if name == "" {
		return errors.New("resolve: empty resolver name")
	}
	if cr == nil {
		return fmt.Errorf("resolve: nil resolver contribution for %q", name)
	}
	if _, dup := e.registry[name]; dup {
		return fmt.Errorf("resolve: resolver %q is already registered", name)
	}
	if e.contribs == nil {
		e.contribs = make(map[string]ContribResolver)
	}
	e.contribs[name] = cr
	e.registry[name] = func(s *Scope, ex envspec.Expr, depth int) (string, error) {
		return cr.Resolve(s, ex, depth)
	}
	return nil
}

// BaseResolverNames lists the base resolver names (concat, exec,
// fallback, literal, ref), sorted. External registries (the plugin
// registry's collision check) use it to refuse shadowing the names the
// engine always provides.
func BaseResolverNames() []string {
	base := baseRegistry()
	names := make([]string, 0, len(base))
	for name := range base {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// processContribs runs the process phase over every parsed item
// expression: every call to a registered contribution gets its Process
// called (static validation + addDep collection). The returned map
// holds the declared dependencies per item key; a Process error fails
// the resolve, located at the item.
func (e *Engine) processContribs(keys []string, exprs map[string]envspec.Expr) (map[string][]string, error) {
	deps := make(map[string][]string)
	for _, key := range keys {
		if err := e.processExpr(key, exprs[key], deps); err != nil {
			return nil, err
		}
	}
	return deps, nil
}

// processExpr walks ex recursively, running Process on every call
// expression whose name is a registered contribution (nested calls in
// arguments included; non-call kinds carry their sub-expressions).
func (e *Engine) processExpr(key string, ex envspec.Expr, deps map[string][]string) error {
	switch ex.Kind {
	case envspec.ExprCall:
		if cr, ok := e.contribs[ex.Name]; ok {
			if err := cr.Process(key, ex, func(item string) {
				deps[key] = append(deps[key], item)
			}); err != nil {
				return fmt.Errorf("resolve: item %q: %w", key, err)
			}
		}
		for _, arg := range ex.Args {
			if err := e.processExpr(key, arg, deps); err != nil {
				return err
			}
		}
	case envspec.ExprConcat:
		for _, p := range ex.Parts {
			if err := e.processExpr(key, p, deps); err != nil {
				return err
			}
		}
	case envspec.ExprFallback:
		if ex.Ref != nil {
			if err := e.processExpr(key, *ex.Ref, deps); err != nil {
				return err
			}
		}
		if ex.Default != nil {
			if err := e.processExpr(key, *ex.Default, deps); err != nil {
				return err
			}
		}
	case envspec.ExprObject:
		for _, entry := range ex.Entries {
			if err := e.processExpr(key, entry.Value, deps); err != nil {
				return err
			}
		}
	case envspec.ExprArray:
		for _, el := range ex.Elements {
			if err := e.processExpr(key, el, deps); err != nil {
				return err
			}
		}
	}
	return nil
}
