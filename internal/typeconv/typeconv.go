// Package typeconv provides builtin type coercion and validation for
// resolved environment values (WP E2S5).
//
// The package is deliberately separate from internal/envspec: E1S2's
// closed Type enum and Value struct model parsed spec literals, while
// E2S5 converts resolved strings with per-type options (enum members,
// port bounds, …). envspec stays untouched; this package imports nothing
// from it (no cycle possible by construction).
//
// Pipeline per §4.4: raw string -> trim -> Coercion -> Validation.
// §4.4: "Alle Typen außer string trimmen" — every type except string
// trims leading/trailing whitespace before coercion. Empty (or
// whitespace-only) values skip type validation entirely; the
// required/optional policy is decided elsewhere.
package typeconv

import (
	"fmt"
	"maps"
	"sort"
	"strings"
)

// Converter coerces and validates one raw value for one type.
//
// Convert returns the canonical text form of the value (e.g. booleans as
// "true"/"false", IPs in netip form) or an error describing why the value
// is invalid. An empty (or whitespace-only) raw value is always valid and
// yields an empty canonical string — type validation is skipped for
// empty values (§4.4); converters never see it.
type Converter interface {
	// TypeName reports the builtin type name (e.g. "port").
	TypeName() string
	// Convert coerces and validates raw; raw is guaranteed non-empty
	// (the empty-value rule is handled by the registry). Non-string
	// types receive pre-trimmed input (§4.4); string sees raw verbatim.
	Convert(raw string) (string, error)
}

// Factory builds a Converter for one type spec from its positional
// option arguments (e.g. enum(a,b,c) -> args ["a","b","c"]).
// Factories validate their options eagerly and return errors for bad
// specs; per-value errors happen in Convert.
type Factory func(args []string) (Converter, error)

// Registry maps type names to factories. The default registry carries the
// ten core scalar types; Register plugs additional types in additively
// (specialized scalar types and composites are documented follow-ups that
// use the same schema).
type Registry struct {
	factories map[string]Factory
}

// NewRegistry returns a Registry preloaded with the builtin types:
// string, number, boolean, port, enum, url, domain, email, ip, uuid.
func NewRegistry() *Registry {
	r := &Registry{factories: make(map[string]Factory)}
	maps.Copy(r.factories, builtinFactories)
	return r
}

// Register adds a factory under name. It fails on empty names and on
// names that are already registered (builtins included), so a plug-in can
// never silently shadow a builtin.
func (r *Registry) Register(name string, f Factory) error {
	if name == "" {
		return fmt.Errorf("typeconv: empty type name")
	}
	if f == nil {
		return fmt.Errorf("typeconv: nil factory for type %q", name)
	}
	if _, dup := r.factories[name]; dup {
		return fmt.Errorf("typeconv: type %q is already registered", name)
	}
	r.factories[name] = f
	return nil
}

// Has reports whether name is registered.
func (r *Registry) Has(name string) bool {
	_, ok := r.factories[name]
	return ok
}

// Names lists all registered type names, sorted.
func (r *Registry) Names() []string {
	names := make([]string, 0, len(r.factories))
	for name := range r.factories {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Build resolves a type spec (as parsed by ParseSpec) into a Converter.
func (r *Registry) Build(spec Spec) (Converter, error) {
	f, ok := r.factories[spec.Name]
	if !ok {
		return nil, fmt.Errorf("typeconv: unknown type %q", spec.Name)
	}
	c, err := f(spec.Args)
	if err != nil {
		return nil, err
	}
	return emptySkipping(c), nil
}

// emptySkipping wraps c so empty/whitespace-only values never reach the
// type-specific converter (§4.4: empty values skip validation).
func emptySkipping(c Converter) Converter {
	return &skipEmpty{inner: c}
}

type skipEmpty struct{ inner Converter }

func (s *skipEmpty) TypeName() string { return s.inner.TypeName() }

func (s *skipEmpty) Convert(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", nil
	}
	return s.inner.Convert(raw)
}

// Spec is a parsed type spec: a type name plus its positional option
// arguments. The zero Spec is invalid.
type Spec struct {
	Name string
	Args []string
}

// ParseSpec parses a type spec of the form `name`, `name(args)` or
// `name(arg, arg, …)`; arguments are trimmed, and a bare `name()` yields
// no arguments. This is the simple positional-option syntax of the E2S5
// core (e.g. `port(1024,65535)`, `enum(a,b,c)`); nested parentheses and
// quoted members containing commas are not supported (documented
// limitation — full dynamic options are a follow-up).
func ParseSpec(s string) (Spec, error) {
	spec := strings.TrimSpace(s)
	if spec == "" {
		return Spec{}, fmt.Errorf("typeconv: empty type spec")
	}
	open := strings.IndexByte(spec, '(')
	if open < 0 {
		if strings.HasSuffix(spec, ")") {
			return Spec{}, fmt.Errorf("typeconv: unbalanced parentheses in type spec %q", s)
		}
		if strings.ContainsAny(spec, "())") || strings.Contains(spec, " ") {
			return Spec{}, fmt.Errorf("typeconv: invalid type spec %q", s)
		}
		return Spec{Name: spec}, nil
	}
	if !strings.HasSuffix(spec, ")") {
		return Spec{}, fmt.Errorf("typeconv: unbalanced parentheses in type spec %q", s)
	}
	name := strings.TrimSpace(spec[:open])
	if name == "" {
		return Spec{}, fmt.Errorf("typeconv: missing type name in type spec %q", s)
	}
	if strings.ContainsAny(name, "()") || strings.Contains(name, " ") {
		return Spec{}, fmt.Errorf("typeconv: invalid type spec %q", s)
	}
	body := spec[open+1 : len(spec)-1]
	if strings.ContainsAny(body, "()") {
		// Nested parentheses are a documented limitation; a future
		// full option syntax may revisit this.
		return Spec{}, fmt.Errorf("typeconv: nested parentheses not supported in type spec %q", s)
	}
	args := []string{}
	if strings.TrimSpace(body) != "" {
		for a := range strings.SplitSeq(body, ",") {
			args = append(args, strings.TrimSpace(a))
		}
	}
	return Spec{Name: name, Args: args}, nil
}
