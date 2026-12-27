// Package codegen implements the codegen decorator infrastructure
// (WP E8S2): discovery and parsing of the @generate* root decorators
// on schema files, a minimal built-in emitter registry and the
// @generateGoEnv Go emitter.
//
// Clean-room (ADR 0002 / D1): the generated code is golock's own
// design, not a reproduction of varlock's output. There is NO plugin
// system (D4 / ADR 0003): emitters are built-in and registered in
// binary; the functional analysis's "+ plugin generators" is N/A. The
// registry is deliberately minimal (YAGNI): an Emitter interface plus
// a name-keyed registry — enough for the Go emitter and a clean
// extension point for E8S3 (more emitters register the same way).
//
// Codegen consumes SCHEMA DEFINITIONS only (functional analysis §3.4,
// codegen row): the generated output is deterministic and never
// embeds resolved values; keys that exist only in value files
// (.env/.env.local) are the caller's (command's) responsibility to
// exclude — this package works on whatever *load.Config it is given.
package codegen

import (
	"fmt"
	"slices"
)

// Emitter renders one codegen output from schema definitions.
//
// Implementations must be deterministic: the same Request must always
// produce the same bytes (golden tests rely on it).
type Emitter interface {
	// Name is the codegen decorator name without the leading '@'
	// (e.g. "generateGoEnv").
	Name() string
	// Generate renders the output file content for req. It must not
	// touch the filesystem; the caller writes the result.
	Generate(req Request) ([]byte, error)
}

// Key is one schema definition an emitter generates for.
type Key struct {
	// Name is the schema key (the environment variable name).
	Name string
	// Sensitive reports the E4S1 sensitivity determination
	// (internal/sensitivity): the key holds a secret by default
	// unless @public / @sensitive=false / the root defaults say
	// otherwise.
	Sensitive bool
}

// Request is the deterministic input of one emitter run.
type Request struct {
	// Keys are the schema keys to generate for, sorted by name.
	// Value files were excluded by the caller; @internal keys are
	// already removed (functional analysis §4.6: internal items are
	// excluded from generated types).
	Keys []Key
	// Args holds the decorator's named arguments BEYOND the common
	// codegen options (path/auto/executeWhenImported/filter), with
	// quotes stripped — emitter-specific options (e.g. package for
	// the Go emitter). Zero value: nil.
	Args map[string]string
	// Positional holds the decorator's bare (non key=value) argument
	// tokens, in source order. Zero value: nil.
	Positional []string
}

// Registry maps codegen decorator names to built-in emitters.
//
// There is no plugin loading (ADR 0003): registration happens in
// binary at wiring time. The zero value is not usable; use
// NewRegistry.
type Registry struct {
	emitters map[string]Emitter
}

// NewRegistry returns a registry with the given emitters registered.
// A duplicate emitter name is an error (wiring mistake).
func NewRegistry(emitters ...Emitter) (*Registry, error) {
	r := &Registry{emitters: make(map[string]Emitter, len(emitters))}
	for _, e := range emitters {
		if err := r.Register(e); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// BuiltinEmitters returns the built-in emitters (the @generate*
// family golock ships, deprecated aliases included), in the order the
// codegen command registers them. The command and the plugin
// registry's builtin-shadowing check share this list — the single
// source of truth for "what the binary already provides".
func BuiltinEmitters() []Emitter {
	return []Emitter{
		NewGoEnvEmitter(),
		NewTsTypesEmitter(),
		NewGenerateTypesEmitter(),
		NewPythonEnvEmitter(),
		NewRustEnvEmitter(),
		NewPhpEnvEmitter(),
		NewJavaEnvEmitter(),
		NewCsharpEnvEmitter(),
		NewPwshEnvEmitter(),
	}
}

// Register adds an emitter to the registry. A name that is already
// taken returns an error (deterministic wiring beats silent override).
func (r *Registry) Register(e Emitter) error {
	if e == nil {
		return fmt.Errorf("codegen: nil emitter")
	}
	name := e.Name()
	if name == "" {
		return fmt.Errorf("codegen: emitter with empty name")
	}
	if _, dup := r.emitters[name]; dup {
		return fmt.Errorf("codegen: duplicate emitter %q", name)
	}
	if r.emitters == nil {
		r.emitters = make(map[string]Emitter)
	}
	r.emitters[name] = e
	return nil
}

// Lookup returns the emitter registered under name.
func (r *Registry) Lookup(name string) (Emitter, bool) {
	e, ok := r.emitters[name]
	return e, ok
}

// Names returns the registered emitter names, sorted.
func (r *Registry) Names() []string {
	names := make([]string, 0, len(r.emitters))
	for name := range r.emitters {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}
