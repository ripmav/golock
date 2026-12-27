// Package plugin implements the contrib model (WP E10S1) and the plugin
// declaration + init lifecycle (WP E10S2): the
// in-process registry through which compiled contributions extend
// golock — root/item decorators, data types, resolver functions, codegen
// generators, proxy transforms — with the two-phase resolver lifecycle,
// a scoped plugin cache and collision-errors-instead-of-shadowing. This
// is direction (a) of [ADR 0003] (in-binary registry): the @plugin(<name>)
// declaration, the @init<Plugin> lifecycle and the per-id instances live
// in activate.go; third-party loading stays out (E10S4), no subprocess
// protocol (E10S4). No icon/telemetry contribs
// either (cosmetic in the original; golock has no telemetry — D7 —
// noted, not built).
//
// # Dependency direction
//
// This package imports the subsystem packages for their EXISTING types
// (typeconv.Factory, resolve.ContribResolver, codegen.Emitter,
// proxy.TransformSchemeApply, envspec.Decorator, load.Config for the
// declaration scan) — the subsystems never
// import plugin, so no import cycle is possible. Contributions become
// visible to a subsystem where its lookup happens today, through these
// seams:
//
//   - data types: [Registry.ApplyTypes] drains them into a
//     *typeconv.Registry (the registry's own duplicate rule applies);
//   - resolver functions: [Registry.ApplyResolvers] drains them into a
//     *resolve.Engine — two-phase: the engine's process phase runs the
//     contribution's Process before the dependency graph is built, and
//     its addDep declarations join the topological order;
//   - codegen generators: [Registry.ApplyEmitters] drains them into a
//     *codegen.Registry;
//   - proxy transform schemes: [Registry.RegisterProxyTransform]
//     delegates immediately to proxy.RegisterProxyTransformScheme —
//     that process-global registry IS the subsystem's lookup point
//     (policy compile validates transform={scheme=…} against it, the
//     MITM boundary applies it);
//   - decorators: [Registry.ValidateDecorators] validates parsed
//     envspec documents against the registered contributions; the E10S2
//     activation (Declare) consumes the @init* family of the declared
//     plugins — the other decorator contributions reach a subsystem only
//     where its lookup runs ValidateDecorators.
//
// Registration is explicit (no init() magic): compiled-in contribs and
// test plugins register through the same exported API.
//
// # Collision semantics
//
// Errors, never shadowing (the typeconv.Registry precedent; varlock's
// plugin security model). The name space is scoped per contrib type —
// two contribs of DIFFERENT types may share a name (e.g. a data type
// and a resolver both named "foo"); the same name twice within one
// contrib type is an error. Built-in names cannot be shadowed: the
// check is case-insensitive where the consumers match case-
// insensitively (the proxy decorators, @currentEnv). Decorator
// collisions are scoped per position (root vs item — the parser and the
// consumers keep the two positions separate, so a root "type" and an
// item "type" may coexist); the codegen "generate" prefix family is
// reserved in the root position (codegen discovery claims every
// @generate* root decorator as an emitter selector).
//
// Clean-room (ADR 0002): the model is behavioral inspiration from
// varlock's plugin API (functional analysis §7.5), implemented in
// golock's own shapes — no varlock code or JS-era shapes copied.
//
// [ADR 0003]: https://github.com/ripmav/golock/blob/main/docs/adr/0003-plugin-strategie.md
package plugin

import (
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/ripmav/golock/internal/codegen"
	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/errs"
	"github.com/ripmav/golock/internal/proxy"
	"github.com/ripmav/golock/internal/resolve"
	"github.com/ripmav/golock/internal/sensitivity"
	"github.com/ripmav/golock/internal/typeconv"
)

// Plugin identifies one compiled contribution bundle.
type Plugin struct {
	// Name uniquely identifies the plugin; registration rejects
	// duplicates. It must be non-empty and free of whitespace and ':'
	// (the plugin cache keys prefix on it).
	Name string
	// Version is informational — E10S1 does not enforce versions
	// (version pinning belongs to the third-party loading, ADR 0003 (b)).
	Version string
}

// entry is one registered contribution with its owning plugin.
type entry[T any] struct {
	plugin  string
	contrib T
}

// DecoratorValidator validates one decorator line of a contribution;
// nil accepts any syntactically valid form (the envspec grammar).
type DecoratorValidator func(d *envspec.Decorator) error

// Registry holds the registered plugins and their contributions. The
// zero value is not usable; use NewRegistry. Safe for concurrent use.
type Registry struct {
	mu           sync.RWMutex
	plugins      map[string]Plugin
	standardVars map[string][]string
	caches       map[string]*Cache
	rootDecs     map[string]entry[DecoratorValidator]
	itemDecs     map[string]entry[DecoratorValidator]
	dataTypes    map[string]entry[typeconv.Factory]
	resolvers    map[string]entry[resolve.ContribResolver]
	emitters     map[string]entry[codegen.Emitter]
	// builtin* carry the shadowing-check sources, computed once (the
	// subsystems' own builtin sets — no second list to drift).
	builtinTypes     map[string]bool
	builtinResolvers map[string]bool
	builtinEmitters  map[string]bool
	// activation is the current load's activation (E10S3): the load
	// wiring records it via SetActivation after instantiation;
	// instance-aware resolver contributions registered through this
	// registry read it during Resolve (SetActivation/Activation).
	activation *Activation
}

// NewRegistry returns an empty Registry.
func NewRegistry() *Registry {
	return &Registry{
		plugins:          map[string]Plugin{},
		standardVars:     map[string][]string{},
		caches:           map[string]*Cache{},
		rootDecs:         map[string]entry[DecoratorValidator]{},
		itemDecs:         map[string]entry[DecoratorValidator]{},
		dataTypes:        map[string]entry[typeconv.Factory]{},
		resolvers:        map[string]entry[resolve.ContribResolver]{},
		emitters:         map[string]entry[codegen.Emitter]{},
		builtinTypes:     builtinTypeNames(),
		builtinResolvers: resolveBaseNames(),
		builtinEmitters:  builtinEmitterNames(),
	}
}

func builtinTypeNames() map[string]bool {
	reg := typeconv.NewRegistry()
	names := make(map[string]bool, len(reg.Names()))
	for _, name := range reg.Names() {
		names[name] = true
	}
	return names
}

func resolveBaseNames() map[string]bool {
	names := resolve.BaseResolverNames()
	set := make(map[string]bool, len(names))
	for _, name := range names {
		set[name] = true
	}
	return set
}

func builtinEmitterNames() map[string]bool {
	emitters := codegen.BuiltinEmitters()
	names := make(map[string]bool, len(emitters))
	for _, e := range emitters {
		names[e.Name()] = true
	}
	return names
}

// Register adds a plugin identity; a duplicate name is an error (a
// second plugin never replaces the first).
func (r *Registry) Register(p Plugin) error {
	if !validPluginName(p.Name) {
		return fmt.Errorf("plugin: invalid plugin name %q (must be non-empty, without whitespace or ':')", p.Name)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.plugins[p.Name]; dup {
		return fmt.Errorf("plugin: plugin %q is already registered", p.Name)
	}
	r.plugins[p.Name] = p
	return nil
}

func (r *Registry) hasPluginLocked(name string) bool {
	_, ok := r.plugins[name]
	return ok
}

// RegisterRootDecorator registers a root decorator contribution (a
// header decorator, functional analysis §4.7); validate may be nil.
// The name must match the envspec decorator grammar, must not be a
// golock builtin root decorator and must not start with the codegen
// "generate" prefix (codegen discovery claims that family).
func (r *Registry) RegisterRootDecorator(pluginName, name string, validate DecoratorValidator) error {
	return r.registerDecorator(true, pluginName, name, validate)
}

// RegisterItemDecorator registers an item decorator contribution
// (functional analysis §4.6); validate may be nil. Root and item names
// are separate name spaces — a name may exist in both positions.
func (r *Registry) RegisterItemDecorator(pluginName, name string, validate DecoratorValidator) error {
	return r.registerDecorator(false, pluginName, name, validate)
}

func (r *Registry) registerDecorator(root bool, pluginName, name string, validate DecoratorValidator) error {
	if !envspec.ValidateDecoratorName(name) {
		return fmt.Errorf("plugin: invalid %s decorator name %q (grammar [a-zA-Z][a-zA-Z0-9_]*)", scopeName(root), name)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.hasPluginLocked(pluginName) {
		return fmt.Errorf("plugin: plugin %q is not registered", pluginName)
	}
	target := r.itemDecs
	if root {
		target = r.rootDecs
	}
	if e, dup := target[name]; dup {
		return fmt.Errorf("plugin: %s decorator %q is already registered (plugin %q)", scopeName(root), name, e.plugin)
	}
	if shadowed := r.builtinDecoratorLocked(root, name); shadowed != "" {
		return fmt.Errorf("plugin: %s decorator %q is a golock builtin (%s); a contrib must not shadow it", scopeName(root), name, shadowed)
	}
	if root && strings.HasPrefix(name, codegen.DecoratorNamePrefix) {
		return fmt.Errorf("plugin: root decorator %q: the %q prefix is reserved for codegen emitters", name, codegen.DecoratorNamePrefix)
	}
	target[name] = entry[DecoratorValidator]{plugin: pluginName, contrib: validate}
	return nil
}

// builtinDecoratorLocked reports the builtin owner spelling that name
// collides with (case-insensitive: the proxy decorators and
// @currentEnv are matched case-insensitively by their consumers), or
// "" when the name is free.
func (r *Registry) builtinDecoratorLocked(root bool, name string) string {
	set := builtinItemDecorators
	if root {
		set = builtinRootDecorators
	}
	for builtin := range set {
		if strings.EqualFold(builtin, name) {
			return builtin
		}
	}
	return ""
}

// scopeName returns the position word of a decorator scope.
func scopeName(root bool) string {
	if root {
		return "root"
	}
	return "item"
}

// RegisterDataType registers a data type contribution (usable via
// @type=<name>, functional analysis §4.4); the factory follows the
// typeconv.Factory shape. A name that is a typeconv builtin or already
// registered is an error. ApplyTypes feeds the registered factories
// into a typeconv.Registry.
func (r *Registry) RegisterDataType(pluginName, name string, f typeconv.Factory) error {
	if name == "" {
		return fmt.Errorf("plugin: empty data type name")
	}
	if f == nil {
		return fmt.Errorf("plugin: nil factory for data type %q", name)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.hasPluginLocked(pluginName) {
		return fmt.Errorf("plugin: plugin %q is not registered", pluginName)
	}
	if e, dup := r.dataTypes[name]; dup {
		return fmt.Errorf("plugin: data type %q is already registered (plugin %q)", name, e.plugin)
	}
	if r.builtinTypes[name] {
		return fmt.Errorf("plugin: data type %q is a golock builtin; a contrib must not shadow it", name)
	}
	r.dataTypes[name] = entry[typeconv.Factory]{plugin: pluginName, contrib: f}
	return nil
}

// RegisterResolver registers a two-phase resolver function contribution
// (callable from a schema value, functional analysis §7.5): Process
// statically validates the call and declares item dependencies via
// addDep, Resolve produces the value. A name that is a base resolver
// name or already registered is an error. ApplyResolvers feeds the
// registered contributions into a resolve.Engine.
func (r *Registry) RegisterResolver(pluginName, name string, cr resolve.ContribResolver) error {
	if name == "" {
		return fmt.Errorf("plugin: empty resolver name")
	}
	if cr == nil {
		return fmt.Errorf("plugin: nil resolver contribution for %q", name)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.hasPluginLocked(pluginName) {
		return fmt.Errorf("plugin: plugin %q is not registered", pluginName)
	}
	if e, dup := r.resolvers[name]; dup {
		return fmt.Errorf("plugin: resolver %q is already registered (plugin %q)", name, e.plugin)
	}
	if r.builtinResolvers[name] {
		return fmt.Errorf("plugin: resolver %q is a golock builtin; a contrib must not shadow it", name)
	}
	r.resolvers[name] = entry[resolve.ContribResolver]{plugin: pluginName, contrib: cr}
	return nil
}

// RegisterEmitter registers a codegen generator contribution; the
// emitter carries its own name (the @generate* decorator selector). A
// name that is a builtin emitter or already registered is an error.
// ApplyEmitters feeds the registered emitters into a codegen.Registry.
func (r *Registry) RegisterEmitter(pluginName string, e codegen.Emitter) error {
	if e == nil {
		return fmt.Errorf("plugin: nil emitter for plugin %q", pluginName)
	}
	name := e.Name()
	if name == "" {
		return fmt.Errorf("plugin: emitter with empty name (plugin %q)", pluginName)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.hasPluginLocked(pluginName) {
		return fmt.Errorf("plugin: plugin %q is not registered", pluginName)
	}
	if existing, dup := r.emitters[name]; dup {
		return fmt.Errorf("plugin: codegen emitter %q is already registered (plugin %q)", name, existing.plugin)
	}
	if r.builtinEmitters[name] {
		return fmt.Errorf("plugin: codegen emitter %q is a golock builtin; a contrib must not shadow it", name)
	}
	r.emitters[name] = entry[codegen.Emitter]{plugin: pluginName, contrib: e}
	return nil
}

// RegisterProxyTransform registers a proxy transform scheme contribution
// (functional analysis §7.2/§7.5): the scheme goes straight into
// internal/proxy's process-global scheme registry — that registry is
// the subsystem's lookup point (policy compile validates
// transform={scheme=…} against it, the MITM boundary applies it) — so
// an empty or duplicate (builtin included) scheme name is an error
// there, naming the scheme.
func (r *Registry) RegisterProxyTransform(pluginName, scheme, description string, apply proxy.TransformSchemeApply) error {
	r.mu.RLock()
	known := r.hasPluginLocked(pluginName)
	r.mu.RUnlock()
	if !known {
		return fmt.Errorf("plugin: plugin %q is not registered", pluginName)
	}
	// The proxy error already names the scheme and the collision; it
	// passes through unwrapped (the registry that rejects is the one
	// that documents the name rules).
	return proxy.RegisterProxyTransformScheme(scheme, description, apply)
}

// SetStandardVars declares the environment variables the plugin expects
// to be wired (functional analysis §7.5: standardVars — warning when
// not wired); it replaces any previous declaration. Empty names and
// duplicates within one call are errors.
func (r *Registry) SetStandardVars(pluginName string, vars ...string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.hasPluginLocked(pluginName) {
		return fmt.Errorf("plugin: plugin %q is not registered", pluginName)
	}
	seen := make(map[string]bool, len(vars))
	for _, v := range vars {
		if v == "" {
			return fmt.Errorf("plugin: plugin %q: empty standard variable name", pluginName)
		}
		if seen[v] {
			return fmt.Errorf("plugin: plugin %q: duplicate standard variable %q", pluginName, v)
		}
		seen[v] = true
	}
	r.standardVars[pluginName] = slices.Clone(vars)
	return nil
}

// StandardVarWarnings returns one *errs.Warning (the E2S6 warning
// channel) per standard variable that the environment does not provide;
// a nil lookup selects os.LookupEnv. The active set scopes the warnings
// to the declared/active plugins (E10S2): a nil active set warns about
// every registered plugin (the unscoped view), a non-nil set only about
// the plugins named in it — a plugin declared twice warns once (the set
// is a set). Plugins are visited in sorted name order, variables in
// declared order (deterministic output).
func (r *Registry) StandardVarWarnings(lookup func(string) (string, bool), active map[string]bool) []*errs.Warning {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	r.mu.RLock()
	names := slices.Sorted(maps.Keys(r.standardVars))
	declared := make(map[string][]string, len(names))
	for _, name := range names {
		declared[name] = slices.Clone(r.standardVars[name])
	}
	r.mu.RUnlock()

	var warnings []*errs.Warning
	for _, name := range names {
		if active != nil && !active[name] {
			continue
		}
		for _, v := range declared[name] {
			if _, ok := lookup(v); ok {
				continue
			}
			warnings = append(warnings, errs.NewWarning(
				fmt.Sprintf("plugin %q expects the standard variable %s to be wired; it is not set in the environment", name, v),
				errs.Location{},
			))
		}
	}
	return warnings
}

// Names lists the registered plugin names, sorted. The unknown-plugin
// error of the @plugin() declaration (E10S2) uses it to show what the
// binary actually provides.
func (r *Registry) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.plugins))
	for name := range r.plugins {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// Cache returns the plugin's scoped value cache (created on first
// access); an unregistered plugin is an error.
func (r *Registry) Cache(pluginName string) (*Cache, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.hasPluginLocked(pluginName) {
		return nil, fmt.Errorf("plugin: plugin %q is not registered", pluginName)
	}
	if c, ok := r.caches[pluginName]; ok {
		return c, nil
	}
	c := newCache("plugin:"+pluginName+":", time.Now)
	r.caches[pluginName] = c
	return c, nil
}

// ApplyTypes registers the data type contributions into reg (the
// typeconv seam): the factories land under their names, sorted by type
// name (deterministic); a name the registry already holds is an error
// (typeconv's duplicate rule — builtins included).
func (r *Registry) ApplyTypes(reg *typeconv.Registry) error {
	if reg == nil {
		return fmt.Errorf("plugin: nil typeconv registry")
	}
	r.mu.RLock()
	names := make([]string, 0, len(r.dataTypes))
	factories := make(map[string]typeconv.Factory, len(r.dataTypes))
	for name, e := range r.dataTypes {
		names = append(names, name)
		factories[name] = e.contrib
	}
	r.mu.RUnlock()
	slices.Sort(names)
	for _, name := range names {
		if err := reg.Register(name, factories[name]); err != nil {
			return fmt.Errorf("plugin: data type %q: %w", name, err)
		}
	}
	return nil
}

// ApplyEmitters registers the codegen generator contributions into reg
// (the codegen seam), sorted by emitter name (deterministic); a name
// the registry already holds is an error (codegen's duplicate rule).
func (r *Registry) ApplyEmitters(reg *codegen.Registry) error {
	if reg == nil {
		return fmt.Errorf("plugin: nil codegen registry")
	}
	r.mu.RLock()
	names := make([]string, 0, len(r.emitters))
	emitters := make(map[string]codegen.Emitter, len(r.emitters))
	for name, e := range r.emitters {
		names = append(names, name)
		emitters[name] = e.contrib
	}
	r.mu.RUnlock()
	slices.Sort(names)
	for _, name := range names {
		if err := reg.Register(emitters[name]); err != nil {
			return fmt.Errorf("plugin: codegen emitter %q: %w", name, err)
		}
	}
	return nil
}

// ApplyResolvers registers the resolver function contributions into eng
// (the resolve seam), sorted by resolver name (deterministic); a name
// the engine already holds is an error (the engine's rule — engine
// resolvers like cache() included).
func (r *Registry) ApplyResolvers(eng *resolve.Engine) error {
	if eng == nil {
		return fmt.Errorf("plugin: nil resolve engine")
	}
	r.mu.RLock()
	names := make([]string, 0, len(r.resolvers))
	resolvers := make(map[string]resolve.ContribResolver, len(r.resolvers))
	for name, e := range r.resolvers {
		names = append(names, name)
		resolvers[name] = e.contrib
	}
	r.mu.RUnlock()
	slices.Sort(names)
	for _, name := range names {
		if err := eng.RegisterContrib(name, resolvers[name]); err != nil {
			return fmt.Errorf("plugin: resolver %q: %w", name, err)
		}
	}
	return nil
}

// LookupRootDecorator returns the validator registered under name (false
// when no root decorator contribution exists for it).
func (r *Registry) LookupRootDecorator(name string) (DecoratorValidator, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.rootDecs[name]
	return e.contrib, ok
}

// LookupItemDecorator returns the validator registered under name
// (false when no item decorator contribution exists for it).
func (r *Registry) LookupItemDecorator(name string) (DecoratorValidator, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.itemDecs[name]
	return e.contrib, ok
}

// ValidateDecorators validates the decorator lines of a parsed document
// against the registered contributions: every root/item decorator whose
// name is a contribution runs its validator (nil validators accept).
// Unknown names pass — the envspec grammar is permissive and the
// unknown-decorator policy belongs to E10S2's @plugin() activation. The
// first validator error wins.
func (r *Registry) ValidateDecorators(file *envspec.File) error {
	if file == nil {
		return nil
	}
	for _, d := range file.RootDecorators {
		if d == nil {
			continue
		}
		validate, ok := r.LookupRootDecorator(d.Name)
		if !ok || validate == nil {
			continue
		}
		if err := validate(d); err != nil {
			return fmt.Errorf("plugin: root decorator @%s (line %d): %w", d.Name, d.Position.Line, err)
		}
	}
	for _, node := range file.Nodes {
		item, ok := node.(*envspec.ConfigItem)
		if !ok {
			continue
		}
		for _, d := range item.Decorators {
			if d == nil {
				continue
			}
			validate, ok := r.LookupItemDecorator(d.Name)
			if !ok || validate == nil {
				continue
			}
			if err := validate(d); err != nil {
				return fmt.Errorf("plugin: item %q: decorator @%s (line %d): %w", item.Key, d.Name, d.Position.Line, err)
			}
		}
	}
	return nil
}

func validPluginName(name string) bool {
	if name == "" || strings.Contains(name, ":") {
		return false
	}
	for _, r := range name {
		if unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

// builtinRootDecorators lists the root decorator names golock's
// subsystems consume (enumerated from the consuming code —
// docs/tasks/E10S1.log.md); a contrib must not shadow them. Matching
// against a contrib name is case-insensitive. The codegen "generate"
// prefix family is reserved on top of this list.
var builtinRootDecorators = map[string]bool{
	"import":      true, // internal/load/import.go
	"currentEnv":  true, // internal/load/currentenv.go (matched case-insensitively)
	"proxyConfig": true, // envspec.ProxyConfigDecoratorName (internal/proxy matches case-insensitively)
	"proxy":       true, // envspec.ProxyDecoratorName, root form: detached rule
	"plugin":      true, // this package's activation scan (activate.go, E10S2)
	sensitivity.DefaultSensitiveDecoratorName: true, // internal/sensitivity (root default)
	sensitivity.InferFromPrefixDecoratorName:  true, // internal/sensitivity (root default)
	"auditIgnorePaths":                        true, // internal/cli/commands/audit.go (collectAuditRefinement)
	"auditIgnoreKeys":                         true, // internal/cli/commands/audit.go (collectAuditRefinement)
	"auditExtraPatterns":                      true, // internal/cli/commands/audit.go (collectAuditRefinement)
}

// builtinItemDecorators lists the item decorator names golock's
// subsystems consume (enumerated from the consuming code —
// docs/tasks/E10S1.log.md); matching is case-insensitive.
var builtinItemDecorators = map[string]bool{
	sensitivity.TypeDecoratorName:     true, // internal/sensitivity, internal/freeze
	"required":                        true, // internal/freeze/boot.go
	errs.SensitiveDecoratorName:       true, // internal/errs/secrets.go
	sensitivity.PublicDecoratorName:   true, // internal/sensitivity
	sensitivity.InternalDecoratorName: true, // internal/sensitivity
	"tag":                             true, // internal/filter (hasTag)
	"dynamic":                         true, // internal/freeze/boot.go (dynamicDecoratorName)
	envspec.PlaceholderDecoratorName:  true, // internal/proxy (item form)
	envspec.ProxyDecoratorName:        true, // internal/proxy (item form: attached rule)
	"auditIgnore":                     true, // internal/cli/commands/audit.go (hasAuditIgnore)
	"currentEnv":                      true, // internal/freeze/boot.go (hasCurrentEnvDecorator, matched case-insensitively)
}
