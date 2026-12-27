// E10S2: plugin declaration + init lifecycle — the @plugin(<name>)
// declaration, the @init<Plugin>(...) init decorators and the per-id
// instances resolvers select from.
//
// Declare scans a loaded Config for declarations and init decorators and
// validates them against the registry (abort-on-error: an unknown plugin
// name, an init decorator whose plugin is not declared, a malformed
// decorator or a failing init-decorator validator fails the whole
// declaration — no partial activation). The Declaration's Apply* methods
// drain the declared plugins' contributions into the subsystem targets
// through the E10S1 seams, pre-checked so a collision aborts the whole
// apply (nothing half-wired). Instantiate resolves the init arguments
// ($ITEM references, forEnv(...) segmentation) into the instances; the
// Activation selects them by id (explicit) or by the deterministic
// current-environment default.

package plugin

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/ripmav/golock/internal/codegen"
	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/resolve"
	"github.com/ripmav/golock/internal/typeconv"
)

const (
	// pluginDecoratorName is the root decorator declaring a compiled-in
	// plugin: @plugin(<name>).
	pluginDecoratorName = "plugin"

	// initDecoratorPrefix marks the init decorator family in the root
	// position (@init<Plugin>(...)); a root decorator name starting with
	// it belongs to the family — the codegen "generate" prefix precedent.
	initDecoratorPrefix = "init"

	// defaultInstanceID is the instance id of an init decorator without
	// an explicit id= argument (the documented default).
	defaultInstanceID = "default"

	// initArgIDKey is the reserved init argument naming the instance.
	initArgIDKey = "id"

	// forEnvFuncName is the init-argument value form forEnv(<env>): the
	// argument is set (to "true") only in the named environment.
	forEnvFuncName = "forEnv"

	// gatedFlagValue is the value a forEnv-gated argument carries when
	// its environment is active.
	gatedFlagValue = "true"
)

// Declaration is the validated plugin declaration of one load: the
// @plugin(...) names declared project-globally plus the parsed
// @init<Plugin>(...) decorators of the declared plugins. Built by
// Declare; immutable afterwards.
type Declaration struct {
	reg         *Registry
	declared    []string
	declaredSet map[string]bool
	inits       []initSpec
	currentEnv  string
}

// initSpec is one parsed @init<Plugin> decorator.
type initSpec struct {
	plugin    string
	decorator string
	id        string
	args      []initArg
	file      string
	line      int
}

// initArg is one init argument; exactly one of value/ref/env is set.
type initArg struct {
	key   string
	value string // literal value (the non-recommended path for reference-able args)
	ref   string // $ITEM reference target (the schema item key)
	env   string // forEnv target environment (gated flag, set when active)
}

// Declare scans the root decorators of cfg for @plugin(<name>)
// declarations and @init<Plugin>(...) init decorators and validates them
// against r (abort-on-error): an unknown plugin name, an init decorator
// whose plugin is not declared, a malformed decorator or a failing
// init-decorator validator fails the whole declaration — no partial
// activation.
//
// Declaration is project-global (varlock semantics): one @plugin()
// declaration anywhere in the project's schema files suffices, and
// several files declaring the same plugin still produce one activation
// (the duplicate is idempotent). Files are visited in processing order,
// decorators in source order (the @currentEnv scan precedent); the init
// pass runs after the complete declaration set is known, so an init
// decorator may precede its @plugin() in file order. The current
// environment (cfg.CurrentEnv, resolved from @currentEnv/--env at load
// time) is captured for the forEnv(...) segmentation; an empty
// environment activates no gated argument.
//
// There is no version argument on @plugin(): the compiled registry holds
// exactly one version per plugin, so duplicate declarations are always
// same-version (ADR 0003 direction (a)).
func Declare(cfg *load.Config, r *Registry) (*Declaration, error) {
	if cfg == nil {
		return nil, fmt.Errorf("plugin: nil config")
	}
	if r == nil {
		return nil, fmt.Errorf("plugin: nil registry")
	}
	d := &Declaration{reg: r, currentEnv: cfg.CurrentEnv, declaredSet: map[string]bool{}}

	for _, path := range cfg.Files {
		for _, dec := range cfg.RootDecorators[path] {
			if dec == nil || dec.Name != pluginDecoratorName {
				continue
			}
			name, err := parsePluginDeclaration(dec, path)
			if err != nil {
				return nil, err
			}
			if !d.reg.hasPluginName(name) {
				return nil, d.unknownPluginErr(name, path, dec.Position.Line)
			}
			if d.declaredSet[name] {
				continue // duplicate declaration: idempotent, one activation
			}
			d.declaredSet[name] = true
			d.declared = append(d.declared, name)
		}
	}
	slices.Sort(d.declared)

	for _, path := range cfg.Files {
		for _, dec := range cfg.RootDecorators[path] {
			if dec == nil || !isInitDecoratorName(dec.Name) {
				continue
			}
			spec, err := d.parseInitDecorator(dec, path)
			if err != nil {
				return nil, err
			}
			if err := d.addInit(spec); err != nil {
				return nil, err
			}
		}
	}
	return d, nil
}

// Declared lists the declared plugin names, sorted.
func (d *Declaration) Declared() []string { return slices.Clone(d.declared) }

// ActiveSet returns a copy of the declared plugin set (the
// StandardVarWarnings scoping input).
func (d *Declaration) ActiveSet() map[string]bool { return maps.Clone(d.declaredSet) }

// parsePluginDeclaration validates the @plugin(...) form: a call with
// exactly one bare positional token (the house convention per
// domain(idna) — no quotes, no whitespace, no version argument).
func parsePluginDeclaration(dec *envspec.Decorator, path string) (string, error) {
	if dec.Kind != envspec.DecoratorCall {
		return "", fmt.Errorf("plugin: @plugin at %s:%d: requires a plugin name: @plugin(<name>)", path, dec.Position.Line)
	}
	raw := strings.TrimSpace(dec.Raw)
	if raw == "" {
		return "", fmt.Errorf("plugin: @plugin at %s:%d: requires a plugin name: @plugin(<name>)", path, dec.Position.Line)
	}
	if strings.ContainsAny(raw, " \t\r\n\"'(),{}=:`") {
		return "", fmt.Errorf("plugin: @plugin at %s:%d: takes exactly one bare plugin name (got %q)", path, dec.Position.Line, dec.Raw)
	}
	return raw, nil
}

// unknownPluginErr names the unknown plugin and shows the registered
// names — how to see what the binary provides.
func (d *Declaration) unknownPluginErr(name, path string, line int) error {
	names := d.reg.Names()
	if len(names) == 0 {
		return fmt.Errorf("plugin: @plugin(%q) at %s:%d: unknown plugin %q; no plugins are registered", name, path, line, name)
	}
	return fmt.Errorf("plugin: @plugin(%q) at %s:%d: unknown plugin %q; registered plugins: %s", name, path, line, name, strings.Join(names, ", "))
}

func isInitDecoratorName(name string) bool {
	return strings.HasPrefix(name, initDecoratorPrefix) && len(name) > len(initDecoratorPrefix)
}

// parseInitDecorator validates one @init<Plugin> decorator: the owning
// plugin must be declared, the decorator must be a call with key=value
// arguments, the owner's registered validator runs (plugin-side policy,
// e.g. the sensitive-argument reference requirement), and the arguments
// parse into an instance id plus literal/reference/forEnv-gated values.
func (d *Declaration) parseInitDecorator(dec *envspec.Decorator, path string) (initSpec, error) {
	owner, validate, ok := d.reg.rootDecoratorOwner(dec.Name)
	if !ok {
		return initSpec{}, fmt.Errorf("plugin: @%s at %s:%d: unknown init decorator (no plugin provides it)", dec.Name, path, dec.Position.Line)
	}
	if !d.declaredSet[owner] {
		return initSpec{}, fmt.Errorf("plugin: @%s at %s:%d: plugin %q is not declared; add @plugin(%s) to declare it", dec.Name, path, dec.Position.Line, owner, owner)
	}
	if dec.Kind != envspec.DecoratorCall {
		return initSpec{}, fmt.Errorf("plugin: @%s at %s:%d: init decorators take key=value arguments: @%s(id=%s, token=$ITEM)", dec.Name, path, dec.Position.Line, dec.Name, defaultInstanceID)
	}
	if validate != nil {
		if err := validate(dec); err != nil {
			return initSpec{}, fmt.Errorf("plugin: init decorator @%s at %s:%d: %w", dec.Name, path, dec.Position.Line, err)
		}
	}

	spec := initSpec{plugin: owner, decorator: dec.Name, id: defaultInstanceID, file: path, line: dec.Position.Line}
	args, err := parseInitArgs(dec.Raw)
	if err != nil {
		return initSpec{}, fmt.Errorf("plugin: @%s at %s:%d: %w", dec.Name, path, dec.Position.Line, err)
	}
	for _, a := range args {
		if a.key == initArgIDKey {
			if a.ref != "" || a.env != "" || a.value == "" {
				return initSpec{}, fmt.Errorf("plugin: @%s at %s:%d: argument id= must be a bare, non-empty instance name", dec.Name, path, dec.Position.Line)
			}
			spec.id = a.value
			continue
		}
		spec.args = append(spec.args, a)
	}
	return spec, nil
}

// parseInitArgs splits the raw argument list into arguments: top-level
// commas separate (nesting-aware), each argument is key=value. The value
// forms: forEnv(<env>) — an environment-gated flag; $ITEM — a reference
// to a schema item; anything else — a literal value (verbatim, spaces
// trimmed; the inline-literal path is the plugin's call — see the
// sensitive-argument policy of the init validator).
func parseInitArgs(raw string) ([]initArg, error) {
	var args []initArg
	seen := map[string]bool{}
	for _, part := range splitTopLevel(raw, ',') {
		part = strings.TrimSpace(part)
		if part == "" {
			continue // tolerate an empty trailing slot ("a=1,")
		}
		key, value, ok := strings.Cut(part, "=")
		if !ok {
			return nil, fmt.Errorf("argument %q: expected key=value", part)
		}
		key = strings.TrimSpace(key)
		if !envspec.ValidateDecoratorName(key) {
			return nil, fmt.Errorf("argument %q: invalid argument name (grammar [a-zA-Z][a-zA-Z0-9_]*)", key)
		}
		if seen[key] {
			return nil, fmt.Errorf("duplicate argument %q", key)
		}
		seen[key] = true
		a, err := parseInitArgValue(key, strings.TrimSpace(value))
		if err != nil {
			return nil, err
		}
		args = append(args, a)
	}
	return args, nil
}

func parseInitArgValue(key, value string) (initArg, error) {
	if strings.HasPrefix(value, forEnvFuncName+"(") {
		if !strings.HasSuffix(value, ")") {
			return initArg{}, fmt.Errorf("argument %q: forEnv( needs a closing ')'", key)
		}
		env := value[len(forEnvFuncName)+1 : len(value)-1]
		if env == "" || strings.ContainsAny(env, " \t\r\n()") {
			return initArg{}, fmt.Errorf("argument %q: forEnv(<env>) needs a bare environment name", key)
		}
		return initArg{key: key, env: env}, nil
	}
	if strings.HasPrefix(value, "$") {
		ref := value[1:]
		if !validItemKey(ref) {
			return initArg{}, fmt.Errorf("argument %q: $%s is not a valid item reference (grammar [A-Za-z_][A-Za-z0-9_]*)", key, ref)
		}
		return initArg{key: key, ref: ref}, nil
	}
	return initArg{key: key, value: value}, nil
}

// splitTopLevel splits s on sep outside of (), [] and {} nesting.
func splitTopLevel(s string, sep byte) []string {
	var parts []string
	depth := 0
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case sep:
			if depth == 0 {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, s[start:])
}

// validItemKey reports whether key matches the envspec item-key grammar
// ([A-Za-z_][A-Za-z0-9_]*; the parser's scanKey rules).
func validItemKey(key string) bool {
	if key == "" || !isItemKeyStart(key[0]) {
		return false
	}
	for i := 1; i < len(key); i++ {
		if !isItemKeyChar(key[i]) {
			return false
		}
	}
	return true
}

func isItemKeyStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isItemKeyChar(c byte) bool {
	return isItemKeyStart(c) || (c >= '0' && c <= '9')
}

// addInit records one init spec; the same (plugin, id) twice is
// idempotent when the arguments are identical (a decorator repeated
// across files), a conflict otherwise.
func (d *Declaration) addInit(spec initSpec) error {
	for _, existing := range d.inits {
		if existing.plugin != spec.plugin || existing.id != spec.id {
			continue
		}
		if initSpecsEqual(existing, spec) {
			return nil
		}
		return fmt.Errorf("plugin: plugin %q: init decorator @%s at %s:%d conflicts with the one at %s:%d (same id %q, different arguments)", spec.plugin, spec.decorator, spec.file, spec.line, existing.file, existing.line, spec.id)
	}
	d.inits = append(d.inits, spec)
	return nil
}

// initSpecsEqual compares two specs by their argument forms (order-
// independent): the same keys with the same literal/reference/gated form.
func initSpecsEqual(a, b initSpec) bool {
	if len(a.args) != len(b.args) {
		return false
	}
	am := make(map[string]string, len(a.args))
	for _, arg := range a.args {
		am[arg.key] = arg.form()
	}
	for _, arg := range b.args {
		want, ok := am[arg.key]
		if !ok || want != arg.form() {
			return false
		}
	}
	return true
}

func (a initArg) form() string {
	switch {
	case a.env != "":
		return "forEnv(" + a.env + ")"
	case a.ref != "":
		return "$" + a.ref
	default:
		return a.value
	}
}

// namedContrib is one contribution snapshot with its owner plugin.
type namedContrib[T any] struct {
	name    string
	plugin  string
	contrib T
}

// snapshotContribs copies the contributions of the active plugins (a
// nil active set admits every plugin), sorted by name (deterministic).
func snapshotContribs[T any](m map[string]entry[T], active map[string]bool) []namedContrib[T] {
	out := make([]namedContrib[T], 0, len(m))
	for name, e := range m {
		if active == nil || active[e.plugin] {
			out = append(out, namedContrib[T]{name: name, plugin: e.plugin, contrib: e.contrib})
		}
	}
	slices.SortFunc(out, func(a, b namedContrib[T]) int { return strings.Compare(a.name, b.name) })
	return out
}

// ApplyResolvers drains the declared plugins' resolver contributions into
// eng (the E10S1 Apply seam, scoped to the declaration). The names are
// pre-checked against the engine, so a collision aborts the whole apply —
// nothing is half-wired (E10S1 bug-review constraint 2).
func (d *Declaration) ApplyResolvers(eng *resolve.Engine) error {
	if eng == nil {
		return fmt.Errorf("plugin: nil resolve engine")
	}
	d.reg.mu.RLock()
	entries := snapshotContribs(d.reg.resolvers, d.declaredSet)
	d.reg.mu.RUnlock()

	for _, e := range entries {
		if eng.HasResolver(e.name) {
			return fmt.Errorf("plugin: resolver %q (plugin %q) is already registered in the engine; activation aborted, nothing applied", e.name, e.plugin)
		}
	}
	for _, e := range entries {
		if err := eng.RegisterContrib(e.name, e.contrib); err != nil {
			return fmt.Errorf("plugin: resolver %q: %w", e.name, err)
		}
	}
	return nil
}

// ApplyTypes drains the declared plugins' data type contributions into
// reg (the typeconv seam), with the same pre-checked abort-on-error.
func (d *Declaration) ApplyTypes(reg *typeconv.Registry) error {
	if reg == nil {
		return fmt.Errorf("plugin: nil typeconv registry")
	}
	d.reg.mu.RLock()
	entries := snapshotContribs(d.reg.dataTypes, d.declaredSet)
	d.reg.mu.RUnlock()

	for _, e := range entries {
		if reg.Has(e.name) {
			return fmt.Errorf("plugin: data type %q (plugin %q) is already registered; activation aborted, nothing applied", e.name, e.plugin)
		}
	}
	for _, e := range entries {
		if err := reg.Register(e.name, e.contrib); err != nil {
			return fmt.Errorf("plugin: data type %q: %w", e.name, err)
		}
	}
	return nil
}

// ApplyEmitters drains the declared plugins' codegen generator
// contributions into reg (the codegen seam), with the same pre-checked
// abort-on-error.
func (d *Declaration) ApplyEmitters(reg *codegen.Registry) error {
	if reg == nil {
		return fmt.Errorf("plugin: nil codegen registry")
	}
	d.reg.mu.RLock()
	entries := snapshotContribs(d.reg.emitters, d.declaredSet)
	d.reg.mu.RUnlock()

	for _, e := range entries {
		if _, dup := reg.Lookup(e.name); dup {
			return fmt.Errorf("plugin: codegen emitter %q (plugin %q) is already registered; activation aborted, nothing applied", e.name, e.plugin)
		}
	}
	for _, e := range entries {
		if err := reg.Register(e.contrib); err != nil {
			return fmt.Errorf("plugin: codegen emitter %q: %w", e.name, err)
		}
	}
	return nil
}

// ItemLookup resolves one $ITEM init-argument reference; the wiring
// passes a pre-resolution lookup over the referenced item's schema
// graph (base resolvers only — process.env, schema items and GOLOCK_*
// builtins resolve; plugin resolvers, golock() and cache() are not
// available here); an error fails the instantiation.
type ItemLookup func(item string) (string, error)

// Instantiate creates the plugin instances of the declaration: each init
// decorator becomes one instance keyed by (plugin, id); forEnv(...)
// arguments are segmented by the current environment captured at Declare;
// $ITEM references resolve through lookup (the referenced item's value is
// resolved and handed to the instance — the reference, not a literal
// secret, is what the schema holds). Any lookup failure fails the whole
// instantiation (abort-on-error).
func (d *Declaration) Instantiate(lookup ItemLookup) (*Activation, error) {
	if lookup == nil {
		return nil, fmt.Errorf("plugin: nil item lookup")
	}
	act := &Activation{decl: d, instances: map[string]map[string]*Instance{}}
	for _, spec := range d.inits {
		config := make(map[string]string, len(spec.args))
		gated := make(map[string]bool)
		for _, a := range spec.args {
			switch {
			case a.env != "":
				gated[a.env] = true
				if a.env == d.currentEnv {
					config[a.key] = gatedFlagValue
				}
			case a.ref != "":
				v, err := lookup(a.ref)
				if err != nil {
					return nil, fmt.Errorf("plugin: init decorator @%s (plugin %q, id %q) at %s:%d: argument %s=$%s: %w", spec.decorator, spec.plugin, spec.id, spec.file, spec.line, a.key, a.ref, err)
				}
				config[a.key] = v
			default:
				config[a.key] = a.value
			}
		}
		cache, err := d.reg.Cache(spec.plugin)
		if err != nil {
			return nil, err // declared ⇒ registered; cannot happen
		}
		bucket := act.instances[spec.plugin]
		if bucket == nil {
			bucket = map[string]*Instance{}
			act.instances[spec.plugin] = bucket
		}
		bucket[spec.id] = &Instance{
			Plugin:     spec.plugin,
			ID:         spec.id,
			config:     config,
			gatedEnvs:  gated,
			cache:      cache,
			currentEnv: d.currentEnv,
		}
	}
	return act, nil
}

// SetActivation records the load's activation for the registry's
// instance-aware resolver contributions (E10S3, the activation seam):
// the load wiring calls it once per load after Instantiate and before
// resolution — abort-on-error: a failed instantiation must fail the
// load before any activation is recorded. A nil activation clears it.
// One registry serves one load at a time (the CLI loads once per
// process; tests inject their own registry); resolvers read the
// activation concurrently during Resolve (mutex-guarded).
func (r *Registry) SetActivation(a *Activation) {
	r.mu.Lock()
	r.activation = a
	r.mu.Unlock()
}

// Activation returns the activation recorded by SetActivation, or nil
// when none is recorded (the frozen path never records one). A resolver
// contribution reading nil must fail loudly — its plugin was called
// without an instantiation.
func (r *Registry) Activation() *Activation {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.activation
}

// Activation is the instance state of one load: the plugin instances
// created by the declaration's init decorators, keyed by plugin and
// instance id.
type Activation struct {
	decl      *Declaration
	instances map[string]map[string]*Instance
}

// Declared lists the declared plugin names, sorted.
func (a *Activation) Declared() []string { return a.decl.Declared() }

// Instance returns the instance of pluginName with the given id; a
// missing instance is an error naming the plugin, the id and the ids the
// plugin has.
func (a *Activation) Instance(pluginName, id string) (*Instance, error) {
	bucket := a.instances[pluginName]
	if inst, ok := bucket[id]; ok {
		return inst, nil
	}
	ids := sortedInstanceIDs(bucket)
	if len(ids) == 0 {
		return nil, fmt.Errorf("plugin: plugin %q: no instance with id %q (the plugin declares no instances)", pluginName, id)
	}
	return nil, fmt.Errorf("plugin: plugin %q: no instance with id %q (instances: %s)", pluginName, id, strings.Join(ids, ", "))
}

// DefaultInstance picks the instance for the current environment: an
// instance matches when it carries no forEnv(...) argument or one gated
// for the current environment. Exactly one match is the deterministic
// default; zero matches (missing) or several (ambiguous) are loud errors.
func (a *Activation) DefaultInstance(pluginName string) (*Instance, error) {
	bucket := a.instances[pluginName]
	env := a.decl.currentEnv
	var matches []string
	for id, inst := range bucket {
		if len(inst.gatedEnvs) == 0 || inst.gatedEnvs[env] {
			matches = append(matches, id)
		}
	}
	slices.Sort(matches)
	switch len(matches) {
	case 1:
		return bucket[matches[0]], nil
	case 0:
		ids := sortedInstanceIDs(bucket)
		if len(ids) == 0 {
			return nil, fmt.Errorf("plugin: plugin %q: no instance matches the current environment %q (the plugin declares no instances)", pluginName, env)
		}
		return nil, fmt.Errorf("plugin: plugin %q: no instance matches the current environment %q (instances: %s; select one by id)", pluginName, env, strings.Join(ids, ", "))
	default:
		return nil, fmt.Errorf("plugin: plugin %q: instances %s all match the current environment %q; select one by id", pluginName, strings.Join(matches, ", "), env)
	}
}

func sortedInstanceIDs(bucket map[string]*Instance) []string {
	ids := make([]string, 0, len(bucket))
	for id := range bucket {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// Instance is one plugin instance: the resolved configuration of one
// @init<Plugin>(...) decorator, keyed by id. Its cache is the plugin's
// E10S1 scoped cache; instance state lives on the instance.
type Instance struct {
	Plugin string
	ID     string

	config     map[string]string
	gatedEnvs  map[string]bool
	cache      *Cache
	currentEnv string
}

// Get returns one configuration value.
func (i *Instance) Get(key string) (string, bool) {
	v, ok := i.config[key]
	return v, ok
}

// Config returns a copy of the instance configuration.
func (i *Instance) Config() map[string]string { return maps.Clone(i.config) }

// CurrentEnv returns the environment the instance was instantiated for
// (the load's resolved current environment; empty when none was selected).
func (i *Instance) CurrentEnv() string { return i.currentEnv }

// Cache returns the plugin's scoped value cache (the E10S1 seam).
func (i *Instance) Cache() *Cache { return i.cache }

// hasPluginName reports whether the plugin is registered.
func (r *Registry) hasPluginName(name string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.hasPluginLocked(name)
}

// rootDecoratorOwner returns the owning plugin and validator of a root
// decorator contribution.
func (r *Registry) rootDecoratorOwner(name string) (string, DecoratorValidator, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.rootDecs[name]
	if !ok {
		return "", nil, false
	}
	return e.plugin, e.contrib, true
}
