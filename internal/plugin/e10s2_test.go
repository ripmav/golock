package plugin

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ripmav/golock/internal/codegen"
	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/resolve"
	"github.com/ripmav/golock/internal/typeconv"
)

// The E10S2 tests (WP E10S2 acceptance + wiring constraints): the E10S1
// test plugin extended for E10S2 — same package, test-only. The test
// plugin "e10s2echo" carries an init decorator (with the sensitive-
// argument reference policy), standardVars (warning scoping) and an
// instance-selecting resolver.

const (
	e10s2Plugin    = "e10s2echo"
	e10s2InitDec   = "initE10s2echo"
	e10s2ConfRes   = "e10s2echoconf"
	e10s2SecretArg = "token" // sensitive: reference-only (the validator enforces)
	e10s2StdVar    = "E10S2ECHO_TOKEN"
)

// newE10s2Registry registers the E10S2 test plugin and returns it with
// the activation holder the instance-aware resolver reads.
func newE10s2Registry(t *testing.T) (*Registry, *e10s2ActivationHolder) {
	t.Helper()
	r := NewRegistry()
	must(t, r.Register(Plugin{Name: e10s2Plugin, Version: "1.0.0"}))
	must(t, r.RegisterRootDecorator(e10s2Plugin, e10s2InitDec, e10s2InitValidate))
	must(t, r.SetStandardVars(e10s2Plugin, e10s2StdVar))
	holder := &e10s2ActivationHolder{}
	must(t, r.RegisterResolver(e10s2Plugin, e10s2ConfRes, e10s2ConfResolver{holder: holder}))
	return r, holder
}

// e10s2InitValidate is the test plugin's init-decorator policy: the
// token argument is sensitive and must be a reference ($ITEM), never an
// inline literal (the E10S2 reference-handoff deliverable; the
// plugin-side sensitive-argument declaration generalises in E10S3).
func e10s2InitValidate(d *envspec.Decorator) error {
	for _, part := range splitTopLevel(d.Raw, ',') {
		part = strings.TrimSpace(part)
		key, value, ok := strings.Cut(part, "=")
		if !ok {
			continue // the generic parser reports the malformed argument
		}
		if strings.TrimSpace(key) != e10s2SecretArg {
			continue
		}
		if !strings.HasPrefix(strings.TrimSpace(value), "$") {
			return fmt.Errorf("%s: argument %q is sensitive; pass a reference ($ITEM), not an inline literal", e10s2InitDec, e10s2SecretArg)
		}
	}
	return nil
}

// e10s2ActivationHolder carries the activation to the instance-aware
// resolver: the resolver is registered before any activation exists, the
// wiring sets it after instantiation (a test-only stand-in for the
// product seam the first-party plugins arrive with, E10S3).
type e10s2ActivationHolder struct {
	mu  sync.Mutex
	act *Activation
}

func (h *e10s2ActivationHolder) set(a *Activation) {
	h.mu.Lock()
	h.act = a
	h.mu.Unlock()
}

func (h *e10s2ActivationHolder) get() *Activation {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.act
}

// e10s2ConfResolver picks the instance by id (e10s2echoconf(id=...)) or
// by the deterministic default and reports the instance configuration —
// the sensitive token as "set"/"unset", never its value.
type e10s2ConfResolver struct{ holder *e10s2ActivationHolder }

func (e10s2ConfResolver) Process(_ string, ex envspec.Expr, _ func(string)) error {
	if len(ex.Args) > 1 {
		return errors.New("e10s2echoconf: takes at most one argument")
	}
	if len(ex.Args) == 1 {
		a := ex.Args[0]
		if a.Kind != envspec.ExprObject || len(a.Entries) != 1 || a.Entries[0].Key != initArgIDKey {
			return errors.New("e10s2echoconf: takes an optional named argument id=...")
		}
	}
	return nil
}

func (e e10s2ConfResolver) Resolve(s *resolve.Scope, ex envspec.Expr, depth int) (string, error) {
	act := e.holder.get()
	if act == nil {
		return "", errors.New("e10s2echoconf: no activation (the wiring must instantiate before resolving)")
	}
	id := ""
	if len(ex.Args) == 1 {
		v, err := s.Eval(ex.Args[0].Entries[0].Value, depth+1)
		if err != nil {
			return "", err
		}
		id = v
	}
	var inst *Instance
	var err error
	if id != "" {
		inst, err = act.Instance(e10s2Plugin, id)
	} else {
		inst, err = act.DefaultInstance(e10s2Plugin)
	}
	if err != nil {
		return "", err
	}
	parts := []string{"id=" + inst.ID}
	cfg := inst.Config()
	keys := make([]string, 0, len(cfg))
	for k := range cfg {
		if k == e10s2SecretArg {
			continue
		}
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		parts = append(parts, k+"="+cfg[k])
	}
	if _, ok := inst.Get(e10s2SecretArg); ok {
		parts = append(parts, "token=set")
	} else {
		parts = append(parts, "token=unset")
	}
	return strings.Join(parts, " "), nil
}

// --- the real load/resolve pipeline helpers --------------------------

// runE10S2Pipeline runs the real load/resolve path: load.Load → Declare
// → engine with the declared resolvers applied → Resolve → Instantiate
// (item references resolve through the resolved values, the wiring's
// lookup shape).
func runE10S2Pipeline(t *testing.T, dir string, r *Registry, opts load.LoadOptions) (*Activation, *resolve.Engine, *load.Config) {
	t.Helper()
	cfg, err := load.Load(dir, opts)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	decl, err := Declare(cfg, r)
	if err != nil {
		t.Fatalf("Declare: %v", err)
	}
	eng := resolve.NewEngine()
	if err := decl.ApplyResolvers(eng); err != nil {
		t.Fatalf("ApplyResolvers: %v", err)
	}
	res, err := eng.Resolve(cfg)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	act, err := decl.Instantiate(resultLookup(res))
	if err != nil {
		t.Fatalf("Instantiate: %v", err)
	}
	return act, eng, cfg
}

// resultLookup resolves $ITEM init references through the resolved
// values (the commands wiring uses the same shape plus process.env).
func resultLookup(res resolve.Result) ItemLookup {
	return func(item string) (string, error) {
		if v, ok := res[item]; ok {
			return v, nil
		}
		return "", fmt.Errorf("unknown schema item %q", item)
	}
}

func writeSchemaFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

// initTestConfig builds a load.Config from decorator-only source (the
// declaration tests need root decorators, not items).
func initTestConfig(t *testing.T, src string) *load.Config {
	t.Helper()
	file, err := envspec.Parse(src)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return &load.Config{
		Files:          []string{".env.schema"},
		RootDecorators: map[string][]*envspec.Decorator{".env.schema": file.RootDecorators},
	}
}

// --- acceptance 1: double declaration ---------------------------------

// TestE10S2AcceptanceDoubleDeclaration: declaring the same plugin twice
// is OK/idempotent — one activation, no duplicate wiring or warnings; a
// conflicting duplicate init decorator is a loud error.
func TestE10S2AcceptanceDoubleDeclaration(t *testing.T) {
	t.Parallel()
	r, _ := newE10s2Registry(t)
	dir := t.TempDir()
	writeSchemaFile(t, dir, ".env.schema", "# @plugin(e10s2echo)\n\n# @initE10s2echo(id=main, token=$E10S2_ITEM)\nE10S2_ITEM=abc\n")
	writeSchemaFile(t, dir, ".env", "# @plugin(e10s2echo)\n\n# @initE10s2echo(id=main, token=$E10S2_ITEM)\n")

	cfg, err := load.Load(dir, load.LoadOptions{})
	must(t, err)
	decl, err := Declare(cfg, r)
	must(t, err)

	if got := decl.Declared(); !slices.Equal(got, []string{e10s2Plugin}) {
		t.Errorf("Declared() = %v, want the single plugin (two declarations, one activation)", got)
	}
	// No double warnings: the scoped set warns once per unwired var.
	warnings := r.StandardVarWarnings(func(string) (string, bool) { return "", false }, decl.ActiveSet())
	if len(warnings) != 1 || !strings.Contains(warnings[0].Error(), e10s2StdVar) {
		t.Errorf("warnings = %v, want exactly the one %s warning", warnings, e10s2StdVar)
	}
	// No duplicate wiring: the identical duplicate init stays one instance.
	act, err := decl.Instantiate(resultLookup(resolve.Result{"E10S2_ITEM": "abc"}))
	must(t, err)
	inst, err := act.Instance(e10s2Plugin, "main")
	must(t, err)
	if v, _ := inst.Get(e10s2SecretArg); v != "abc" {
		t.Errorf("instance token = %q, want abc", v)
	}

	// A conflicting duplicate (same id, different arguments) is loud.
	writeSchemaFile(t, dir, ".env.local", "# @initE10s2echo(id=main, token=$E10S2_ITEM, extra=1)\n")
	cfg2, err := load.Load(dir, load.LoadOptions{})
	must(t, err)
	_, err = Declare(cfg2, r)
	if err == nil || !strings.Contains(err.Error(), "conflicts") {
		t.Errorf("conflicting duplicate: got %v, want an error naming the conflict", err)
	}
}

// --- acceptance 2: init with forEnv(...) ------------------------------

// TestE10S2AcceptanceInitForEnv: init decorators create instances;
// forEnv(env) segments configuration per environment; multiple instances
// with distinct ids coexist.
func TestE10S2AcceptanceInitForEnv(t *testing.T) {
	t.Parallel()
	const schema = "# @plugin(e10s2echo)\n" +
		"# @initE10s2echo(id=dev, token=$E10S2_ITEM, allowAppAuth=forEnv(dev))\n" +
		"# @initE10s2echo(id=prod, token=$E10S2_ITEM, allowAppAuth=forEnv(prod))\n" +
		"\nE10S2_ITEM=shared\n"

	tests := []struct {
		env          string
		wantDevFlag  bool
		wantProdFlag bool
	}{
		{env: "dev", wantDevFlag: true},
		{env: "prod", wantProdFlag: true},
	}
	for _, tt := range tests {
		t.Run(tt.env, func(t *testing.T) {
			t.Parallel()
			r, _ := newE10s2Registry(t)
			dir := t.TempDir()
			writeSchemaFile(t, dir, ".env.schema", schema)

			act, _, cfg := runE10S2Pipeline(t, dir, r, load.LoadOptions{Env: tt.env})
			if cfg.CurrentEnv != tt.env {
				t.Fatalf("CurrentEnv = %q, want %q (the forEnv mapping input)", cfg.CurrentEnv, tt.env)
			}
			// Multiple instances with distinct ids coexist.
			dev, err := act.Instance(e10s2Plugin, "dev")
			must(t, err)
			prod, err := act.Instance(e10s2Plugin, "prod")
			must(t, err)

			// Different environment → different instance configuration.
			devFlag, devHas := dev.Get("allowAppAuth")
			if devHas != tt.wantDevFlag || (devHas && devFlag != "true") {
				t.Errorf("dev instance allowAppAuth = (%q, %v), want present=%v with value true", devFlag, devHas, tt.wantDevFlag)
			}
			prodFlag, prodHas := prod.Get("allowAppAuth")
			if prodHas != tt.wantProdFlag || (prodHas && prodFlag != "true") {
				t.Errorf("prod instance allowAppAuth = (%q, %v), want present=%v with value true", prodFlag, prodHas, tt.wantProdFlag)
			}
			// The reference handoff works in both instances.
			for _, inst := range []*Instance{dev, prod} {
				if v, _ := inst.Get(e10s2SecretArg); v != "shared" {
					t.Errorf("instance %s token = %q, want shared", inst.ID, v)
				}
			}
		})
	}
}

// --- acceptance 3: reference handoff ----------------------------------

// TestE10S2AcceptanceReferenceHandoff: the init argument's $ITEM
// reference resolves to the referenced item's resolved value and is
// handed to the instance; the schema holds the reference, not the secret.
func TestE10S2AcceptanceReferenceHandoff(t *testing.T) {
	t.Parallel()
	r, _ := newE10s2Registry(t)
	dir := t.TempDir()
	writeSchemaFile(t, dir, ".env.schema",
		"# @plugin(e10s2echo)\n"+
			"# @initE10s2echo(id=dev, token=$E10S2_SECRET)\n"+
			"\nE10S2_SECRET=${E10S2_RAW}\n")
	writeSchemaFile(t, dir, ".env", "E10S2_RAW=hunter2-resolved\n")

	act, _, _ := runE10S2Pipeline(t, dir, r, load.LoadOptions{})
	inst, err := act.Instance(e10s2Plugin, "dev")
	must(t, err)
	if v, _ := inst.Get(e10s2SecretArg); v != "hunter2-resolved" {
		t.Errorf("instance token = %q, want the RESOLVED item value (not the raw ${...} form)", v)
	}

	// The schema holds the reference, not the literal secret.
	data, err := os.ReadFile(filepath.Join(dir, ".env.schema"))
	must(t, err)
	if !strings.Contains(string(data), "$E10S2_SECRET") {
		t.Error("the schema does not carry the $E10S2_SECRET reference")
	}
	if strings.Contains(string(data), "hunter2-resolved") {
		t.Error("the schema leaks the resolved secret (the reference handoff is broken)")
	}

	// An inline literal for the sensitive argument is rejected (the
	// test plugin's policy): the reference is the path.
	badDir := t.TempDir()
	writeSchemaFile(t, badDir, ".env.schema",
		"# @plugin(e10s2echo)\n"+
			"# @initE10s2echo(id=dev, token=hunter2-literal)\n"+
			"\nE10S2_SECRET=x\n")
	badCfg, err := load.Load(badDir, load.LoadOptions{})
	must(t, err)
	_, err = Declare(badCfg, r)
	if err == nil || !strings.Contains(err.Error(), "sensitive") || !strings.Contains(err.Error(), "$ITEM") {
		t.Errorf("inline literal for the sensitive arg: got %v, want a rejection naming the policy", err)
	}

	// An unknown reference fails the instantiation loudly.
	missDir := t.TempDir()
	writeSchemaFile(t, missDir, ".env.schema",
		"# @plugin(e10s2echo)\n"+
			"# @initE10s2echo(id=dev, token=$MISSING_ITEM)\n"+
			"\nE10S2_SECRET=x\n")
	missCfg, err := load.Load(missDir, load.LoadOptions{})
	must(t, err)
	missDecl, err := Declare(missCfg, r)
	must(t, err)
	_, err = missDecl.Instantiate(resultLookup(resolve.Result{}))
	if err == nil || !strings.Contains(err.Error(), "MISSING_ITEM") || !strings.Contains(err.Error(), e10s2InitDec) {
		t.Errorf("unknown reference: got %v, want an error naming the item and the decorator", err)
	}
}

// --- unknown name ------------------------------------------------------

func TestE10S2UnknownPluginError(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		src   string
		empty bool // register no plugins (the error lists none)
		want  string
		also  string // second substring the error must carry
	}{
		{name: "unknown name lists the registered ones", src: "# @plugin(nosuch)\n\nKEY=v\n", want: `unknown plugin "nosuch"`, also: e10s2Plugin},
		{name: "empty registry says so", src: "# @plugin(nosuch)\n\nKEY=v\n", empty: true, want: "no plugins are registered"},
		{name: "bare form", src: "# @plugin\n\nKEY=v\n", want: "requires a plugin name"},
		{name: "empty call", src: "# @plugin()\n\nKEY=v\n", want: "requires a plugin name"},
		{name: "value form", src: "# @plugin=e10s2echo\n\nKEY=v\n", want: "requires a plugin name"},
		{name: "quoted argument", src: `# @plugin("e10s2echo")` + "\n\nKEY=v\n", want: "bare plugin name"},
		{name: "whitespace in argument", src: "# @plugin(e10s2 echo)\n\nKEY=v\n", want: "bare plugin name"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var r *Registry
			if tt.empty {
				r = NewRegistry()
			} else {
				r, _ = newE10s2Registry(t)
			}
			cfg := initTestConfig(t, tt.src)
			_, err := Declare(cfg, r)
			if err == nil {
				t.Fatalf("Declare: want an error for %q", tt.src)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q does not contain %q", err, tt.want)
			}
			if tt.also != "" && !strings.Contains(err.Error(), tt.also) {
				t.Errorf("error %q does not contain %q", err, tt.also)
			}
		})
	}
}

// --- init decorator validation -----------------------------------------

func TestE10S2InitDecoratorErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		src  string
		want string
	}{
		{name: "no plugin provides it", src: "# @initNope(id=x)\n\nKEY=v\n", want: "unknown init decorator"},
		{name: "plugin not declared", src: "# @initE10s2echo(id=dev, token=$T)\n\nKEY=v\n", want: "not declared"},
		{name: "bare form", src: "# @plugin(e10s2echo)\n# @initE10s2echo\n\nKEY=v\n", want: "key=value arguments"},
		{name: "argument without =", src: "# @plugin(e10s2echo)\n# @initE10s2echo(noequals)\n\nKEY=v\n", want: "expected key=value"},
		{name: "invalid argument name", src: "# @plugin(e10s2echo)\n# @initE10s2echo(1bad=x, token=$T)\n\nKEY=v\n", want: "invalid argument name"},
		{name: "empty reference", src: "# @plugin(e10s2echo)\n# @initE10s2echo(token=$)\n\nKEY=v\n", want: "not a valid item reference"},
		{name: "unclosed forEnv", src: "# @plugin(e10s2echo)\n# @initE10s2echo(flag=forEnv()\n\nKEY=v\n", want: "closing"},
		{name: "empty forEnv", src: "# @plugin(e10s2echo)\n# @initE10s2echo(flag=forEnv())\n\nKEY=v\n", want: "bare environment name"},
		{name: "id as reference", src: "# @plugin(e10s2echo)\n# @initE10s2echo(id=$T, token=$T)\n\nKEY=v\n", want: "bare, non-empty instance name"},
		{name: "empty id", src: "# @plugin(e10s2echo)\n# @initE10s2echo(id=, token=$T)\n\nKEY=v\n", want: "bare, non-empty instance name"},
		{name: "duplicate argument", src: "# @plugin(e10s2echo)\n# @initE10s2echo(token=$T, token=$T2)\n\nKEY=v\n", want: "duplicate argument"},
		{name: "sensitive inline literal", src: "# @plugin(e10s2echo)\n# @initE10s2echo(token=hunter2)\n\nKEY=v\n", want: "sensitive"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r, _ := newE10s2Registry(t)
			cfg := initTestConfig(t, tt.src)
			_, err := Declare(cfg, r)
			if err == nil {
				t.Fatalf("Declare: want an error for %q", tt.src)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q does not contain %q", err, tt.want)
			}
		})
	}
}

// The "not declared" error must point at the fix: @plugin(<owner>).
func TestE10S2UndeclaredInitNamesTheFix(t *testing.T) {
	t.Parallel()
	r, _ := newE10s2Registry(t)
	cfg := initTestConfig(t, "# @initE10s2echo(id=dev, token=$T)\n\nKEY=v\n")
	_, err := Declare(cfg, r)
	if err == nil || !strings.Contains(err.Error(), "@plugin("+e10s2Plugin+")") {
		t.Errorf("error %q does not name the @plugin() fix", err)
	}
}

// --- instance selection -------------------------------------------------

func TestE10S2InstanceSelection(t *testing.T) {
	t.Parallel()
	const schema = "# @plugin(e10s2echo)\n" +
		"# @initE10s2echo(id=dev, token=$T, flag=forEnv(dev))\n" +
		"# @initE10s2echo(id=prod, token=$T, flag=forEnv(prod))\n" +
		"\nT=tok\n"

	tests := []struct {
		name string
		env  string
		base bool // add an unrestricted instance (id=base)
		byID bool // probe Instance(id) instead of DefaultInstance
		want string
		err  bool
	}{
		{name: "default: exactly one match", env: "dev"},
		{name: "default: no match is loud", env: "qa", err: true, want: "no instance matches"},
		{name: "default: several matches are loud", env: "dev", base: true, err: true, want: "select one by id"},
		{name: "by id: missing is loud", env: "dev", byID: true, err: true, want: "no instance with id"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r, _ := newE10s2Registry(t)
			dir := t.TempDir()
			src := schema
			if tt.base {
				src = "# @plugin(e10s2echo)\n# @initE10s2echo(id=base, token=$T)\n" + schema[len("# @plugin(e10s2echo)\n"):]
			}
			writeSchemaFile(t, dir, ".env.schema", src)
			act, _, _ := runE10S2Pipeline(t, dir, r, load.LoadOptions{Env: tt.env})

			if tt.byID {
				_, err := act.Instance(e10s2Plugin, "nope")
				if err == nil || !strings.Contains(err.Error(), "nope") || !strings.Contains(err.Error(), "dev") {
					t.Errorf("Instance(nope): got %v, want an error naming the id and the known ids", err)
				}
				return
			}
			inst, err := act.DefaultInstance(e10s2Plugin)
			if tt.err {
				if err == nil || !strings.Contains(err.Error(), tt.want) {
					t.Fatalf("DefaultInstance: got (%v, %v), want an error containing %q", inst, err, tt.want)
				}
				return
			}
			must(t, err)
			if inst.ID != "dev" {
				t.Errorf("DefaultInstance in env %q picked %q, want dev", tt.env, inst.ID)
			}
		})
	}

	t.Run("unknown plugin has no instances", func(t *testing.T) {
		t.Parallel()
		r, _ := newE10s2Registry(t)
		dir := t.TempDir()
		writeSchemaFile(t, dir, ".env.schema", "# @plugin(e10s2echo)\n\nT=tok\n")
		act, _, _ := runE10S2Pipeline(t, dir, r, load.LoadOptions{})
		if _, err := act.Instance("e10s2echo", "x"); err == nil || !strings.Contains(err.Error(), "declares no instances") {
			t.Errorf("Instance: got %v, want the no-instances error", err)
		}
		if _, err := act.DefaultInstance("e10s2echo"); err == nil || !strings.Contains(err.Error(), "declares no instances") {
			t.Errorf("DefaultInstance: got %v, want the no-instances error", err)
		}
		if _, err := act.Instance("nosuchplugin", "x"); err == nil {
			t.Error("Instance on an undeclared plugin: want an error")
		}
	})
}

// --- resolver-side instance selection -----------------------------------

// TestE10S2ResolverInstanceSelection: the test plugin's resolver picks
// the instance by id (or by the deterministic default) through the real
// resolve engine.
func TestE10S2ResolverInstanceSelection(t *testing.T) {
	t.Parallel()
	r, holder := newE10s2Registry(t)
	dir := t.TempDir()
	writeSchemaFile(t, dir, ".env.schema",
		"# @plugin(e10s2echo)\n"+
			"# @initE10s2echo(id=dev, token=$T, account=acct)\n"+
			"# @initE10s2echo(id=prod, token=$T, account=acct, allowAppAuth=forEnv(prod))\n"+
			"\nT=tok\n")

	act, eng, _ := runE10S2Pipeline(t, dir, r, load.LoadOptions{Env: "dev"})
	holder.set(act)

	tests := []struct {
		name  string
		call  string
		id    string
		state string // the sensitive-arg state the resolver reports
	}{
		{name: "by id", call: "e10s2echoconf(id=prod)", id: "prod", state: "set"},
		{name: "default instance", call: "e10s2echoconf()", id: "dev", state: "set"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := &load.Config{}
			cfg.Set(&load.Item{Key: "CONF", RawValue: tt.call})
			res, err := eng.Resolve(cfg)
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			// Built from the constant: the resolver reports the sensitive
			// argument's STATE, never its value.
			want := "id=" + tt.id + " account=acct " + e10s2SecretArg + "=" + tt.state
			if res["CONF"] != want {
				t.Errorf("CONF = %q, want %q", res["CONF"], want)
			}
		})
	}

	t.Run("missing id fails the resolve", func(t *testing.T) {
		t.Parallel()
		cfg := &load.Config{}
		cfg.Set(&load.Item{Key: "CONF", RawValue: "e10s2echoconf(id=nope)"})
		_, err := eng.Resolve(cfg)
		if err == nil || !strings.Contains(err.Error(), "nope") {
			t.Errorf("Resolve: got %v, want the missing-instance error", err)
		}
	})

	t.Run("malformed call fails the process phase", func(t *testing.T) {
		t.Parallel()
		cfg := &load.Config{}
		cfg.Set(&load.Item{Key: "CONF", RawValue: "e10s2echoconf(account=x)"})
		_, err := eng.Resolve(cfg)
		if err == nil || !strings.Contains(err.Error(), "e10s2echoconf") {
			t.Errorf("Resolve: got %v, want the process-phase error", err)
		}
	})

	t.Run("no activation is loud", func(t *testing.T) {
		t.Parallel()
		r2, _ := newE10s2Registry(t) // fresh holder: no activation set
		eng2 := resolve.NewEngine()
		decl, err := Declare(initTestConfig(t, "# @plugin(e10s2echo)\n\nKEY=v\n"), r2)
		must(t, err)
		must(t, decl.ApplyResolvers(eng2))
		c := &load.Config{}
		c.Set(&load.Item{Key: "CONF", RawValue: "e10s2echoconf()"})
		if _, err := eng2.Resolve(c); err == nil || !strings.Contains(err.Error(), "no activation") {
			t.Errorf("Resolve without activation: got %v, want the loud error", err)
		}
	})
}

// --- Apply scoping + atomicity (abort-on-error) --------------------------

// TestE10S2ApplyScoping: the declared plugins' contributions apply
// through the E10S1 seams; registered-but-undeclared plugins stay out.
func TestE10S2ApplyScoping(t *testing.T) {
	t.Parallel()
	r := NewRegistry()
	must(t, r.Register(Plugin{Name: e10s2Plugin, Version: "1.0.0"}))
	must(t, r.Register(Plugin{Name: "e10s2other", Version: "1.0.0"}))
	must(t, r.RegisterResolver(e10s2Plugin, "echoonly", fakeResolver{}))
	must(t, r.RegisterResolver("e10s2other", "otheronly", fakeResolver{}))
	must(t, r.RegisterDataType(e10s2Plugin, "e10s2slug", slugFactory))
	must(t, r.RegisterDataType("e10s2other", "e10s2othertype", slugFactory))
	must(t, r.RegisterEmitter(e10s2Plugin, fakeEmitter{name: "generateE10s2"}))
	must(t, r.RegisterEmitter("e10s2other", fakeEmitter{name: "generateE10s2Other"}))

	cfg := initTestConfig(t, "# @plugin(e10s2echo)\n\nKEY=v\n")
	decl, err := Declare(cfg, r)
	must(t, err)

	eng := resolve.NewEngine()
	must(t, decl.ApplyResolvers(eng))
	if !eng.HasResolver("echoonly") {
		t.Error("the declared plugin's resolver is missing after ApplyResolvers")
	}
	if eng.HasResolver("otheronly") {
		t.Error("the undeclared plugin's resolver applied (scoping broken)")
	}

	treg := typeconv.NewRegistry()
	must(t, decl.ApplyTypes(treg))
	if !treg.Has("e10s2slug") {
		t.Error("the declared plugin's data type is missing after ApplyTypes")
	}
	if treg.Has("e10s2othertype") {
		t.Error("the undeclared plugin's data type applied (scoping broken)")
	}

	creg, err := codegen.NewRegistry(codegen.BuiltinEmitters()...)
	must(t, err)
	must(t, decl.ApplyEmitters(creg))
	if _, ok := creg.Lookup("generateE10s2"); !ok {
		t.Error("the declared plugin's emitter is missing after ApplyEmitters")
	}
	if _, ok := creg.Lookup("generateE10s2Other"); ok {
		t.Error("the undeclared plugin's emitter applied (scoping broken)")
	}
}

// TestE10S2ApplyAtomicity pins the E10S1 bug-review constraint 2: a
// failing Apply aborts the whole wiring — nothing is half-applied, and
// the pre-existing resolver keeps its name.
func TestE10S2ApplyAtomicity(t *testing.T) {
	t.Parallel()
	r := NewRegistry()
	must(t, r.Register(Plugin{Name: "e10s2one", Version: "1.0.0"}))
	must(t, r.Register(Plugin{Name: "e10s2two", Version: "1.0.0"}))
	must(t, r.RegisterResolver("e10s2one", "e10s2first", fakeResolver{}))
	must(t, r.RegisterResolver("e10s2two", "e10s2second", fakeResolver{}))

	// The engine already holds "e10s2first" (option resolver): the apply
	// must abort BEFORE anything lands.
	eng := resolve.NewEngine(resolve.WithResolvers(resolve.Registry{
		"e10s2first": func(_ *resolve.Scope, _ envspec.Expr, _ int) (string, error) {
			return "pre-existing", nil
		},
	}))
	cfg := initTestConfig(t, "# @plugin(e10s2one)\n# @plugin(e10s2two)\n\nKEY=v\n")
	decl, err := Declare(cfg, r)
	must(t, err)

	err = decl.ApplyResolvers(eng)
	if err == nil || !strings.Contains(err.Error(), "e10s2first") {
		t.Fatalf("ApplyResolvers with an occupied name: got %v, want an error naming the conflict", err)
	}
	if !eng.HasResolver("e10s2first") {
		t.Error("the pre-existing resolver vanished")
	}
	if eng.HasResolver("e10s2second") {
		t.Error("half-applied: the second plugin's resolver landed despite the abort")
	}
	// The pre-existing resolver still owns its name (no desync).
	c := &load.Config{}
	c.Set(&load.Item{Key: "X", RawValue: "e10s2first()"})
	res, err := eng.Resolve(c)
	if err != nil || res["X"] != "pre-existing" {
		t.Errorf("Resolve after the aborted apply: got (%v, %v), want the pre-existing resolver's value", res["X"], err)
	}
}

// --- standardVars scoping -------------------------------------------------

// TestE10S2StandardVarScoping: the warnings scope to the declared
// plugins — registered-but-undeclared plugins stay quiet; a plugin
// declared twice warns once.
func TestE10S2StandardVarScoping(t *testing.T) {
	t.Parallel()
	r := NewRegistry()
	must(t, r.Register(Plugin{Name: e10s2Plugin, Version: "1.0.0"}))
	must(t, r.Register(Plugin{Name: "e10s2other", Version: "1.0.0"}))
	must(t, r.SetStandardVars(e10s2Plugin, e10s2StdVar))
	must(t, r.SetStandardVars("e10s2other", "E10S2OTHER_VAR"))

	noEnv := func(string) (string, bool) { return "", false }
	declared := map[string]bool{e10s2Plugin: true}

	warnings := r.StandardVarWarnings(noEnv, declared)
	if len(warnings) != 1 || !strings.Contains(warnings[0].Error(), e10s2StdVar) {
		t.Fatalf("scoped warnings = %v, want exactly the declared plugin's %s warning", warnings, e10s2StdVar)
	}
	if strings.Contains(warnings[0].Error(), "E10S2OTHER_VAR") {
		t.Error("the undeclared plugin's var warned (scoping broken)")
	}

	if all := r.StandardVarWarnings(noEnv, nil); len(all) != 2 {
		t.Errorf("unscoped warnings = %d, want 2 (the E10S1 view)", len(all))
	}
}

// --- misc declaration semantics ------------------------------------------

// TestE10S2DeclarationSemantics: nil guards, the default instance id,
// forEnv in a non-matching environment, and the instance cache being the
// plugin's E10S1 scoped cache.
func TestE10S2DeclarationSemantics(t *testing.T) {
	t.Parallel()
	if _, err := Declare(nil, NewRegistry()); err == nil {
		t.Error("Declare(nil cfg): want an error")
	}
	r, _ := newE10s2Registry(t)
	if _, err := Declare(initTestConfig(t, "# @plugin(e10s2echo)\n\nKEY=v\n"), nil); err == nil {
		t.Error("Declare(nil registry): want an error")
	}

	dir := t.TempDir()
	writeSchemaFile(t, dir, ".env.schema",
		"# @plugin(e10s2echo)\n"+
			"# @initE10s2echo(token=$T, flag=forEnv(dev))\n"+ // no id: default
			"\nT=tok\n")
	act, _, _ := runE10S2Pipeline(t, dir, r, load.LoadOptions{Env: "prod"})
	inst, err := act.Instance(e10s2Plugin, defaultInstanceID)
	must(t, err)
	if _, ok := inst.Get("flag"); ok {
		t.Error("the forEnv(dev) flag is active in env prod (segmentation broken)")
	}
	if inst.CurrentEnv() != "prod" {
		t.Errorf("CurrentEnv = %q, want prod", inst.CurrentEnv())
	}
	// The instance cache is the plugin's scoped cache.
	cache := inst.Cache()
	if cache == nil {
		t.Fatal("instance Cache() is nil")
	}
	pluginCache, err := r.Cache(e10s2Plugin)
	must(t, err)
	if cache != pluginCache {
		t.Error("the instance cache is not the plugin's scoped cache")
	}

	// Config() is a copy; Get reflects the resolved configuration.
	cfgCopy := inst.Config()
	cfgCopy["token"] = "tampered"
	if v, _ := inst.Get("token"); v != "tok" {
		t.Errorf("Config() copy leaked into the instance: token = %q", v)
	}
}

// TestE10S2InitDecoratorShadowing: the @plugin builtin cannot be
// shadowed by a contrib (the shadowing-set sweep lesson).
func TestE10S2InitDecoratorShadowing(t *testing.T) {
	t.Parallel()
	r := newTestRegistry(t, e10s2Plugin)
	if err := r.RegisterRootDecorator(e10s2Plugin, "plugin", nil); err == nil {
		t.Error(`RegisterRootDecorator("plugin"): want a shadowing error`)
	}
	// The init family is NOT reserved against contribs: a plugin may
	// register its own init decorator (that is the family's purpose).
	if err := r.RegisterRootDecorator(e10s2Plugin, "initE10s2", nil); err != nil {
		t.Errorf("RegisterRootDecorator(init family): %v", err)
	}
}
