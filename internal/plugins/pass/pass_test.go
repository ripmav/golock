package pass

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/plugin"
	"github.com/ripmav/golock/internal/resolve"
)

// The pass plugin tests (WP E10S3): registration, the @initPass
// validator, the call-shape Process phase, inference and store
// resolution as pure functions, and the resolver's pre-exec lifecycle
// errors. The exec-dependent behavior (fake pass CLI, invocation
// counts, argv recording) is covered by the pipeline tests in
// internal/cli/commands (the real load/resolve path).

func newTestRegistry(t *testing.T) *plugin.Registry {
	t.Helper()
	r := plugin.NewRegistry()
	if err := Register(r); err != nil {
		t.Fatalf("Register: %v", err)
	}
	return r
}

// decConfig builds a load.Config from decorator-only source (the
// declaration tests need root decorators, not items).
func decConfig(t *testing.T, src string) *load.Config {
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

func mustParseValue(t *testing.T, raw string) envspec.Expr {
	t.Helper()
	ex, err := envspec.ParseValueExpr(raw)
	if err != nil {
		t.Fatalf("ParseValueExpr(%q): %v", raw, err)
	}
	return ex
}

// --- registration -------------------------------------------------------

func TestRegister(t *testing.T) {
	t.Parallel()
	r := newTestRegistry(t)
	if got := r.Names(); !slices.Equal(got, []string{"pass"}) {
		t.Errorf("Names() = %v, want [pass]", got)
	}
	if err := Register(r); err == nil || !strings.Contains(err.Error(), "already registered") {
		t.Errorf("second Register: got %v, want the duplicate error", err)
	}
	if err := Register(nil); err == nil {
		t.Error("Register(nil): want an error")
	}
	if _, ok := r.LookupRootDecorator(initDecoratorName); !ok {
		t.Error("the @initPass root decorator is not registered")
	}
}

func TestRegisterNameCollisions(t *testing.T) {
	t.Parallel()
	// A plugin identity claimed elsewhere: the duplicate rule.
	r := plugin.NewRegistry()
	if err := r.Register(plugin.Plugin{Name: pluginName, Version: "9.9.9"}); err != nil {
		t.Fatalf("pre-register: %v", err)
	}
	if err := Register(r); err == nil || !strings.Contains(err.Error(), "already registered") {
		t.Errorf("Register with a claimed name: got %v, want the duplicate error", err)
	}
	// The resolver name claimed by another contrib: the collision rule.
	r2 := plugin.NewRegistry()
	if err := r2.Register(plugin.Plugin{Name: "other", Version: "1.0.0"}); err != nil {
		t.Fatalf("pre-register: %v", err)
	}
	if err := r2.RegisterResolver("other", pluginName, fakeResolver{}); err != nil {
		t.Fatalf("pre-register resolver: %v", err)
	}
	if err := Register(r2); err == nil || !strings.Contains(err.Error(), "already registered") {
		t.Errorf("Register with a claimed resolver name: got %v, want the collision error", err)
	}
}

// fakeResolver is a placeholder contribution for collision tests.
type fakeResolver struct{}

func (fakeResolver) Process(_ string, _ envspec.Expr, _ func(string)) error { return nil }

func (fakeResolver) Resolve(_ *resolve.Scope, _ envspec.Expr, _ int) (string, error) {
	return "", nil
}

// --- the @initPass validator ----------------------------------------------

func TestValidateInitDecorator(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		src     string
		wantErr string
	}{
		{name: "literal store", src: "@initPass(store=/home/u/.password-store)"},
		{name: "reference store", src: "@initPass(store=$PASS_STORE)"},
		{name: "id only", src: "@initPass(id=dev)"},
		{name: "store and id", src: "@initPass(id=dev, store=/s)"},
		{name: "no arguments", src: "@initPass()"},
		{name: "malformed argument", src: "@initPass(noequals)", wantErr: ""}, // the generic parser reports it
		{name: "unknown argument", src: "@initPass(token=hunter2)", wantErr: "unknown argument"},
		{name: "unknown plus store", src: "@initPass(store=/s, extra=1)", wantErr: "unknown argument"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d, err := envspec.ParseDecorator(tt.src)
			if err != nil {
				t.Fatalf("ParseDecorator(%q): %v", tt.src, err)
			}
			err = validateInitDecorator(d)
			switch {
			case tt.wantErr != "":
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("validateInitDecorator: got %v, want an error containing %q", err, tt.wantErr)
				}
			case tt.name == "malformed argument":
				// The validator tolerates it; Declare's generic parser
				// must reject it.
				if err != nil {
					t.Errorf("validateInitDecorator: got %v, want nil (the generic parser owns malformed arguments)", err)
				}
			default:
				if err != nil {
					t.Errorf("validateInitDecorator: %v", err)
				}
			}
		})
	}
}

// --- the Process phase ------------------------------------------------------

func TestProcessCallShape(t *testing.T) {
	t.Parallel()
	r := newTestRegistry(t)
	res := resolver{reg: r}
	tests := []struct {
		call    string
		wantErr string
	}{
		{call: "pass(work/email)"},
		{call: "pass(work/email, id=dev)"},
		{call: "pass($ENTRY)"},
		{call: "pass(${A}/sub)"},
		{call: "pass()", wantErr: "requires an entry"},
		{call: "pass(a, b)", wantErr: "exactly one entry"},
		{call: "pass(id=dev)", wantErr: "requires an entry"},
		{call: "pass(x, foo=bar)", wantErr: "only the named argument"},
		{call: "pass(x, id=a, id=b)", wantErr: "duplicate"},
	}
	for _, tt := range tests {
		t.Run(tt.call, func(t *testing.T) {
			t.Parallel()
			err := res.Process("X", mustParseValue(t, tt.call), func(string) {})
			if tt.wantErr == "" {
				if err != nil {
					t.Errorf("Process(%q): %v", tt.call, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Process(%q): got %v, want an error containing %q", tt.call, err, tt.wantErr)
			}
		})
	}
}

// TestProcessDeclaresArgRefs: references inside the call arguments join
// the dependency graph via addDep (collectRefs does not walk into call
// arguments — the contribution seam is addDep).
func TestProcessDeclaresArgRefs(t *testing.T) {
	t.Parallel()
	r := newTestRegistry(t)
	var deps []string
	err := resolver{reg: r}.Process("X", mustParseValue(t, "pass($ENTRY, id=$INST)"), func(item string) {
		deps = append(deps, item)
	})
	if err != nil {
		t.Fatalf("Process: %v", err)
	}
	if !slices.Equal(deps, []string{"ENTRY", "INST"}) {
		t.Errorf("addDep = %v, want [ENTRY INST]", deps)
	}
}

// --- inference ----------------------------------------------------------------

func TestInfer(t *testing.T) {
	t.Parallel()
	entries := []string{"work/email", "work/email.bak", "personal/mail"}
	tests := []struct {
		name    string
		ref     string
		want    string
		wantErr []string
	}{
		{name: "exact match wins over inference", ref: "work/email", want: "work/email"},
		{name: "unique suffix substring", ref: "work/email.ba", want: "work/email.bak"},
		{name: "unique middle substring", ref: "onal/mail", want: "personal/mail"},
		{name: "ambiguous lists candidates sorted", ref: "email", wantErr: []string{"multiple", "work/email, work/email.bak"}},
		{name: "zero matches", ref: "nope", wantErr: []string{"no entry", "nope"}},
		{name: "case-sensitive", ref: "Work/Email", wantErr: []string{"no entry"}},
		{name: "empty store", ref: "work/email", wantErr: []string{"no entry"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			store := "/fixtures/store"
			list := entries
			if tt.name == "empty store" {
				list = nil
			}
			got, err := infer(tt.ref, store, list)
			if tt.wantErr == nil {
				if err != nil || got != tt.want {
					t.Errorf("infer(%q) = (%q, %v), want (%q, nil)", tt.ref, got, err, tt.want)
				}
				return
			}
			if err == nil {
				t.Fatalf("infer(%q) = %q, want an error", tt.ref, got)
			}
			for _, want := range tt.wantErr {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not contain %q", err, want)
				}
			}
			if strings.Contains(err.Error(), "secret") {
				t.Errorf("error %q leaks secret material", err)
			}
		})
	}
}

// --- store resolution -----------------------------------------------------------

// No t.Parallel(): these cases drive the process environment.
func TestStoreDir(t *testing.T) {
	if got, err := storeDir("/arg"); err != nil || got != "/arg" {
		t.Errorf(`storeDir("/arg") with PASSWORD_STORE_DIR=/env = (%q, %v), want the argument`, got, err)
	}
	t.Setenv(storeDirEnv, "/env")
	if got, err := storeDir(""); err != nil || got != "/env" {
		t.Errorf(`storeDir("") = (%q, %v), want the environment value`, got, err)
	}
	t.Setenv(storeDirEnv, "")
	t.Setenv("HOME", "/home/x")
	if got, err := storeDir(""); err != nil || got != "/home/x/.password-store" {
		t.Errorf(`storeDir("") without env = (%q, %v), want the home default`, got, err)
	}
	t.Setenv("HOME", "")
	if _, err := storeDir(""); err == nil {
		t.Error("storeDir without any source: want an error")
	}
}

func TestStoreEnv(t *testing.T) {
	t.Setenv(storeDirEnv, "/old")
	t.Setenv("GOLOCK_PASS_TEST_VAR", "keep")
	env := storeEnv("/new")
	count := 0
	for _, kv := range env {
		switch {
		case kv == storeDirEnv+"=/new":
			count++
		case strings.HasPrefix(kv, storeDirEnv+"="):
			t.Errorf("storeEnv keeps a stale %s: %q", storeDirEnv, kv)
		case kv == "GOLOCK_PASS_TEST_VAR=keep":
		default:
			continue
		}
	}
	if count != 1 {
		t.Errorf("storeEnv carries %d %s entries, want exactly 1 (/new)", count, storeDirEnv)
	}
	found := false
	for _, kv := range env {
		if kv == "GOLOCK_PASS_TEST_VAR=keep" {
			found = true
		}
	}
	if !found {
		t.Error("storeEnv dropped the process environment")
	}
}

// runPassWithRetry calls runPass, retrying only a transient ETXTBSY:
// exec of a freshly written fake CLI hits "text file busy" under load
// (the migrate decryptWithRetry precedent). Every other error passes
// through.
func runPassWithRetry(t *testing.T, store string, args ...string) (string, error) {
	t.Helper()
	for attempt := 1; ; attempt++ {
		got, err := runPass(store, args...)
		if err == nil || !errors.Is(err, syscall.ETXTBSY) {
			return got, err
		}
		if attempt >= 20 {
			t.Fatalf("runPass after %d attempts: %v", attempt, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestRunPassTimeout: a stalled pass CLI invocation fails loudly
// naming the operation and the store (the engine execResolver's
// bounded-exec precedent). Sequential: it lowers the package-level
// passExecTimeout. The fake CLI execs its sleep so the kill leaves no
// pipe-holding child (Output's Wait would otherwise outlive it).
func TestRunPassTimeout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX commands only")
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "pass"), []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatalf("write fake pass: %v", err)
	}
	t.Setenv("PATH", root+string(os.PathListSeparator)+os.Getenv("PATH"))
	old := passExecTimeout
	passExecTimeout = 50 * time.Millisecond
	t.Cleanup(func() { passExecTimeout = old })
	_, err := runPassWithRetry(t, "/fixtures/store", "show", "work/email")
	if err == nil {
		t.Fatal("runPass with a stalled CLI: want a timeout error")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("runPass error = %v, want it to wrap context.DeadlineExceeded", err)
	}
	for _, want := range []string{"pass show work/email", "timed out", "/fixtures/store"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("runPass error = %q, want it to contain %q", err, want)
		}
	}
}

// --- resolver lifecycle errors (pre-exec, no fake CLI needed) -------------------

// activatePlugin runs the declaration half of the wiring: Declare →
// ApplyResolvers → Instantiate → SetActivation.
func activatePlugin(t *testing.T, r *plugin.Registry, schemaSrc string) *resolve.Engine {
	t.Helper()
	decl, err := plugin.Declare(decConfig(t, schemaSrc), r)
	if err != nil {
		t.Fatalf("Declare: %v", err)
	}
	eng := resolve.NewEngine()
	if err := decl.ApplyResolvers(eng); err != nil {
		t.Fatalf("ApplyResolvers: %v", err)
	}
	act, err := decl.Instantiate(func(string) (string, error) {
		return "", errors.New("no items in this test")
	})
	if err != nil {
		t.Fatalf("Instantiate: %v", err)
	}
	r.SetActivation(act)
	return eng
}

func resolveCall(t *testing.T, eng *resolve.Engine, call string) (string, error) {
	t.Helper()
	c := &load.Config{}
	c.Set(&load.Item{Key: "X", RawValue: call})
	res, err := eng.Resolve(c)
	if err != nil {
		return "", err
	}
	return res["X"], nil
}

// TestResolveNoActivation: the resolver is registered before any
// activation exists; reading an unset activation fails loudly (the
// E10S2 holder-pattern contract, productized).
func TestResolveNoActivation(t *testing.T) {
	t.Parallel()
	r := newTestRegistry(t)
	decl, err := plugin.Declare(decConfig(t, "# @plugin(pass)\n\nKEY=v\n"), r)
	if err != nil {
		t.Fatalf("Declare: %v", err)
	}
	eng := resolve.NewEngine()
	if err := decl.ApplyResolvers(eng); err != nil {
		t.Fatalf("ApplyResolvers: %v", err)
	}
	if _, err := resolveCall(t, eng, "pass(work/email)"); err == nil || !strings.Contains(err.Error(), "no activation") {
		t.Errorf("Resolve without activation: got %v, want the loud error", err)
	}
}

func TestResolveInstanceErrors(t *testing.T) {
	t.Parallel()
	const schema = "# @plugin(pass)\n" +
		"# @initPass(id=dev, store=/fixtures/devstore)\n" +
		"# @initPass(id=prod, store=/fixtures/prodstore)\n" +
		"\nKEY=v\n"

	t.Run("missing id names the known ids", func(t *testing.T) {
		t.Parallel()
		r := newTestRegistry(t)
		eng := activatePlugin(t, r, schema)
		_, err := resolveCall(t, eng, "pass(work/email, id=nope)")
		if err == nil || !strings.Contains(err.Error(), "nope") ||
			!strings.Contains(err.Error(), "dev") || !strings.Contains(err.Error(), "prod") {
			t.Errorf("Resolve(id=nope): got %v, want the missing-instance error naming the known ids", err)
		}
	})

	t.Run("ambiguous default names the fix", func(t *testing.T) {
		t.Parallel()
		r := newTestRegistry(t)
		eng := activatePlugin(t, r, schema)
		_, err := resolveCall(t, eng, "pass(work/email)")
		if err == nil || !strings.Contains(err.Error(), "select one by id") {
			t.Errorf("Resolve without id: got %v, want the ambiguous-default error", err)
		}
	})

	t.Run("no instances names the lifecycle gap", func(t *testing.T) {
		t.Parallel()
		r := newTestRegistry(t)
		eng := activatePlugin(t, r, "# @plugin(pass)\n\nKEY=v\n")
		_, err := resolveCall(t, eng, "pass(work/email)")
		if err == nil || !strings.Contains(err.Error(), "declares no instances") {
			t.Errorf("Resolve without @initPass: got %v, want the no-instances error", err)
		}
	})
}

// TestParseEntries: ls output splits into entry paths (blank lines
// dropped, whitespace trimmed).
func TestParseEntries(t *testing.T) {
	t.Parallel()
	got := parseEntries("work/email\n\n  personal/mail  \nwork/email.bak\n")
	want := []string{"work/email", "personal/mail", "work/email.bak"}
	if !slices.Equal(got, want) {
		t.Errorf("parseEntries = %v, want %v", got, want)
	}
	if got := parseEntries(""); len(got) != 0 {
		t.Errorf("parseEntries(\"\") = %v, want empty", got)
	}
}
