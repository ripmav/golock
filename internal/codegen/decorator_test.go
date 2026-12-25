package codegen

import (
	"slices"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/filter"
	"github.com/ripmav/golock/internal/load"
)

// dec parses a decorator source line into a *envspec.Decorator (test
// helper).
func dec(t *testing.T, source string) *envspec.Decorator {
	t.Helper()
	d, err := envspec.ParseDecorator(source)
	if err != nil {
		t.Fatalf("parse decorator %q: %v", source, err)
	}
	return d
}

// configWithRootDecorators builds a minimal load.Config carrying the
// given root decorators per file (test helper); Files is sorted so
// the discovery order is deterministic.
func configWithRootDecorators(files map[string][]*envspec.Decorator) *load.Config {
	cfg := &load.Config{RootDecorators: map[string][]*envspec.Decorator{}}
	for file, decs := range files {
		cfg.Files = append(cfg.Files, file)
		cfg.RootDecorators[file] = decs
	}
	slices.Sort(cfg.Files)
	return cfg
}

func TestDiscoverOrderFollowsConfigFiles(t *testing.T) {
	cfg := configWithRootDecorators(map[string][]*envspec.Decorator{
		"/p/shared.env": {
			dec(t, `@generateGoEnv(path="b.go", package="env")`),
		},
		"/p/.env.schema": {
			dec(t, `@defaultSensitive=false`), // not a codegen decorator
			dec(t, `@generateGoEnv(path="a.go", package="env")`),
			dec(t, `@import("./x")`), // not a codegen decorator
		},
	})
	invs, err := Discover(cfg)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(invs) != 2 {
		t.Fatalf("got %d invocations, want 2", len(invs))
	}
	// Config file order first, source order within a file;
	// non-codegen root decorators are ignored.
	if invs[0].Options.Path != "a.go" || invs[0].File != "/p/.env.schema" {
		t.Errorf("first invocation = %+v, want a.go from /p/.env.schema", invs[0])
	}
	if invs[1].Options.Path != "b.go" || invs[1].File != "/p/shared.env" {
		t.Errorf("second invocation = %+v, want b.go from /p/shared.env", invs[1])
	}
}

func TestDiscoverParseOptions(t *testing.T) {
	tests := []struct {
		name   string
		source string
		check  func(t *testing.T, inv *Invocation)
		// wantErr marks a source that must fail parsing.
		wantErr string
	}{
		{
			name:   "quoted path and package option",
			source: `@generateGoEnv(path="gen/env.go", package="env")`,
			check: func(t *testing.T, inv *Invocation) {
				if inv.Options.Path != "gen/env.go" {
					t.Errorf("Path = %q", inv.Options.Path)
				}
				if inv.Args["package"] != "env" {
					t.Errorf("Args = %v", inv.Args)
				}
				if !inv.Options.Auto {
					t.Error("Auto = false, want the documented default true")
				}
				if inv.Options.ExecuteWhenImported {
					t.Error("ExecuteWhenImported = true, want false")
				}
				if inv.Options.HasFilter {
					t.Error("HasFilter = true, want false")
				}
			},
		},
		{
			name:   "unquoted single-token path",
			source: `@generateGoEnv(path=env.go)`,
			check: func(t *testing.T, inv *Invocation) {
				if inv.Options.Path != "env.go" {
					t.Errorf("Path = %q", inv.Options.Path)
				}
			},
		},
		{
			name:   "auto=false and bare executeWhenImported",
			source: `@generateGoEnv(path="e.go", package="env", auto=false, executeWhenImported)`,
			check: func(t *testing.T, inv *Invocation) {
				if inv.Options.Auto {
					t.Error("Auto = true, want false")
				}
				if !inv.Options.ExecuteWhenImported {
					t.Error("ExecuteWhenImported = false, want true (bare form)")
				}
			},
		},
		{
			name:   "filter parses the E3S5 selector language",
			source: `@generateGoEnv(path="e.go", package="env", filter="#api,DATABASE_*")`,
			check: func(t *testing.T, inv *Invocation) {
				if !inv.Options.HasFilter || inv.Options.Filter == nil {
					t.Fatal("HasFilter = false")
				}
				want := []filter.Selector{
					{Kind: filter.SelectorTag, Text: "api"},
					{Kind: filter.SelectorGlob, Text: "DATABASE_*"},
				}
				if got := inv.Options.Filter.Selectors(); !slices.Equal(got, want) {
					t.Errorf("selectors = %v, want %v", got, want)
				}
			},
		},
		{
			name:   "case-insensitive option names",
			source: `@generateGoEnv(PATH="e.go", Package="env")`,
			check: func(t *testing.T, inv *Invocation) {
				if inv.Options.Path != "e.go" {
					t.Errorf("Path = %q", inv.Options.Path)
				}
				// The emitter-specific option is matched
				// case-insensitively by the emitter itself.
				if inv.Args["Package"] != "env" {
					t.Errorf("Args = %v", inv.Args)
				}
			},
		},
		{
			name:   "bare tokens stay positional",
			source: `@generateGoEnv(path="e.go", package="env", extra)`,
			check: func(t *testing.T, inv *Invocation) {
				if !slices.Equal(inv.Positional, []string{"extra"}) {
					t.Errorf("Positional = %v", inv.Positional)
				}
			},
		},
		{
			name:    "missing path is an error",
			source:  `@generateGoEnv(package="env")`,
			wantErr: "missing required path",
		},
		{
			name:    "value form rejected",
			source:  `@generateGoEnv=true`,
			wantErr: "use the call form",
		},
		{
			name:    "invalid auto value",
			source:  `@generateGoEnv(path="e.go", auto=maybe)`,
			wantErr: "invalid boolean",
		},
		{
			name:    "invalid executeWhenImported value",
			source:  `@generateGoEnv(path="e.go", executeWhenImported=1)`,
			wantErr: "invalid boolean",
		},
		{
			name:    "duplicate path",
			source:  `@generateGoEnv(path="a.go", path="b.go")`,
			wantErr: "duplicate path",
		},
		{
			name:    "duplicate filter",
			source:  `@generateGoEnv(path="e.go", filter="A", filter="B")`,
			wantErr: "duplicate filter",
		},
		{
			name:    "empty filter selector list",
			source:  `@generateGoEnv(path="e.go", filter="")`,
			wantErr: "filter",
		},
		{
			// The quote swallows the rest of the arguments (the
			// call parens themselves are balanced, so envspec
			// parses and the argument splitter catches it).
			name:    "unterminated quote",
			source:  `@generateGoEnv(path="e.go, x)`,
			wantErr: "unterminated quote",
		},
		{
			name:    "duplicate emitter option",
			source:  `@generateGoEnv(path="e.go", package="a", package="b")`,
			wantErr: "duplicate argument",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := configWithRootDecorators(map[string][]*envspec.Decorator{
				"/p/.env.schema": {dec(t, tt.source)},
			})
			invs, err := Discover(cfg)
			if tt.wantErr != "" {
				if err == nil {
					t.Fatalf("expected error containing %q for %q, got none", tt.wantErr, tt.source)
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("error %q does not contain %q", err, tt.wantErr)
				}
				// The error carries the file:line context.
				if !strings.Contains(err.Error(), "/p/.env.schema:1") {
					t.Errorf("error %q lacks the file:line context", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Discover: %v", err)
			}
			if len(invs) != 1 {
				t.Fatalf("got %d invocations, want 1", len(invs))
			}
			tt.check(t, invs[0])
		})
	}
}

func TestDiscoverBareForm(t *testing.T) {
	// The bare form @generateGoEnv is an empty call: no arguments,
	// so the required path argument is missing (an error, not a
	// silent default — the analysis documents no default path).
	cfg := configWithRootDecorators(map[string][]*envspec.Decorator{
		"/p/.env.schema": {dec(t, `@generateGoEnv`)},
	})
	_, err := Discover(cfg)
	if err == nil || !strings.Contains(err.Error(), "missing required path") {
		t.Fatalf("error = %v, want missing path", err)
	}
}

func TestDiscoverNilConfig(t *testing.T) {
	invs, err := Discover(nil)
	if err != nil || invs != nil {
		t.Errorf("Discover(nil) = %v, %v", invs, err)
	}
	if names := ItemDecoratorNames(nil); names != nil {
		t.Errorf("ItemDecoratorNames(nil) = %v", names)
	}
}

func TestItemDecoratorNames(t *testing.T) {
	cfg := &load.Config{Items: map[string]*load.Item{
		"API_KEY": {Key: "API_KEY", Decorators: []*envspec.Decorator{
			dec(t, `@generateGoEnv(path="x.go")`),
			dec(t, `@sensitive`),
		}},
		"OTHER": {Key: "OTHER", Decorators: []*envspec.Decorator{
			dec(t, `@generateTsTypes`),
		}},
	}}
	got := ItemDecoratorNames(cfg)
	want := []string{"generateGoEnv", "generateTsTypes"}
	if !slices.Equal(got, want) {
		t.Errorf("ItemDecoratorNames = %v, want %v", got, want)
	}
}

func TestOutputPath(t *testing.T) {
	tests := []struct {
		name string
		file string
		path string
		want string
	}{
		{name: "relative resolves against the schema dir", file: "/p/.env.schema", path: "gen/env.go", want: "/p/gen/env.go"},
		{name: "dot-dot climbs out", file: "/p/.env.schema", path: "../out.go", want: "/out.go"},
		{name: "absolute stays", file: "/p/.env.schema", path: "/tmp/x.go", want: "/tmp/x.go"},
		{name: "dot segments are cleaned", file: "/p/.env.schema", path: "gen/../env.go", want: "/p/env.go"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inv := &Invocation{File: tt.file, Options: Options{Path: tt.path}}
			if got := inv.OutputPath(); got != tt.want {
				t.Errorf("OutputPath() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRegistry(t *testing.T) {
	r, err := NewRegistry(NewGoEnvEmitter())
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	if e, ok := r.Lookup("generateGoEnv"); !ok || e == nil {
		t.Error("generateGoEnv not registered")
	}
	if _, ok := r.Lookup("generateTsTypes"); ok {
		t.Error("generateTsTypes must not be registered in E8S2")
	}
	if got := r.Names(); !slices.Equal(got, []string{"generateGoEnv"}) {
		t.Errorf("Names = %v", got)
	}
	// A duplicate name is a wiring error.
	if _, err := NewRegistry(NewGoEnvEmitter(), NewGoEnvEmitter()); err == nil {
		t.Error("duplicate emitter name accepted")
	}
	// Nil and empty-name emitters are rejected.
	if _, err := NewRegistry(nil); err == nil {
		t.Error("nil emitter accepted")
	}
	if _, err := NewRegistry(&fakeEmitter{name: ""}); err == nil {
		t.Error("empty-name emitter accepted")
	}
}

// fakeEmitter is a minimal Emitter for registry tests.
type fakeEmitter struct{ name string }

func (f *fakeEmitter) Name() string                   { return f.name }
func (*fakeEmitter) Generate(Request) ([]byte, error) { return nil, nil }
