package resolve

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/load"
)

// newConfig builds a load.Config from key → raw-value mappings.
func newConfig(items map[string]string) *load.Config {
	cfg := &load.Config{Items: make(map[string]*load.Item, len(items))}
	for k, v := range items {
		cfg.Set(&load.Item{Key: k, RawValue: v, Source: "test.env"})
	}
	return cfg
}

// newTestEngine returns an Engine whose env lookup is a fixed map
// (process env is never consulted by default in tests).
func newTestEngine(env map[string]string, opts ...Option) *Engine {
	base := []Option{WithEnvLookup(func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	})}
	return NewEngine(append(base, opts...)...)
}

func TestResolveBaseResolvers(t *testing.T) {
	tests := []struct {
		name  string
		items map[string]string
		key   string
		want  string
	}{
		{"literal", map[string]string{"A": "plain"}, "A", "plain"},
		{"empty value", map[string]string{"A": ""}, "A", ""},
		{"ref bare", map[string]string{"A": "val", "B": "$A"}, "B", "val"},
		{"ref braced", map[string]string{"A": "val", "B": "${A}"}, "B", "val"},
		{"ref dotted", map[string]string{"A.B": "val", "B": "${A.B}"}, "B", "val"},
		{"concat", map[string]string{"A": "world", "B": "hello $A!"}, "B", "hello world!"},
		{"concat multi", map[string]string{"A": "x", "B": "y", "C": "$A-$B"}, "C", "x-y"},
		{"fallback set", map[string]string{"A": "set", "B": "${A:-def}"}, "B", "set"},
		{"fallback missing", map[string]string{"B": "${NOPE:-def}"}, "B", "def"},
		{"fallback empty", map[string]string{"A": "", "B": "${A:-def}"}, "B", "def"},
		{"fallback empty operator dash", map[string]string{"B": "${NOPE-def}"}, "B", "def"},
		{"fallback empty default", map[string]string{"B": "${NOPE:-}"}, "B", ""},
		{"fallback ref default", map[string]string{"A": "alt", "B": "${NOPE:-$A}"}, "B", "alt"},
		{"fallback nested", map[string]string{"B": "${NOPE1:-${NOPE2:-deep}}"}, "B", "deep"},
		{"ref in concat with fallback", map[string]string{"A": "a", "B": "pre${A}-${NOPE:-fb}post"}, "B", "prea-fbpost"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := newTestEngine(nil).Resolve(newConfig(tt.items))
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			if got[tt.key] != tt.want {
				t.Errorf("got %q, want %q", got[tt.key], tt.want)
			}
		})
	}
}

func TestResolveRef(t *testing.T) {
	// Plain ref to an unknown key is an error, not a fallback.
	_, err := newTestEngine(nil).Resolve(newConfig(map[string]string{"A": "$MISSING"}))
	if err == nil {
		t.Fatal("expected unknown-reference error")
	}
	if !IsUnknownRef(err) {
		t.Errorf("error is not an unknown-reference error: %v", err)
	}
	if !strings.Contains(err.Error(), "MISSING") {
		t.Errorf("error does not name the key: %v", err)
	}
}

func TestResolveCycle(t *testing.T) {
	tests := []struct {
		name      string
		items     map[string]string
		wantChain string
	}{
		{"two-node cycle", map[string]string{"A": "$B", "B": "$A"}, "A -> B -> A"},
		{"self cycle", map[string]string{"A": "$A"}, "A -> A"},
		{"three-node cycle", map[string]string{"A": "$B", "B": "$C", "C": "$A"}, "A -> B -> C -> A"},
		{"cycle via fallback default", map[string]string{"A": "${X:-$B}", "B": "$A"}, "A -> B -> A"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := newTestEngine(nil).Resolve(newConfig(tt.items))
			if err == nil {
				t.Fatal("expected cycle error")
			}
			if !strings.Contains(err.Error(), "resolution cycle") {
				t.Errorf("error is not a cycle error: %v", err)
			}
			if !strings.Contains(err.Error(), tt.wantChain) {
				t.Errorf("error chain %q not found in %v", tt.wantChain, err)
			}
		})
	}
}

func TestResolveTopoOrder(t *testing.T) {
	// B depends on A; A must resolve before B regardless of map order.
	cfg := newConfig(map[string]string{
		"A": "base",
		"B": "prefix-$A",
		"C": "$B-suffix",
	})
	got, err := newTestEngine(nil).Resolve(cfg)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if got["C"] != "prefix-base-suffix" {
		t.Errorf("got %q", got["C"])
	}
}

func TestResolveProcessEnvOverride(t *testing.T) {
	env := map[string]string{"A": "from-env", "EMPTY": ""}
	items := map[string]string{
		"A":     "from-file",
		"B":     "$A",     // ref must see the env value
		"EMPTY": "file",   // env set-but-empty overrides too
		"OTHER": "keepme", // not in env, keeps resolved value
	}
	got, err := newTestEngine(env).Resolve(newConfig(items))
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	for key, want := range map[string]string{
		"A": "from-env", "B": "from-env", "EMPTY": "", "OTHER": "keepme",
	} {
		if got[key] != want {
			t.Errorf("key %s: got %q, want %q", key, got[key], want)
		}
	}
}

func TestResolveProcessEnvRealLookup(t *testing.T) {
	// The default engine uses os.LookupEnv (highest layer).
	t.Setenv("GOLOCK_RESOLVE_TEST_KEY", "env-wins")
	e := NewEngine()
	got, err := e.Resolve(newConfig(map[string]string{"GOLOCK_RESOLVE_TEST_KEY": "file-loses"}))
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if got["GOLOCK_RESOLVE_TEST_KEY"] != "env-wins" {
		t.Errorf("got %q, want env value", got["GOLOCK_RESOLVE_TEST_KEY"])
	}
}

func TestResolveFallbackDefaultNilVsEmptyExpr(t *testing.T) {
	// E1S4 deviation normalization: Default nil and &Expr{} (zero-value
	// literal) must resolve identically to the empty string.
	ref := envspec.Expr{Kind: envspec.ExprRef, Text: "MISSING"}
	nilDef := envspec.Expr{Kind: envspec.ExprFallback, Ref: &ref, Default: nil}
	emptyDef := envspec.Expr{Kind: envspec.ExprFallback, Ref: &ref, Default: &envspec.Expr{}}
	emptyBraced, err := envspec.Expand("${MISSING:-}")
	if err != nil {
		t.Fatalf("Expand: %v", err)
	}

	s := &Scope{eng: newTestEngine(nil), values: Result{}}
	for _, tt := range []struct {
		name string
		expr envspec.Expr
	}{
		{"nil default", nilDef},
		{"empty expr default", emptyDef},
		{"expand empty default", emptyBraced},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := s.eval(tt.expr, 0)
			if err != nil {
				t.Fatalf("eval: %v", err)
			}
			if got != "" {
				t.Errorf("got %q, want empty string", got)
			}
		})
	}
}

func TestResolveRecursionCap(t *testing.T) {
	// A self-recursive expr (Default points back at itself) must stop
	// at the cap instead of recursing endlessly. The ref targets an
	// unknown key so the fallback always descends into Default.
	ref := envspec.Expr{Kind: envspec.ExprRef, Text: "MISSING"}
	self := &envspec.Expr{Kind: envspec.ExprFallback, Ref: &ref}
	self.Default = self

	for _, depth := range []int{1, 5} {
		s := &Scope{eng: newTestEngine(nil, WithMaxDepth(depth)), values: Result{}}
		_, err := s.eval(*self, 0)
		if err == nil {
			t.Fatalf("depth %d: expected recursion error", depth)
		}
		if !strings.Contains(err.Error(), "recursion depth cap") {
			t.Errorf("depth %d: unexpected error: %v", depth, err)
		}
	}
}

func TestResolveNestedFallbackDepth(t *testing.T) {
	// Deeply nested defaults parse fine but exceed a tight cap.
	raw := "${A:-"
	for range 10 {
		raw += "${B:-"
	}
	raw += "x}"
	raw += strings.Repeat("}", 10)
	ex, err := envspec.ParseValueExpr(raw)
	if err != nil {
		t.Skipf("nested fallbacks do not parse: %v", err)
	}
	s := &Scope{eng: newTestEngine(nil, WithMaxDepth(3)), values: Result{}}
	if _, err := s.eval(ex, 0); err == nil || !strings.Contains(err.Error(), "recursion depth cap") {
		t.Errorf("expected recursion cap error, got %v", err)
	}
}

func TestResolveExec(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX commands only")
	}
	tests := []struct {
		name    string
		raw     string
		want    string
		wantErr string
	}{
		{name: "simple", raw: "$(echo hi)", want: "hi"},
		{name: "args slice no shell", raw: "$(echo 'a b' c)", want: "a b c"},
		{name: "newline trim", raw: "$(printf 'line\\n\\n\\n')", want: "line"},
		{name: "no trailing newline kept", raw: "$(printf 'x')", want: "x"},
		{name: "concat with exec", raw: "v=$(echo 42)", want: "v=42"},
		{name: "exit code", raw: "$(false)", wantErr: "exited with code"},
		{name: "stderr appended on failure", raw: "$(sh -c 'echo oops >&2; exit 7')", wantErr: "code 7: oops"},
		{name: "unknown command", raw: "$(golock-no-such-cmd)", wantErr: "golock-no-such-cmd"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := newTestEngine(nil).Resolve(newConfig(map[string]string{"A": tt.raw}))
			if tt.wantErr != "" {
				if err == nil {
					t.Fatalf("expected error containing %q, got %q", tt.wantErr, got["A"])
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("error %q does not contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			if got["A"] != tt.want {
				t.Errorf("got %q, want %q", got["A"], tt.want)
			}
		})
	}
}

func TestClipStderr(t *testing.T) {
	if got := clipStderr(nil); got != "" {
		t.Errorf("nil: got %q", got)
	}
	if got := clipStderr([]byte("boom")); got != "boom" {
		t.Errorf("short: got %q", got)
	}
	long := strings.Repeat("a", 500)
	got := clipStderr([]byte(long))
	if got != strings.Repeat("a", 200)+"…" {
		t.Errorf("long: got len %d", len(got))
	}
	if !strings.HasSuffix(got, "…") {
		t.Errorf("long: missing ellipsis suffix: %q", got)
	}
	// Multi-byte runes must not be cut mid-rune: place a 2-byte rune
	// spanning the 200-byte boundary.
	spanning := strings.Repeat("a", 199) + "ä" + strings.Repeat("b", 300)
	got = clipStderr([]byte(spanning))
	if strings.HasPrefix(got, strings.Repeat("a", 199)+"ä"[0:1]) {
		t.Errorf("mid-rune truncation: %q", got)
	}
	if !utf8.ValidString(got) {
		t.Errorf("invalid UTF-8 after clip: %q", got)
	}
	if !strings.HasSuffix(got, "…") {
		t.Errorf("missing ellipsis suffix: %q", got)
	}
}

func TestResolveExecTimeout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX commands only")
	}
	e := newTestEngine(nil, WithExecTimeout(50*time.Millisecond))
	_, err := e.Resolve(newConfig(map[string]string{"A": "$(sleep 5)"}))
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if !strings.Contains(err.Error(), "resolve:") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestSplitCommand(t *testing.T) {
	tests := []struct {
		in   string
		want []string
	}{
		{"", nil},
		{"echo hi", []string{"echo", "hi"}},
		{"echo   spaced   args", []string{"echo", "spaced", "args"}},
		{`echo 'a b'`, []string{"echo", "a b"}},
		{`echo "a b"`, []string{"echo", "a b"}},
		{`echo "a\\b"`, []string{"echo", `a\b`}},
		{`echo a\'b`, []string{"echo", "a'b"}},
		{`printf "line\n"`, []string{"printf", `line\n`}},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := splitCommand(tt.in)
			if err != nil {
				t.Fatalf("splitCommand: %v", err)
			}
			if fmt.Sprint(got) != fmt.Sprint(tt.want) {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestResolveUnsupportedKinds(t *testing.T) {
	// Object/call/array literals reach the engine unregistered
	// (utility resolution is a follow-up): error, not silent pass.
	_, err := newTestEngine(nil).Resolve(newConfig(map[string]string{"A": "{k=v}"}))
	if err == nil {
		t.Fatal("expected unsupported-kind error")
	}
	if !strings.Contains(err.Error(), "not supported") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestResolveRegistryOpenSchema(t *testing.T) {
	// Follow-up utilities plug in additively via the registry.
	e := newTestEngine(nil)
	if err := e.Register("utility-probe", func(s *Scope, ex envspec.Expr, _ int) (string, error) {
		return "probed:" + ex.Text, nil
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if _, ok := e.registry["utility-probe"]; !ok {
		t.Fatal("resolver not registered")
	}
}

func TestResolveNilConfig(t *testing.T) {
	got, err := newTestEngine(nil).Resolve(nil)
	if err != nil || len(got) != 0 {
		t.Errorf("got %v, %v", got, err)
	}
}

func TestResolveParseError(t *testing.T) {
	// Unterminated single-quoted section fails at parse time.
	_, err := newTestEngine(nil).Resolve(newConfig(map[string]string{"A": "'unterminated"}))
	if err == nil {
		t.Fatal("expected parse error")
	}
	if !strings.Contains(err.Error(), `item "A"`) {
		t.Errorf("error does not name the item: %v", err)
	}
}
