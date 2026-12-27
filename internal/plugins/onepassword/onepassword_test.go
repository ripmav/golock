package onepassword

import (
	"slices"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/plugin"
)

func newTestRegistry(t *testing.T) *plugin.Registry {
	t.Helper()
	r := plugin.NewRegistry()
	if err := Register(r); err != nil {
		t.Fatalf("Register: %v", err)
	}
	return r
}

func mustParseValue(t *testing.T, raw string) envspec.Expr {
	t.Helper()
	ex, err := envspec.ParseValueExpr(raw)
	if err != nil {
		t.Fatalf("ParseValueExpr(%q): %v", raw, err)
	}
	return ex
}

func TestRegister(t *testing.T) {
	t.Parallel()
	r := plugin.NewRegistry()
	if err := Register(r); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := Register(r); err == nil {
		t.Error("Register on the same registry twice: got nil, want a duplicate error")
	}
	if err := Register(nil); err == nil {
		t.Error("Register(nil): got nil, want an error")
	}
}

func TestValidateInitDecorator(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		src     string
		wantErr string
	}{
		{name: "no arguments (app default)", src: "@init1password()"},
		{name: "app explicit", src: "@init1password(auth=app)"},
		{name: "id only", src: "@init1password(id=dev)"},
		{name: "service account with token", src: "@init1password(auth=service-account, token=$T)"},
		{name: "app with token (unused)", src: "@init1password(auth=app, token=$T)"},
		{name: "auth reference needs token", src: "@init1password(auth=$A)", wantErr: "token"},
		{name: "auth reference with token", src: "@init1password(auth=$A, token=$T)"},
		{name: "service account without token", src: "@init1password(auth=service-account)", wantErr: "token"},
		{name: "unknown argument", src: "@init1password(foo=1)", wantErr: "unknown argument"},
		{name: "unknown auth", src: "@init1password(auth=vpn)", wantErr: "unknown auth"},
		{name: "empty auth", src: "@init1password(auth=)", wantErr: "unknown auth"},
		{name: "literal token rejected", src: "@init1password(auth=service-account, token=hunter2)", wantErr: "sensitive"},
		{name: "empty token literal rejected", src: "@init1password(auth=service-account, token=)", wantErr: "sensitive"},
		{name: "forEnv token rejected", src: "@init1password(auth=service-account, token=forEnv(dev))", wantErr: "forEnv(...)"},
		{name: "forEnv auth rejected", src: "@init1password(auth=forEnv(dev))", wantErr: "not supported"},
		{name: "forEnv auth rejected with token", src: "@init1password(auth=forEnv(dev), token=$T)", wantErr: "not supported"},
		{name: "malformed argument", src: "@init1password(noequals)", wantErr: ""}, // the generic parser reports it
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

// --- the Process phase -------------------------------------------------------

func TestProcessCallShape(t *testing.T) {
	t.Parallel()
	r := newTestRegistry(t)
	res := resolver{reg: r}
	tests := []struct {
		call    string
		wantErr string
	}{
		{call: "op(op://vault/db/password)"},
		{call: "op($REF)"},
		{call: "op(op://vault/db/password, id=dev)"},
		{call: "op()", wantErr: "requires a reference"},
		{call: "op(a, b)", wantErr: "exactly one reference"},
		{call: "op(id=dev)", wantErr: "requires a reference"},
		{call: "op(x, foo=bar)", wantErr: "only the named argument"},
		{call: "op(x, id=a, id=b)", wantErr: "duplicate"},
		{call: "op(vault/db/password)", wantErr: "expected the op:// scheme"},
		{call: "op(op://vault/db)", wantErr: "missing components"},
		{call: "op(op://vault//password)", wantErr: "empty component"},
		{call: "op(op://vault/db/section/password)", wantErr: "too many components"},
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
	err := resolver{reg: r}.Process("X", mustParseValue(t, "op($REF, id=$INST)"), func(item string) {
		deps = append(deps, item)
	})
	if err != nil {
		t.Fatalf("Process: %v", err)
	}
	if !slices.Equal(deps, []string{"REF", "INST"}) {
		t.Errorf("addDep = %v, want [REF INST]", deps)
	}
}

// --- reference parsing --------------------------------------------------------

func TestValidateRef(t *testing.T) {
	t.Parallel()
	tests := []struct {
		ref     string
		wantErr string
	}{
		{ref: "op://vault/db/password"},
		{ref: "op://Work/work email/password"},
		{ref: "vault/db/password", wantErr: "expected the op:// scheme"},
		{ref: "https://vault/db/password", wantErr: "expected the op:// scheme"},
		{ref: "", wantErr: "expected the op:// scheme"},
		{ref: "op://vault/db", wantErr: "missing components"},
		{ref: "op://vault", wantErr: "missing components"},
		{ref: "op:///db/password", wantErr: "empty component"},
		{ref: "op://vault//password", wantErr: "empty component"},
		{ref: "op://vault/db/", wantErr: "empty component"},
		{ref: "op://vault/db/section/password", wantErr: "too many components"},
	}
	for _, tt := range tests {
		t.Run(tt.ref, func(t *testing.T) {
			t.Parallel()
			err := validateRef(tt.ref)
			if tt.wantErr == "" {
				if err != nil {
					t.Errorf("validateRef(%q): %v", tt.ref, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("validateRef(%q): got %v, want an error containing %q", tt.ref, err, tt.wantErr)
			}
		})
	}
}

// TestReadCacheKeyCollisionSafe: the length-prefixed key separates the
// instance and reference components — a ":" inside either value cannot
// collide with the separator (wrong-secret delivery).
func TestReadCacheKeyCollisionSafe(t *testing.T) {
	t.Parallel()
	if readCacheKey("a", "b:c") == readCacheKey("a:b", "c") {
		t.Error("cache keys for (a, b:c) and (a:b, c) collide")
	}
	if readCacheKey("dev", "x") == readCacheKey("prod", "x") {
		t.Error("cache keys for different instances collide")
	}
}
