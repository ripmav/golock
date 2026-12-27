package protonpass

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
		{name: "token reference", src: "@initProtonPass(token=$T)"},
		{name: "id only still needs token", src: "@initProtonPass(id=dev)", wantErr: "required"},
		{name: "no arguments", src: "@initProtonPass()", wantErr: "required"},
		{name: "empty token literal rejected", src: "@initProtonPass(token=)", wantErr: "sensitive"},
		{name: "literal token rejected", src: "@initProtonPass(token=hunter2)", wantErr: "sensitive"},
		{name: "forEnv token rejected", src: "@initProtonPass(token=forEnv(dev))", wantErr: "not supported"},
		{name: "unknown argument", src: "@initProtonPass(token=$T, foo=1)", wantErr: "unknown argument"},
		{name: "vault argument rejected", src: "@initProtonPass(token=$T, vault=Work)", wantErr: "unknown argument"},
		{name: "malformed argument", src: "@initProtonPass(noequals)", wantErr: ""}, // the generic parser reports it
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
		{call: "protonpass(pass://vault/db/password)"},
		{call: "protonpass(vault/db/password)"},
		{call: "protonpass($REF)"},
		{call: "protonpass(pass://vault/db/password, id=dev)"},
		{call: "protonpass()", wantErr: "requires a reference"},
		{call: "protonpass(a, b)", wantErr: "exactly one reference"},
		{call: "protonpass(id=dev)", wantErr: "requires a reference"},
		{call: "protonpass(x, foo=bar)", wantErr: "only the named argument"},
		{call: "protonpass(x, id=a, id=b)", wantErr: "duplicate"},
		{call: "protonpass(vault/db)", wantErr: "missing components"},
		{call: "protonpass(vault//password)", wantErr: "empty component"},
		{call: "protonpass(pass://vault/db)", wantErr: "missing components"},
		{call: "protonpass(pass://vault/db/section/password)", wantErr: "too many components"},
		{call: "protonpass(https://vault/db/password)", wantErr: "too many components"},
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
	err := resolver{reg: r}.Process("X", mustParseValue(t, "protonpass($REF, id=$INST)"), func(item string) {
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

func TestParseRef(t *testing.T) {
	t.Parallel()
	tests := []struct {
		ref     string
		want    string
		wantErr string
	}{
		{ref: "pass://vault/db/password", want: "pass://vault/db/password"},
		{ref: "vault/db/password", want: "pass://vault/db/password"},
		{ref: "pass://Work/work email/password", want: "pass://Work/work email/password"},
		{ref: "Work/work email/password", want: "pass://Work/work email/password"},
		{ref: "pass://vault/db/password?totp=uri", want: "pass://vault/db/password?totp=uri"},
		{ref: "", wantErr: "missing components"},
		{ref: "vault/db", wantErr: "missing components"},
		{ref: "pass://vault", wantErr: "missing components"},
		{ref: "pass://vault/db", wantErr: "missing components"},
		{ref: "https://vault/db/password", wantErr: "too many components"},
		{ref: "pass://vault/db/section/password", wantErr: "too many components"},
		{ref: "vault/db/a/b", wantErr: "too many components"},
		{ref: "pass:///db/password", wantErr: "empty component"},
		{ref: "pass://vault//password", wantErr: "empty component"},
		{ref: "pass://vault/db/", wantErr: "empty component"},
		{ref: "/db/password", wantErr: "empty component"},
	}
	for _, tt := range tests {
		t.Run(tt.ref, func(t *testing.T) {
			t.Parallel()
			got, err := parseRef(tt.ref)
			if tt.wantErr == "" {
				if err != nil {
					t.Errorf("parseRef(%q): %v", tt.ref, err)
					return
				}
				if got != tt.want {
					t.Errorf("parseRef(%q) = %q, want %q", tt.ref, got, tt.want)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("parseRef(%q): got %v, want an error containing %q", tt.ref, err, tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.ref) && tt.ref != "" {
				t.Errorf("parseRef(%q): error %v must name the reference", tt.ref, err)
			}
		})
	}
}

// TestCacheKeysCollisionSafe: the length-prefixed keys separate the
// instance and reference components — a ":" inside either value cannot
// collide with the separator (wrong-secret delivery).
func TestCacheKeysCollisionSafe(t *testing.T) {
	t.Parallel()
	if readCacheKey("a", "b:c") == readCacheKey("a:b", "c") {
		t.Error("cache keys for (a, b:c) and (a:b, c) collide")
	}
	if readCacheKey("dev", "x") == readCacheKey("prod", "x") {
		t.Error("cache keys for different instances collide")
	}
	if sessionCacheKey("dev") == sessionCacheKey("prod") ||
		loginCacheKey("dev") == loginCacheKey("prod") {
		t.Error("session/login keys for different instances collide")
	}
}

// TestPassEnv: the child environment carries exactly the selected
// auth — ambient PAT and session-directory variables are stripped, the
// scoped session directory is set on every invocation, and the PAT is
// set on the login invocation only (the reads see no PAT).
func TestPassEnv(t *testing.T) {
	t.Setenv("PROTON_PASS_PERSONAL_ACCESS_TOKEN", "ambient-pat")
	t.Setenv("PROTON_PASS_SESSION_DIR", "/ambient/session")

	count := func(env []string, prefix string) int {
		var n int
		for _, kv := range env {
			if strings.HasPrefix(kv, prefix) {
				n++
			}
		}
		return n
	}

	loginEnv := passEnv("/scoped/dir", "the-pat")
	if count(loginEnv, "PROTON_PASS_PERSONAL_ACCESS_TOKEN=") != 1 ||
		!slices.Contains(loginEnv, "PROTON_PASS_PERSONAL_ACCESS_TOKEN=the-pat") {
		t.Errorf("login env = %q, want exactly the instance PAT", loginEnv)
	}
	if count(loginEnv, "PROTON_PASS_SESSION_DIR=") != 1 ||
		!slices.Contains(loginEnv, "PROTON_PASS_SESSION_DIR=/scoped/dir") {
		t.Errorf("login env = %q, want exactly the scoped session directory", loginEnv)
	}

	readEnv := passEnv("/scoped/dir", "")
	if count(readEnv, "PROTON_PASS_PERSONAL_ACCESS_TOKEN=") != 0 {
		t.Errorf("read env = %q, want no PAT (login is the only consumer)", readEnv)
	}
	if count(readEnv, "PROTON_PASS_SESSION_DIR=") != 1 ||
		!slices.Contains(readEnv, "PROTON_PASS_SESSION_DIR=/scoped/dir") {
		t.Errorf("read env = %q, want exactly the scoped session directory", readEnv)
	}
}
