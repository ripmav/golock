package keepass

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
		{name: "password auth", src: "@initKeepass(db=/db.kdbx, password=$PW)"},
		{name: "keyfile auth", src: "@initKeepass(db=/db.kdbx, keyfile=$KF)"},
		{name: "password and keyfile", src: "@initKeepass(db=/db.kdbx, password=$PW, keyfile=$KF)"},
		{name: "db reference", src: "@initKeepass(db=$DB, password=$PW)"},
		{name: "no arguments", src: "@initKeepass()", wantErr: "db"},
		{name: "id only", src: "@initKeepass(id=dev)", wantErr: "db"},
		{name: "db without credential", src: "@initKeepass(db=/db.kdbx)", wantErr: "credential"},
		{name: "literal password rejected", src: "@initKeepass(db=/db.kdbx, password=hunter2)", wantErr: "sensitive"},
		{name: "empty password literal rejected", src: "@initKeepass(db=/db.kdbx, password=)", wantErr: "sensitive"},
		{name: "literal keyfile rejected", src: "@initKeepass(db=/db.kdbx, keyfile=/keys/k.key)", wantErr: "sensitive"},
		{name: "forEnv password rejected", src: "@initKeepass(db=/db.kdbx, password=forEnv(dev))", wantErr: "not supported"},
		{name: "forEnv keyfile rejected", src: "@initKeepass(db=/db.kdbx, keyfile=forEnv(dev))", wantErr: "not supported"},
		{name: "unknown argument", src: "@initKeepass(db=/db.kdbx, password=$PW, vault=Work)", wantErr: "unknown argument"},
		{name: "duplicate db argument", src: "@initKeepass(db=/db.kdbx, db2=x, password=$PW)", wantErr: "unknown argument"},
		{name: "malformed argument", src: "@initKeepass(noequals)", wantErr: ""}, // the generic parser reports it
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
		{call: "keepass(Email/Google/google@example.com/password)"},
		{call: "keepass(Email/Google/google@example.com/username)"},
		{call: "keepass(Email/Google)"}, // a valid ref: field "Google"
		{call: "keepass($REF)"},
		{call: "keepass(Email/Google/google@example.com/password, id=dev)"},
		{call: "keepass()", wantErr: "requires a reference"},
		{call: "keepass(a, b)", wantErr: "exactly one reference"},
		{call: "keepass(id=dev)", wantErr: "requires a reference"},
		{call: "keepass(x, foo=bar)", wantErr: "only the named argument"},
		{call: "keepass(x, id=a, id=b)", wantErr: "duplicate"},
		{call: "keepass(password)", wantErr: "missing the field part"},
		{call: "keepass(Email/Google/google@example.com/)", wantErr: "empty component"},
		{call: "keepass(/password)", wantErr: "empty component"},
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
	err := resolver{reg: r}.Process("X", mustParseValue(t, "keepass($REF, id=$INST)"), func(item string) {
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

func TestSplitRef(t *testing.T) {
	t.Parallel()
	tests := []struct {
		ref           string
		wantEntryPath string
		wantField     string
		wantErr       string
	}{
		{ref: "Email/Google/google@example.com/password", wantEntryPath: "Email/Google/google@example.com", wantField: "password"},
		{ref: "Sample Entry/username", wantEntryPath: "Sample Entry", wantField: "username"},
		{ref: "Email/work email/totp-seed", wantEntryPath: "Email/work email", wantField: "totp-seed"},
		{ref: "Email//Google/password", wantEntryPath: "Email//Google", wantField: "password"}, // the CLI's path semantics decide
		{ref: "password", wantErr: "missing the field part"},
		{ref: "", wantErr: "missing the field part"},
		{ref: "Email/Google/google@example.com/", wantErr: "empty component"},
		{ref: "/password", wantErr: "empty component"},
	}
	for _, tt := range tests {
		t.Run(tt.ref, func(t *testing.T) {
			t.Parallel()
			entryPath, field, err := splitRef(tt.ref)
			if tt.wantErr == "" {
				if err != nil {
					t.Errorf("splitRef(%q): %v", tt.ref, err)
					return
				}
				if entryPath != tt.wantEntryPath || field != tt.wantField {
					t.Errorf("splitRef(%q) = (%q, %q), want (%q, %q)", tt.ref, entryPath, field, tt.wantEntryPath, tt.wantField)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("splitRef(%q): got %v, want an error containing %q", tt.ref, err, tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.ref) && tt.ref != "" {
				t.Errorf("splitRef(%q): error %v must name the reference", tt.ref, err)
			}
		})
	}
}

// TestCacheKeysCollisionSafe: the length-prefixed keys separate the
// instance, entry-path and field components — a ":" inside any value
// cannot collide with the separator (wrong-secret delivery).
func TestCacheKeysCollisionSafe(t *testing.T) {
	t.Parallel()
	if readCacheKey("a", "b:c", "d") == readCacheKey("a:b", "c", "d") {
		t.Error("cache keys for (a, b:c, d) and (a:b, c, d) collide")
	}
	if readCacheKey("dev", "x", "password") == readCacheKey("prod", "x", "password") {
		t.Error("cache keys for different instances collide")
	}
	if readCacheKey("dev", "Email/x", "password") == readCacheKey("dev", "Email/x/password", "") {
		t.Error("cache keys for different (entry path, field) splits collide")
	}
}

// TestRedactPassword: the database password is replaced everywhere it
// occurs; an empty password replaces nothing (a full-empty replace
// would interleave the marker between every rune).
func TestRedactPassword(t *testing.T) {
	t.Parallel()
	if got := redactPassword("failed for hunter2 and hunter2", "hunter2"); got != "failed for [redacted] and [redacted]" {
		t.Errorf("redactPassword = %q", got)
	}
	if got := redactPassword("nothing here", ""); got != "nothing here" {
		t.Errorf("redactPassword with an empty password = %q, want the input unchanged", got)
	}
}
