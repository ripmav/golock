package dashlane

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
		{name: "device key reference", src: "@initDashlane(device_key=$DK)"},
		{name: "no arguments (the interactive path)", src: "@initDashlane()"},
		{name: "id only", src: "@initDashlane(id=dev)"},
		{name: "device key and id", src: "@initDashlane(device_key=$DK, id=ci)"},
		{name: "empty device key literal rejected", src: "@initDashlane(device_key=)", wantErr: "sensitive"},
		{name: "literal device key rejected", src: "@initDashlane(device_key=dls_literal_key::KEY)", wantErr: "sensitive"},
		{name: "forEnv device key rejected", src: "@initDashlane(device_key=forEnv(dev))", wantErr: "not supported"},
		{name: "hyphenated form points at the workable name", src: "@initDashlane(device-key=$DK)", wantErr: "device_key="},
		{name: "unknown argument", src: "@initDashlane(device_key=$DK, foo=1)", wantErr: "unknown argument"},
		// The verified CLI surface has no device-id input: the dls_…
		// credential blob carries the device identity.
		{name: "device id argument rejected", src: "@initDashlane(device_key=$DK, device_id=$ID)", wantErr: "unknown argument"},
		{name: "malformed argument", src: "@initDashlane(noequals)", wantErr: ""}, // the generic parser reports it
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
		{call: "dl(dl://DLWIREID/password)"},
		{call: "dl(dl://DLWIREID)"}, // the field is optional (the verified shape)
		{call: "dl(dl://918E3113-CA48-4642-8FAF-CE832BDED6BE/password)"},
		{call: "dl(dl://DLWIREID/password?otp)"},
		{call: "dl($REF)"},
		{call: "dl(dl://DLWIREID/password, id=dev)"},
		{call: "dl()", wantErr: "requires a reference"},
		{call: "dl(a, b)", wantErr: "exactly one reference"},
		{call: "dl(id=dev)", wantErr: "requires a reference"},
		{call: "dl(x, foo=bar)", wantErr: "only the named argument"},
		{call: "dl(x, id=a, id=b)", wantErr: "duplicate"},
		{call: "dl(DLWIREID/password)", wantErr: "missing the dl:// scheme"},
		{call: "dl(https://DLWIREID/password)", wantErr: "missing the dl:// scheme"},
		{call: "dl(dl://)", wantErr: "empty component"},
		{call: "dl(dl:///password)", wantErr: "empty component"},
		{call: "dl(dl://DLWIREID/)", wantErr: "empty component"},
		{call: "dl(dl://a/b/c)", wantErr: "too many components"},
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
	err := resolver{reg: r}.Process("X", mustParseValue(t, "dl($REF, id=$INST)"), func(item string) {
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
		wantErr string
	}{
		{ref: "dl://DLWIREID/password"},
		{ref: "dl://DLWIREID"}, // the field is optional (the verified shape)
		{ref: "dl://918E3113-CA48-4642-8FAF-CE832BDED6BE/password"},
		{ref: "dl://work email/password"},
		{ref: "dl://DLWIREID/password?otp"},
		{ref: "dl://DLWIREID/password?otp+expiry"},
		{ref: "dl://DLWIREID/password?json=$.password"},
		{ref: "", wantErr: "missing the dl:// scheme"},
		{ref: "DLWIREID/password", wantErr: "missing the dl:// scheme"},
		{ref: "https://DLWIREID/password", wantErr: "missing the dl:// scheme"},
		{ref: "dl://", wantErr: "empty component"},
		{ref: "dl:///password", wantErr: "empty component"},
		{ref: "dl://DLWIREID/", wantErr: "empty component"},
		{ref: "dl://a/b/c", wantErr: "too many components"},
		{ref: "dl://a/b/c?otp", wantErr: "too many components"},
	}
	for _, tt := range tests {
		t.Run(tt.ref, func(t *testing.T) {
			t.Parallel()
			err := parseRef(tt.ref)
			if tt.wantErr == "" {
				if err != nil {
					t.Errorf("parseRef(%q): %v", tt.ref, err)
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
}

// TestDcliEnv: the child environment carries exactly the selected auth —
// ambient service-device-key variables are stripped, the instance's key
// is set when configured and absent on the interactive path.
func TestDcliEnv(t *testing.T) {
	t.Setenv("DASHLANE_SERVICE_DEVICE_KEYS", "ambient-key")

	count := func(env []string, prefix string) int {
		var n int
		for _, kv := range env {
			if strings.HasPrefix(kv, prefix) {
				n++
			}
		}
		return n
	}

	authEnv := dcliEnv("the-device-key")
	if count(authEnv, "DASHLANE_SERVICE_DEVICE_KEYS=") != 1 ||
		!slices.Contains(authEnv, "DASHLANE_SERVICE_DEVICE_KEYS=the-device-key") {
		t.Errorf("auth env = %q, want exactly the instance device key", authEnv)
	}

	interactiveEnv := dcliEnv("")
	if count(interactiveEnv, "DASHLANE_SERVICE_DEVICE_KEYS=") != 0 {
		t.Errorf("interactive env = %q, want no service device key (the ambient one stripped)", interactiveEnv)
	}
}

// TestRedactDeviceKey: the device key is replaced everywhere it occurs;
// an empty key replaces nothing (a full-empty replace would interleave
// the marker between every rune).
func TestRedactDeviceKey(t *testing.T) {
	t.Parallel()
	if got := redactDeviceKey("failed for dls_a_b and dls_a_b", "dls_a_b"); got != "failed for [redacted] and [redacted]" {
		t.Errorf("redactDeviceKey = %q", got)
	}
	if got := redactDeviceKey("nothing here", ""); got != "nothing here" {
		t.Errorf("redactDeviceKey with an empty key = %q, want the input unchanged", got)
	}
}
