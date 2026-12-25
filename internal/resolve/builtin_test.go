package resolve

import (
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/platform"
)

// WP E12S3 scope 3/5 tests: GOLOCK_* builtin references inside schema
// values (A3) — resolution via internal/platform, process.env override
// winning, schema-item shadowing, unreferenced builtins absent from the
// result, the 7-char short SHA, the local fallbacks and the unknown
// GOLOCK_* behavior. The engine's env lookup is a fixed map
// (newTestEngine), so the platform detection sees a controlled
// environment; TestResolveGolockBuiltinRealEnv additionally exercises
// the os.LookupEnv path with t.Setenv isolation.

var ciEnv = map[string]string{
	"GITHUB_ACTIONS":    "true",
	"GITHUB_REF":        "refs/heads/main",
	"GITHUB_SHA":        "0123456789abcdef0123456789abcdef01234567",
	"GITHUB_REPOSITORY": "ripmav/golock",
	"GITHUB_SERVER_URL": "https://github.com",
	"GITHUB_RUN_ID":     "123",
}

// TestResolveGolockBuiltinRefs resolves every builtin from schema
// values on a simulated GitHub Actions main-branch build.
func TestResolveGolockBuiltinRefs(t *testing.T) {
	tests := []struct {
		item string // raw value referencing the builtin
		key  string
		want string
	}{
		{item: "$GOLOCK_ENV", key: "ENVV", want: "production"},
		{item: "$GOLOCK_IS_CI", key: "ISC", want: "true"},
		{item: "$GOLOCK_BRANCH", key: "BR", want: "main"},
		{item: "$GOLOCK_PR_NUMBER", key: "PR", want: ""},
		{item: "$GOLOCK_COMMIT_SHA", key: "SHA", want: "0123456789abcdef0123456789abcdef01234567"},
		{item: "$GOLOCK_COMMIT_SHA_SHORT", key: "SHAS", want: "0123456"},
		{item: "$GOLOCK_PLATFORM", key: "PLAT", want: "github-actions"},
		{item: "$GOLOCK_BUILD_URL", key: "URL", want: "https://github.com/ripmav/golock/actions/runs/123"},
		{item: "$GOLOCK_REPO", key: "REPO", want: "ripmav/golock"},
		{item: "$GOLOCK_OS", key: "OS", want: runtime.GOOS},
		// Builtins compose with the other resolvers.
		{item: "deploy-$GOLOCK_BRANCH", key: "CONCAT", want: "deploy-main"},
		{item: "${GOLOCK_PR_NUMBER:-none}", key: "FALLBACK", want: "none"},
	}
	for _, tt := range tests {
		t.Run(tt.key, func(t *testing.T) {
			eng := newTestEngine(ciEnv)
			got, err := eng.Resolve(newConfig(map[string]string{tt.key: tt.item}))
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			if v, ok := got[tt.key]; !ok || v != tt.want {
				t.Errorf("resolved %s = %q (ok=%v), want %q", tt.key, v, ok, tt.want)
			}
		})
	}
}

// TestResolveGolockBuiltinProcessEnvOverride: process.env wins over the
// builtin (E2S3's shipped precedence, kept). A set-but-empty process.env
// value is an explicit empty hit (§4.10 undefined-vs-empty semantics)
// and likewise wins over the builtin.
func TestResolveGolockBuiltinProcessEnvOverride(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
		want string
	}{
		{name: "override", env: map[string]string{"GITHUB_ACTIONS": "true", "GOLOCK_BRANCH": "custom-branch"}, want: "custom-branch"},
		{name: "explicit empty wins", env: map[string]string{"GITHUB_ACTIONS": "true", "GOLOCK_ENV": ""}, want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			eng := newTestEngine(tt.env)
			got, err := eng.Resolve(newConfig(map[string]string{"BR": "$GOLOCK_BRANCH", "ENVV": "$GOLOCK_ENV"}))
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			key := "BR"
			if tt.name == "explicit empty wins" {
				key = "ENVV"
			}
			if got[key] != tt.want {
				t.Errorf("%s = %q, want %q", key, got[key], tt.want)
			}
		})
	}
}

// TestResolveGolockBuiltinItemShadow: a schema item named GOLOCK_*
// shadows the builtin (recorded deviation from strict §4.9 reserved
// semantics — WP E12S3 scope 3).
func TestResolveGolockBuiltinItemShadow(t *testing.T) {
	eng := newTestEngine(ciEnv)
	got, err := eng.Resolve(newConfig(map[string]string{
		"GOLOCK_PLATFORM": "shadow.example.com",
		"PLAT":            "$GOLOCK_PLATFORM",
	}))
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if got["PLAT"] != "shadow.example.com" {
		t.Errorf("PLAT = %q, want shadow.example.com (item shadows builtin)", got["PLAT"])
	}
}

// TestResolveGolockBuiltinUnreferencedAbsent: unreferenced builtins do
// not exist — no GOLOCK_* injection into the result (opt-in, §4.9;
// matches the UnknownRef behavior).
func TestResolveGolockBuiltinUnreferencedAbsent(t *testing.T) {
	eng := newTestEngine(ciEnv)
	got, err := eng.Resolve(newConfig(map[string]string{"A": "1"}))
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	for key := range got {
		if strings.HasPrefix(key, "GOLOCK_") {
			t.Errorf("result contains injected builtin key %q (unreferenced builtins must be absent)", key)
		}
	}
	if got["A"] != "1" {
		t.Errorf("A = %q, want 1", got["A"])
	}
}

// TestResolveGolockBuiltinLocal: locally every referenced builtin
// resolves to its documented local value (no error — builtins exist
// once referenced), and the fallback resolver applies its default on
// the empty values.
func TestResolveGolockBuiltinLocal(t *testing.T) {
	eng := newTestEngine(nil)
	got, err := eng.Resolve(newConfig(map[string]string{
		"ENVV": "$GOLOCK_ENV",
		"ISC":  "$GOLOCK_IS_CI",
		"PLAT": "$GOLOCK_PLATFORM",
		"BR":   "$GOLOCK_BRANCH",
		"FB":   "${GOLOCK_BRANCH:-fallback}",
		"OS":   "$GOLOCK_OS",
	}))
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	want := map[string]string{
		"ENVV": "development",
		"ISC":  "false",
		"PLAT": "",
		"BR":   "",
		"FB":   "fallback",
		"OS":   runtime.GOOS,
	}
	for key, wantVal := range want {
		if got[key] != wantVal {
			t.Errorf("%s = %q, want %q", key, got[key], wantVal)
		}
	}
}

// TestResolveGolockBuiltinUnknown: unknown GOLOCK_* names stay unknown
// references (GOLOCK_RUNTIME is JS-specific and out of scope — §4.9).
func TestResolveGolockBuiltinUnknown(t *testing.T) {
	for _, key := range []string{"GOLOCK_FOO", "GOLOCK_RUNTIME"} {
		eng := newTestEngine(ciEnv)
		_, err := eng.Resolve(newConfig(map[string]string{"A": "$" + key}))
		if err == nil {
			t.Fatalf("Resolve($%s) error = nil, want unknown-reference error", key)
		}
		if !IsUnknownRef(err) {
			t.Errorf("Resolve($%s) error = %v, want *UnknownRefError", key, err)
		}
	}
}

// TestResolveGolockBuiltinRealEnv exercises the os.LookupEnv path (the
// default engine lookup) with t.Setenv isolation — the production
// wiring.
func TestResolveGolockBuiltinRealEnv(t *testing.T) {
	for _, name := range platform.DetectionEnvs() {
		t.Setenv(name, "")
	}
	// GOLOCK_ENV must be truly UNSET for the builtin to be reachable:
	// the process.env layer treats a set-but-empty value as an explicit
	// empty hit (§4.10), so the t.Setenv("")-clear above is not enough
	// for this one variable.
	if old, ok := os.LookupEnv("GOLOCK_ENV"); ok {
		t.Cleanup(func() { _ = os.Setenv("GOLOCK_ENV", old) })
		_ = os.Unsetenv("GOLOCK_ENV")
	} else {
		t.Cleanup(func() { _ = os.Unsetenv("GOLOCK_ENV") })
	}
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("GITHUB_REF", "refs/heads/main")
	t.Setenv("GITHUB_SHA", "abcdef1234567890")

	eng := NewEngine()
	got, err := eng.Resolve(newConfig(map[string]string{
		"BR":   "$GOLOCK_BRANCH",
		"ENVV": "$GOLOCK_ENV",
		"SHAS": "$GOLOCK_COMMIT_SHA_SHORT",
	}))
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if got["BR"] != "main" || got["ENVV"] != "production" || got["SHAS"] != "abcdef1" {
		t.Errorf("resolved = %+v, want main/production/abcdef1", got)
	}
}
