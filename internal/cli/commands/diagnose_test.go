package commands

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/cli"
)

// diagnoseFixture is the .env input of the printenv/explain tests.
// Keys are prefixed (DIAG_*) so process.env overrides in resolve
// (highest precedence layer) cannot collide with the fixture;
// DIAG_OVERRIDE is overridden via t.Setenv in the override test.
//
// WP E4S2 adaptation: the root `@defaultSensitive=false` (separated
// from the first item by a blank line, so it is a ROOT decorator)
// opts the fixture out of the E4S1 default-sensitive model — the E3S4
// tests assert resolution-trace mechanics with plain values, not
// redaction (redaction has its own E4S2 tests).
const diagnoseFixture = `# @defaultSensitive=false

# golock E3S4 diagnose fixture
DIAG_PLAIN=visible
DIAG_BASE=base-value
DIAG_MID=$DIAG_BASE-mid
DIAG_TOP=$DIAG_MID-top
DIAG_FALLBACK=${DIAG_MISSING:-fallback-value}
DIAG_EXTREF=${DIAG_EXTVALUE:-fallback-ext}
DIAG_OVERRIDE=config-value
DIAG_BUILTIN=$GOLOCK_BRANCH
DIAG_BUILTIN_FB=${GOLOCK_BRANCH:-dev-branch}
DIAG_BUILTIN_CONCAT=pre-$GOLOCK_BRANCH-post
DIAG_STILL_UNKNOWN=${DIAG_NOPE_SURELY:-fallback-val}
`

// runDiagnose executes the printenv or explain command through the
// full CLI stack (registry + kong + command) against a temp dir
// holding the diagnose fixture, and returns exit code, stdout,
// stderr and the fixture directory.
func runDiagnose(t *testing.T, cmd string, extraArgs ...string) (code int, stdout, stderr, dir string) {
	t.Helper()
	dir = t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(diagnoseFixture), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(NewPrintenvCommand(&outBuf, &errBuf))
	reg.Register(NewExplainCommand(&outBuf, &errBuf))
	args := append([]string{cmd, "--path", dir}, extraArgs...)
	code = cli.New(reg).Run(args, &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String(), dir
}

func TestPrintenvExistingKey(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		key  string
		want string
	}{
		{name: "plain value", key: "DIAG_PLAIN", want: "visible\n"},
		{name: "ref value resolves", key: "DIAG_MID", want: "base-value-mid\n"},
		{name: "nested ref chain resolves", key: "DIAG_TOP", want: "base-value-mid-top\n"},
		{name: "fallback default wins over unknown ref", key: "DIAG_FALLBACK", want: "fallback-value\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			code, stdout, stderr, _ := runDiagnose(t, "printenv", tt.key)
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
			}
			if stdout != tt.want {
				t.Errorf("stdout = %q, want %q", stdout, tt.want)
			}
		})
	}
}

func TestPrintenvProcessEnvOnlyKey(t *testing.T) {
	// Not parallel: t.Setenv is incompatible with t.Parallel.
	t.Setenv("DIAG_ENV_ONLY", "from-env")
	code, stdout, stderr, _ := runDiagnose(t, "printenv", "DIAG_ENV_ONLY")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	if stdout != "from-env\n" {
		t.Errorf("stdout = %q, want %q", stdout, "from-env\n")
	}
}

func TestPrintenvMissingKey(t *testing.T) {
	t.Parallel()
	code, stdout, stderr, _ := runDiagnose(t, "printenv", "DIAG_NOPE")
	if code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty", stdout)
	}
	if !strings.Contains(stderr, `DIAG_NOPE`) || !strings.Contains(stderr, "not found") {
		t.Errorf("stderr = %q, want a not-found error naming the key", stderr)
	}
}

func TestExplainRefChain(t *testing.T) {
	// Not parallel: the process.env ref step needs t.Setenv.
	t.Setenv("DIAG_EXTVALUE", "external")
	code, stdout, stderr, dir := runDiagnose(t, "explain", "DIAG_TOP")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	for _, want := range []string{
		"KEY: DIAG_TOP",
		"source: " + filepath.Join(dir, ".env"),
		"raw value: $DIAG_MID-top",
		"resolution:",
		"$DIAG_MID → " + filepath.Join(dir, ".env"),
		"$DIAG_BASE → " + filepath.Join(dir, ".env"),
		"resolved: base-value-mid-top",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout missing %q (got:\n%s)", want, stdout)
		}
	}
	// The ref chain must be nested: DIAG_MID's own step ($DIAG_BASE)
	// is indented below it.
	if !strings.Contains(stdout, "    - $DIAG_BASE") {
		t.Errorf("stdout missing nested $DIAG_BASE step (got:\n%s)", stdout)
	}
}

func TestExplainProcessEnvRefStep(t *testing.T) {
	// Not parallel: t.Setenv is incompatible with t.Parallel.
	t.Setenv("DIAG_EXTVALUE", "external")
	code, stdout, stderr, _ := runDiagnose(t, "explain", "DIAG_EXTREF")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stdout, "$DIAG_EXTVALUE → process.env") {
		t.Errorf("stdout missing process.env ref step (got:\n%s)", stdout)
	}
}

func TestExplainProcessEnvOverride(t *testing.T) {
	// Not parallel: t.Setenv is incompatible with t.Parallel.
	t.Setenv("DIAG_OVERRIDE", "env-value")
	code, stdout, stderr, _ := runDiagnose(t, "explain", "DIAG_OVERRIDE")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	// Explicit override note: process.env wins and the config
	// resolution is superseded (E3S4 bug round 1 wording).
	wantNote := "override: process.env[DIAG_OVERRIDE] wins; the config resolution below is superseded"
	if !strings.Contains(stdout, wantNote) {
		t.Errorf("stdout missing override note %q (got:\n%s)", wantNote, stdout)
	}
	if !strings.Contains(stdout, "resolved: env-value") {
		t.Errorf("stdout missing process.env value (got:\n%s)", stdout)
	}
}

func TestExplainOverrideBeforeResolution(t *testing.T) {
	// Bug round 1 pin: a key defined in config AND in process.env, with
	// a differing config resolution — explain must state before the
	// resolution trace that process.env wins, so the shown ref chain is
	// not misread as the origin of the final value.
	dir := t.TempDir()
	// WP E4S2 adaptation: root @defaultSensitive=false (blank line →
	// root decorator) keeps this fixture's bare key unmasked, so the
	// test asserts the override mechanics, not redaction.
	fixture := "# @defaultSensitive=false\n\nOV_KEY=${OV_REF:-config-default}\n"
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(fixture), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	t.Setenv("OV_REF", "ref-value")
	t.Setenv("OV_KEY", "env-value")
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(NewExplainCommand(&outBuf, &errBuf))
	code := cli.New(reg).Run([]string{"explain", "--path", dir, "OV_KEY"}, &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, errBuf.String())
	}
	stdout := outBuf.String()
	if !strings.Contains(stdout, "resolved: env-value") {
		t.Errorf("stdout missing process.env value (got:\n%s)", stdout)
	}
	noteIdx := strings.Index(stdout, "override: process.env[OV_KEY] wins")
	resIdx := strings.Index(stdout, "resolution:")
	resolvedIdx := strings.Index(stdout, "resolved:")
	if noteIdx < 0 || resIdx < 0 || resolvedIdx < 0 {
		t.Fatalf("stdout missing override note or resolution lines (got:\n%s)", stdout)
	}
	if noteIdx > resIdx {
		t.Errorf("override note must precede the resolution trace (got:\n%s)", stdout)
	}
	if noteIdx > resolvedIdx {
		t.Errorf("override note must precede the resolved line (got:\n%s)", stdout)
	}
}

func TestExplainNoOverrideNote(t *testing.T) {
	t.Parallel()
	code, stdout, stderr, _ := runDiagnose(t, "explain", "DIAG_PLAIN")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	if strings.Contains(stdout, "override:") {
		t.Errorf("stdout must not contain an override note (got:\n%s)", stdout)
	}
	if !strings.Contains(stdout, "resolved: visible") {
		t.Errorf("stdout missing resolved value (got:\n%s)", stdout)
	}
}

// TestExplainBuiltinRefStep is the E12S3 bug round 1 regression:
// GOLOCK_* builtin refs (not in process.env) resolve through the
// platform-detection layer (Scope.lookup: process.env > config values
// > builtins > UnknownRefError) — explain must trace them as
// builtin-sourced, never "unknown" (which would contradict the
// resolved line). Covers refs inside fallbacks and concats
// (collectRefNames recursion reaches them) and keeps the genuine
// unknown branch intact.
func TestExplainBuiltinRefStep(t *testing.T) {
	// Not parallel: the skip guard reads process.env; the builtin-step
	// assertion needs GOLOCK_BRANCH absent (the process.env layer would
	// legitimately win if it were set).
	if _, ok := os.LookupEnv("GOLOCK_BRANCH"); ok {
		t.Skip("GOLOCK_BRANCH set in process.env; builtin-step assertions need it unset")
	}
	tests := []struct {
		name string
		key  string
		want []string
	}{
		{
			name: "builtin ref traces as builtin",
			key:  "DIAG_BUILTIN",
			want: []string{"- $GOLOCK_BRANCH → builtin (platform detection)"},
		},
		{
			name: "builtin ref inside fallback traces as builtin",
			key:  "DIAG_BUILTIN_FB",
			want: []string{"- $GOLOCK_BRANCH → builtin (platform detection)"},
		},
		{
			name: "builtin ref inside concat traces as builtin",
			key:  "DIAG_BUILTIN_CONCAT",
			want: []string{"- $GOLOCK_BRANCH → builtin (platform detection)"},
		},
		{
			name: "genuinely unknown ref still reports unknown",
			key:  "DIAG_STILL_UNKNOWN",
			want: []string{"- $DIAG_NOPE_SURELY → unknown (not in config, not in process.env)"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, stdout, stderr, _ := runDiagnose(t, "explain", tt.key)
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
			}
			for _, want := range tt.want {
				if !strings.Contains(stdout, want) {
					t.Errorf("stdout missing %q (got:\n%s)", want, stdout)
				}
			}
			// The E12S3 contradiction: a builtin-sourced ref must never
			// be reported as unknown alongside the resolved line.
			if tt.key == "DIAG_BUILTIN" || tt.key == "DIAG_BUILTIN_FB" || tt.key == "DIAG_BUILTIN_CONCAT" {
				if strings.Contains(stdout, "unknown") {
					t.Errorf("stdout must not report unknown for a builtin ref (got:\n%s)", stdout)
				}
			}
			if !strings.Contains(stdout, "resolved: ") {
				t.Errorf("stdout missing the resolved line (got:\n%s)", stdout)
			}
		})
	}
}

func TestExplainMissingKey(t *testing.T) {
	t.Parallel()
	code, stdout, stderr, _ := runDiagnose(t, "explain", "DIAG_NOPE")
	if code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty", stdout)
	}
	if !strings.Contains(stderr, "not found") {
		t.Errorf("stderr = %q, want a not-found error", stderr)
	}
}

func TestExplainProcessEnvOnlyKey(t *testing.T) {
	// Not parallel: t.Setenv is incompatible with t.Parallel.
	t.Setenv("DIAG_ENV_ONLY", "from-env")
	code, stdout, stderr, _ := runDiagnose(t, "explain", "DIAG_ENV_ONLY")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stdout, "source: process.env (no config item)") {
		t.Errorf("stdout missing process.env origin (got:\n%s)", stdout)
	}
	if !strings.Contains(stdout, "resolved: from-env") {
		t.Errorf("stdout missing resolved value (got:\n%s)", stdout)
	}
}
