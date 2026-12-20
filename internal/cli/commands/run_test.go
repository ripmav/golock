package commands

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/cli"
)

// runFixture is the .env input of the run tests. Keys are prefixed
// (RUN_*) so process.env overrides in resolve (highest precedence
// layer) cannot collide with the fixture. RUN_SECRET is @sensitive.
const runFixture = `# golock E3S3 run fixture
RUN_PLAIN=visible
# @sensitive
RUN_SECRET=hunter2
RUN_LEAKED=x hunter2 y
RUN_OVERRIDE=config-value
`

// runGolock executes the run command through the full CLI stack
// (registry + kong + command) against a temp dir holding the run
// fixture, and returns exit code, stdout and stderr.
func runGolock(t *testing.T, extraArgs ...string) (code int, stdout, stderr string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(runFixture), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(NewRunCommand(&outBuf, &errBuf))
	args := append([]string{"run", "--path", dir, "--"}, extraArgs...)
	code = cli.New(reg).Run(args, &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String()
}

// sh runs a shell snippet as child command (tests only; the run
// command itself has no shell semantics).
func sh(script string) []string {
	return []string{"sh", "-c", script}
}

func TestRunExitCodePropagation(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		script string
		want   int
	}{
		{name: "child exit 0", script: "true", want: 0},
		{name: "child exit 3 propagates", script: "exit 3", want: 3},
		{name: "child exit 42 propagates", script: "exit 42", want: 42},
		{name: "signal kill uses 128+N (SIGTERM=15)", script: "kill -TERM $$", want: 143},
		{name: "signal kill uses 128+N (SIGKILL=9)", script: "kill -KILL $$", want: 137},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			code, _, _ := runGolock(t, sh(tt.script)...)
			if code != tt.want {
				t.Errorf("exit code = %d, want %d", code, tt.want)
			}
		})
	}
}

func TestRunEnvInjection(t *testing.T) {
	// Not parallel: t.Setenv is incompatible with t.Parallel.
	tests := []struct {
		name   string
		script string
		want   string
	}{
		{name: "resolved value reaches child", script: `echo "$RUN_PLAIN"`, want: "visible\n"},
		{name: "__VARLOCK_RUN=1 is set", script: `echo "$__VARLOCK_RUN"`, want: "1\n"},
		{name: "ambient env passes through", script: `echo "$RUN_AMBIENT_ONLY"`, want: "from-ambient\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("RUN_AMBIENT_ONLY", "from-ambient")
			code, stdout, _ := runGolock(t, sh(tt.script)...)
			if code != 0 {
				t.Fatalf("exit code = %d, want 0", code)
			}
			if stdout != tt.want {
				t.Errorf("stdout = %q, want %q", stdout, tt.want)
			}
		})
	}
}

func TestRunRedaction(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		script string
		stream string // "stdout", "stderr" or "both"
	}{
		{name: "secret in child stdout", script: `echo "$RUN_SECRET"`, stream: "stdout"},
		{name: "secret in child stderr", script: `echo "$RUN_SECRET" >&2`, stream: "stderr"},
		{name: "secret embedded in another value", script: `echo "$RUN_LEAKED"`, stream: "stdout"},
		{name: "secret in both streams", script: `echo "$RUN_SECRET"; echo "$RUN_SECRET" >&2`, stream: "both"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			code, stdout, stderr := runGolock(t, sh(tt.script)...)
			if code != 0 {
				t.Fatalf("exit code = %d, want 0", code)
			}
			for _, stream := range []struct{ name, out string }{{"stdout", stdout}, {"stderr", stderr}} {
				if stream.name == "stdout" && tt.stream != "stdout" && tt.stream != "both" {
					continue
				}
				if stream.name == "stderr" && tt.stream != "stderr" && tt.stream != "both" {
					continue
				}
				if strings.Contains(stream.out, "hunter2") {
					t.Errorf("%s leaks the secret: %q", stream.name, stream.out)
				}
				if !strings.Contains(stream.out, "***") {
					t.Errorf("%s lacks the redaction placeholder: %q", stream.name, stream.out)
				}
			}
		})
	}
}

func TestRunNoSecretsNoRedaction(t *testing.T) {
	t.Parallel()
	// Without @sensitive items the scrubber is a pass-through.
	code, stdout, _ := runGolock(t, sh(`echo "$RUN_PLAIN"`)...)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	if stdout != "visible\n" {
		t.Errorf("stdout = %q, want %q", stdout, "visible\n")
	}
}

func TestRunMissingCommand(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(runFixture), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(NewRunCommand(&outBuf, &errBuf))
	// kong rejects an empty passthrough (CMD required).
	code := cli.New(reg).Run([]string{"run", "--path", dir}, &outBuf, &errBuf)
	if code != 1 {
		t.Errorf("exit code = %d, want 1 (missing command)", code)
	}
}

func TestRunChildNotFound(t *testing.T) {
	t.Parallel()
	// Spawn failure is a golock error (exit 1), not a propagated code.
	code, _, stderr := runGolock(t, "golock-nosuchcommand-e3s3")
	if code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	if !strings.Contains(stderr, "golock-nosuchcommand-e3s3") {
		t.Errorf("stderr should name the missing command: %q", stderr)
	}
}

func TestRunResolvePrecedenceAmbientWins(t *testing.T) {
	// Not parallel: t.Setenv is incompatible with t.Parallel.
	// resolve treats process.env as the highest precedence layer, so a
	// colliding ambient value wins — the injection must faithfully
	// carry the resolved value into the child (not re-inject the old
	// ambient one). The fixture sets RUN_OVERRIDE=config-value; the
	// ambient env sets RUN_OVERRIDE=ambient-value; the child must see
	// the ambient value (resolve precedence), proving the env merge is
	// consistent with resolve.
	t.Setenv("RUN_OVERRIDE", "ambient-value")
	code, stdout, _ := runGolock(t, sh(`echo "$RUN_OVERRIDE"`)...)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	if stdout != "ambient-value\n" {
		t.Errorf("stdout = %q, want %q", stdout, "ambient-value\n")
	}
}

func TestChildArgsStripsLeadingSeparator(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   []string
		want []string
	}{
		{name: "nil stays nil", in: nil, want: nil},
		{name: "leading -- stripped", in: []string{"--", "sh", "-c", "true"}, want: []string{"sh", "-c", "true"}},
		{name: "no separator untouched", in: []string{"sh", "-c", "true"}, want: []string{"sh", "-c", "true"}},
		{name: "only -- becomes empty", in: []string{"--"}, want: []string{}},
		{name: "inner -- untouched", in: []string{"sh", "-c", "--"}, want: []string{"sh", "-c", "--"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := childArgs(tt.in)
			if len(got) != len(tt.want) {
				t.Fatalf("childArgs(%q) = %q, want %q", tt.in, got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("childArgs(%q) = %q, want %q", tt.in, got, tt.want)
					break
				}
			}
		})
	}
}
