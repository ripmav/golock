package commands

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/sensitivity"
)

// runFixture is the .env input of the run tests. Keys are prefixed
// (RUN_*) so process.env overrides in resolve (highest precedence
// layer) cannot collide with the fixture. RUN_SECRET is @sensitive;
// the passthrough items carry @public — under the E4S1 model (WP
// E4S3) everything is sensitive by default, so an unmarked value is
// stream-redacted like a secret.
const runFixture = `# golock E3S3 run fixture
# @public
RUN_PLAIN=visible
# @sensitive
RUN_SECRET=hunter2
# @public
RUN_LEAKED=x hunter2 y
# @public
RUN_OVERRIDE=config-value
`

// splitFixture feeds the chunk-boundary tests (WP E4S3): a single
// sensitive value long enough that its split halves are not secrets on
// their own.
const splitFixture = `# golock E4S3 split fixture
# @sensitive
SPLIT_SECRET=hunter2secret
`

// runGolockFixture executes the run command through the full CLI stack
// against a temp dir holding the given fixture; returns exit code,
// stdout and stderr.
func runGolockFixture(t *testing.T, fixture string, extraArgs ...string) (code int, stdout, stderr string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(fixture), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(NewRunCommand(&outBuf, &errBuf))
	args := append([]string{"run", "--path", dir, "--"}, extraArgs...)
	code = cli.New(reg).Run(args, &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String()
}

// runGolockWithFlags runs the command with explicit flag args placed
// before the -- separator, then the child command.
func runGolockWithFlags(t *testing.T, fixture string, flags, cmd []string) (code int, stdout, stderr string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(fixture), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(NewRunCommand(&outBuf, &errBuf))
	args := append([]string{"run", "--path", dir}, flags...)
	args = append(args, append([]string{"--"}, cmd...)...)
	code = cli.New(reg).Run(args, &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String()
}

// runGolock executes the run command through the full CLI stack
// (registry + kong + command) against a temp dir holding the run
// fixture, and returns exit code, stdout and stderr.
func runGolock(t *testing.T, extraArgs ...string) (code int, stdout, stderr string) {
	t.Helper()
	return runGolockFixture(t, runFixture, extraArgs...)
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
		{name: "__GOLOCK_RUN=1 is set", script: `echo "$__GOLOCK_RUN"`, want: "1\n"},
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
	// WP E4S3: the run stream uses the §6.2 ▒-mask (E4S2 output-route
	// decision) instead of the E3S3 stopgap *** placeholder; short
	// sensitive values (hunter2 < ShortValueLen) are fully masked.
	tests := []struct {
		name   string
		script string
		stream string // "stdout", "stderr" or "both"
		want   string // expected stream content when deterministic
	}{
		{name: "secret in child stdout", script: `echo "$RUN_SECRET"`, stream: "stdout"},
		{name: "secret in child stderr", script: `echo "$RUN_SECRET" >&2`, stream: "stderr"},
		{name: "secret embedded in another value", script: `echo "$RUN_LEAKED"`, stream: "stdout", want: "x \u2592\u2592\u2592\u2592\u2592\u2592\u2592 y\n"},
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
				if !strings.ContainsRune(stream.out, sensitivity.MaskRune) {
					t.Errorf("%s lacks the \u2592 mask: %q", stream.name, stream.out)
				}
				if tt.want != "" && stream.out != tt.want {
					t.Errorf("%s = %q, want %q", stream.name, stream.out, tt.want)
				}
			}
		})
	}
}

func TestRunNoSecretsNoRedaction(t *testing.T) {
	t.Parallel()
	// @public values are not registered as secrets (E4S1 model): the
	// stream passes them through unchanged.
	code, stdout, _ := runGolock(t, sh(`echo "$RUN_PLAIN"`)...)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	if stdout != "visible\n" {
		t.Errorf("stdout = %q, want %q", stdout, "visible\n")
	}
}

func TestRunRedactionSplitAcrossChunks(t *testing.T) {
	t.Parallel()
	// WP E4S3 chunk holdback + retention: the child writes the secret
	// in two chunks with a pause longer than the holdback window in
	// between; the secret-prefix tail is held back, so the reassembled
	// secret is matched and masked (without retention "hun" would be
	// flushed raw at the timer boundary).
	code, stdout, _ := runGolockFixture(t, splitFixture,
		sh(`printf 'hun'; sleep 0.25; printf 'ter2secret'`)...)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	want := sensitivity.Mask("hunter2secret", sensitivity.DefaultOptions())
	if stdout != want {
		t.Errorf("stdout = %q, want %q (split secret must be reassembled and masked)", stdout, want)
	}
}

func TestRunRedactionSplitWarningOnDrain(t *testing.T) {
	t.Parallel()
	// WP E4S3 split warning: the stream ends mid-secret; the drain
	// masks the partial value and warns (without quoting it).
	code, stdout, stderr := runGolockFixture(t, splitFixture, sh(`printf 'hun'`)...)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	if strings.Contains(stdout, "hun") {
		t.Errorf("stdout leaks the partial secret: %q", stdout)
	}
	if !strings.Contains(stderr, "mid-secret") {
		t.Errorf("stderr lacks the split warning: %q", stderr)
	}
}

func TestRunRedactionEnvOverride(t *testing.T) {
	// Not parallel: t.Setenv is incompatible with t.Parallel.
	t.Run("false disables redaction (stdout)", func(t *testing.T) {
		t.Setenv("_GOLOCK_REDACT_STDOUT", "false")
		code, stdout, _ := runGolock(t, sh(`echo "$RUN_SECRET"`)...)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0", code)
		}
		if stdout != "hunter2\n" {
			t.Errorf("stdout = %q, want the raw secret", stdout)
		}
	})
	t.Run("true forces redaction on a TTY", func(t *testing.T) {
		// env=true must flip the auto decision even for a TTY stream
		// (auto would pass it through raw).
		t.Setenv("_GOLOCK_REDACT_STDOUT", "1")
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(runFixture), 0o644); err != nil {
			t.Fatalf("write fixture: %v", err)
		}
		var outBuf, errBuf bytes.Buffer
		err := runRun(&RunArgs{Path: dir, Redact: "auto", Cmd: sh(`echo "$RUN_SECRET"`)},
			&outBuf, &errBuf, func(io.Writer) bool { return true },
			frozenEnv{getenv: os.Getenv, lookup: os.LookupEnv})
		if err != nil {
			t.Fatalf("run: %v", err)
		}
		if outBuf.String() != "\u2592\u2592\u2592\u2592\u2592\u2592\u2592\n" {
			t.Errorf("stdout = %q, want the masked secret", outBuf.String())
		}
	})
	t.Run("invalid value warns and falls back to auto", func(t *testing.T) {
		t.Setenv("_GOLOCK_REDACT_STDOUT", "yes")
		code, stdout, stderr := runGolock(t, sh(`echo "$RUN_SECRET"`)...)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0", code)
		}
		if !strings.Contains(stderr, RunRedactEnvVar) || !strings.Contains(stderr, "auto decision") {
			t.Errorf("stderr lacks the env warning: %q", stderr)
		}
		if strings.Contains(stdout, "hunter2") {
			t.Errorf("stdout leaks the secret (auto = scrub for pipes): %q", stdout)
		}
	})
}

func TestRunRedactionFlagsOverride(t *testing.T) {
	// Not parallel: t.Setenv is incompatible with t.Parallel.
	tests := []struct {
		name    string
		flag    string
		env     string
		wantRaw bool
	}{
		{name: "--redact=off beats the env override", flag: "--redact=off", env: "true", wantRaw: true},
		{name: "--redact=force beats the env override", flag: "--redact=force", env: "false", wantRaw: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("_GOLOCK_REDACT_STDOUT", tt.env)
			// Flags must precede the -- separator (everything after it
			// belongs to the child command).
			code, stdout, _ := runGolockWithFlags(t, runFixture, []string{tt.flag}, sh(`echo "$RUN_SECRET"`))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0", code)
			}
			raw := strings.Contains(stdout, "hunter2")
			if raw != tt.wantRaw {
				t.Errorf("stdout = %q, raw = %v, want raw = %v", stdout, raw, tt.wantRaw)
			}
		})
	}
}

func TestRunTTYStaysRaw(t *testing.T) {
	t.Parallel()
	// WP E4S3 per-stream auto: a TTY stdout passes through raw even
	// though the stream carries secrets. The TTY decision is injected
	// (a real pty is not available in tests); the production detector
	// is defaultIsTTY.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(runFixture), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	var outBuf, errBuf bytes.Buffer
	err := runRun(&RunArgs{Path: dir, Redact: "auto", Cmd: sh(`echo "$RUN_SECRET"`)},
		&outBuf, &errBuf, func(io.Writer) bool { return true },
		frozenEnv{getenv: os.Getenv, lookup: os.LookupEnv})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if outBuf.String() != "hunter2\n" {
		t.Errorf("stdout = %q, want the raw secret (TTY passthrough)", outBuf.String())
	}
}

func TestDecideRedactionPrecedence(t *testing.T) {
	t.Parallel()
	rawTTY := func(io.Writer) bool { return true }
	rawPipe := func(io.Writer) bool { return false }
	tests := []struct {
		name     string
		mode     string
		env      string
		isTTY    func(io.Writer) bool
		want     bool
		wantWarn bool
	}{
		{name: "auto + pipe scrubs", mode: "auto", isTTY: rawPipe, want: true},
		{name: "auto + tty raw", mode: "auto", isTTY: rawTTY, want: false},
		{name: "env true beats tty raw", mode: "auto", env: "true", isTTY: rawTTY, want: true},
		{name: "env false beats pipe scrub", mode: "auto", env: "false", isTTY: rawPipe, want: false},
		{name: "invalid env falls back to auto", mode: "auto", env: "maybe", isTTY: rawPipe, want: true, wantWarn: true},
		{name: "force beats env false", mode: "force", env: "false", isTTY: rawPipe, want: true},
		{name: "off beats env true", mode: "off", env: "true", isTTY: rawTTY, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, warning := decideRedaction(tt.mode, tt.env, nil, tt.isTTY)
			if got != tt.want {
				t.Errorf("decideRedaction(%q, %q) = %v, want %v", tt.mode, tt.env, got, tt.want)
			}
			if (warning != "") != tt.wantWarn {
				t.Errorf("warning = %q, wantWarn = %v", warning, tt.wantWarn)
			}
		})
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
