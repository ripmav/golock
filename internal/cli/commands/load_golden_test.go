package commands

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/cli"
)

// goldenFixture is the .env input of the golden tests. Its keys are
// prefixed (GOLDEN_*) so process.env overrides in resolve (highest
// precedence layer) cannot collide with the fixture.
//
// Expected resolutions under the current pipeline semantics (expand
// layer; double quotes/backticks are literal characters there):
//
//	GOLDEN_SIMPLE   = golock
//	GOLDEN_EMPTY    = (empty — renders as KEY=)
//	GOLDEN_TOKEN    = hunter2   (@sensitive, 7 runes: short → fully masked in --agent)
//	GOLDEN_LONGTOKEN= supersecretvalue123 (@sensitive, 19 runes: exercises the §6.2 prefix mask)
//	GOLDEN_HASHED   = "a#b"     (quotes kept; # protected by quotes)
//	GOLDEN_DOLLARED = cost$5    (\$ unescapes to $)
//	GOLDEN_CONCAT   = "pregolockpost" (ref expansion inside quotes)
//	GOLDEN_LEAKED   = x hunter2 y     (@public; embeds the secret)
//
// WP E4S2 adaptation: the sensitivity model (E4S1) defaults bare items
// to sensitive, so --agent masks ALL undecorated values; GOLDEN_LEAKED
// carries @public so the golden still demonstrates embedded-secret
// masking in a non-redacted value.
const goldenFixture = `# golock E3S2 golden fixture

# @sensitive
GOLDEN_TOKEN=hunter2
# @sensitive
GOLDEN_LONGTOKEN=supersecretvalue123
# @public
GOLDEN_LEAKED=x hunter2 y
GOLDEN_SIMPLE=golock
GOLDEN_EMPTY=
GOLDEN_HASHED="a#b"
GOLDEN_DOLLARED=cost\$5
GOLDEN_CONCAT="pre${GOLDEN_SIMPLE}post"
`

// runGoldenLoad executes the load command through the full CLI stack
// (registry + kong + command) against a temp dir holding the golden
// fixture, and returns exit code, stdout and stderr.
func runGoldenLoad(t *testing.T, extraArgs ...string) (code int, stdout, stderr string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(goldenFixture), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(NewLoadCommand(&outBuf, &errBuf))
	args := append([]string{"load", dir}, extraArgs...)
	code = cli.New(reg).Run(args, &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String()
}

// assertGolden compares got against the golden file testdata/name.
func assertGolden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s: %v", path, err)
	}
	if got != string(want) {
		t.Errorf("output does not match golden %s:\ngot:\n%s\nwant:\n%s", path, got, want)
	}
}

func TestLoadGoldenFormats(t *testing.T) {
	tests := []struct {
		name   string
		args   []string
		golden string
	}{
		{name: "env is the default format", args: nil, golden: "load-env.golden"},
		{name: "explicit env format", args: []string{"--format", "env"}, golden: "load-env.golden"},
		{name: "json format", args: []string{"--format", "json"}, golden: "load-json.golden"},
		{name: "agent redacts and implies json", args: []string{"--agent"}, golden: "load-agent.golden"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, stdout, stderr := runGoldenLoad(t, tt.args...)
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if stderr != "" {
				t.Errorf("stderr = %q, want empty", stderr)
			}
			assertGolden(t, tt.golden, stdout)
		})
	}
}

func TestLoadAgentNeverLeaksSecret(t *testing.T) {
	// Security-relevant (§6.2 inspiration): the secret appears on its
	// own key AND embedded in another value; --agent must redact both.
	code, stdout, _ := runGoldenLoad(t, "--agent")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	if strings.Contains(stdout, "hunter2") {
		t.Errorf("secret leaked into --agent output:\n%s", stdout)
	}
}

func TestLoadErrors(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantStderr string
	}{
		{
			name:       "missing path fails",
			args:       []string{filepath.Join(os.TempDir(), "golock-e3s2-does-not-exist")},
			wantStderr: "does not exist",
		},
		{
			name:       "unknown format fails",
			args:       []string{"--format", "yaml"},
			wantStderr: `unknown format "yaml"`,
		},
		{
			name:       "agent with explicit env format conflicts",
			args:       []string{"--agent", "--format", "env"},
			wantStderr: "--agent implies JSON output",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Errors before/around the load need no fixture dir; the
			// missing-path case uses a guaranteed-absent path. For the
			// other cases a fixture dir is required as the positional.
			var args []string
			if tt.name == "missing path fails" {
				args = tt.args
			} else {
				dir := t.TempDir()
				if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(goldenFixture), 0o644); err != nil {
					t.Fatal(err)
				}
				args = append(append([]string{}, tt.args...), dir)
			}
			var outBuf, errBuf bytes.Buffer
			reg := cli.NewRegistry()
			reg.Register(NewLoadCommand(&outBuf, &errBuf))
			code := cli.New(reg).Run(append([]string{"load"}, args...), &outBuf, &errBuf)
			if code != 1 {
				t.Errorf("exit code = %d, want 1 (stdout: %q)", code, outBuf.String())
			}
			if outBuf.String() != "" {
				t.Errorf("stdout = %q, want empty on error", outBuf.String())
			}
			if !strings.Contains(errBuf.String(), tt.wantStderr) {
				t.Errorf("stderr = %q, want substring %q", errBuf.String(), tt.wantStderr)
			}
		})
	}
}

func TestLoadEnvFlagSelectsCurrentEnv(t *testing.T) {
	// --env wiring (E2S3 fallback): with no @currentEnv decorator,
	// --env test loads .env.test on top of the base files.
	dir := t.TempDir()
	base := "GOLDEN_A=base\n"
	test := "GOLDEN_A=tested\n"
	for name, content := range map[string]string{".env": base, ".env.test": test} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run := func(extra ...string) string {
		var outBuf, errBuf bytes.Buffer
		reg := cli.NewRegistry()
		reg.Register(NewLoadCommand(&outBuf, &errBuf))
		args := append([]string{"load"}, extra...)
		args = append(args, dir)
		if code := cli.New(reg).Run(args, &outBuf, &errBuf); code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, errBuf.String())
		}
		return outBuf.String()
	}
	if got := run(); got != "GOLDEN_A=base\n" {
		t.Errorf("without --env: got %q, want %q", got, "GOLDEN_A=base\n")
	}
	if got := run("--env", "test"); got != "GOLDEN_A=tested\n" {
		t.Errorf("with --env test: got %q, want %q", got, "GOLDEN_A=tested\n")
	}
}
