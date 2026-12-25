package commands

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/complete"
)

// runComplete executes the CLI with the given registry and args. The
// registry must be built around the same writers the caller reads from
// (the complete command captures its stdout at construction).
func runComplete(t *testing.T, reg *cli.Registry, stdout, stderr io.Writer, args ...string) (code int) {
	t.Helper()
	return cli.New(reg).Run(args, stdout, stderr)
}

// TestCompleteCommandWiring pins the command wiring itself (WP E12S2
// A1): every valid shell prints a script (exit 0); a missing or invalid
// shell errors on stderr listing the four valid values (exit 1). The
// grammar here holds only the complete command — the real-grammar drift
// coverage is TestCompleteRealGrammarDrift below.
func TestCompleteCommandWiring(t *testing.T) {
	t.Parallel()
	for _, shell := range complete.Shells {
		t.Run(shell, func(t *testing.T) {
			t.Parallel()
			var outBuf, errBuf bytes.Buffer
			reg := cli.NewRegistry()
			reg.Register(NewCompleteCommand(&outBuf))
			code := runComplete(t, reg, &outBuf, &errBuf, "complete", shell)
			if code != 0 {
				t.Fatalf("complete %s: exit code = %d, want 0 (stderr: %q)", shell, code, errBuf.String())
			}
			if outBuf.Len() == 0 {
				t.Fatalf("complete %s: empty script", shell)
			}
			// The script is generated from the current grammar: it must
			// know the complete command itself and the root --version
			// flag (both present in any grammar built by internal/cli).
			for _, want := range []string{"complete", "--version"} {
				if !strings.Contains(outBuf.String(), want) {
					t.Errorf("complete %s: script does not mention %q", shell, want)
				}
			}
		})
	}
	for _, name := range []string{"missing", "bogus"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var outBuf, errBuf bytes.Buffer
			reg := cli.NewRegistry()
			reg.Register(NewCompleteCommand(&outBuf))
			args := []string{"complete"}
			if name != "missing" {
				args = append(args, name)
			}
			code := runComplete(t, reg, &outBuf, &errBuf, args...)
			if code != 1 {
				t.Errorf("complete %s: exit code = %d, want 1", name, code)
			}
			if outBuf.Len() != 0 {
				t.Errorf("complete %s: stdout = %q, want empty", name, outBuf.String())
			}
			for _, want := range []string{"zsh", "bash", "fish", "powershell"} {
				if !strings.Contains(errBuf.String(), want) {
					t.Errorf("complete %s: stderr %q does not list %q", name, errBuf.String(), want)
				}
			}
		})
	}
}

// realRegistry builds the FULL command registry — keep in sync with
// cmd/golock/main.go (the registration there is the source of truth; a
// new command must be added in both places, otherwise the drift test
// below simply does not cover it yet).
func realRegistry(t *testing.T, stdout io.Writer) *cli.Registry {
	t.Helper()
	var errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(NewLoadCommand(stdout, &errBuf))
	reg.Register(NewRunCommand(stdout, &errBuf))
	reg.Register(NewPrintenvCommand(stdout, &errBuf))
	reg.Register(NewExplainCommand(stdout, &errBuf))
	reg.Register(NewInitCommand(stdout, &errBuf))
	reg.Register(NewGenerateKeyCommand(stdout, &errBuf))
	reg.Register(NewListKeyCommand(stdout, &errBuf))
	reg.Register(NewDeleteKeyCommand(stdout, &errBuf))
	reg.Register(NewEncryptCommand(stdout, &errBuf))
	reg.Register(NewRevealCommand(stdout, &errBuf))
	reg.Register(NewLockCommand(stdout, &errBuf))
	reg.Register(NewFreezeCommand(stdout, &errBuf))
	reg.Register(NewScanCommand(stdout, &errBuf))
	reg.Register(NewAuditCommand(stdout, &errBuf))
	reg.Register(NewFlattenCommand(stdout, &errBuf))
	reg.Register(NewCodegenCommand(stdout, &errBuf))
	reg.Register(NewTypegenCommand(stdout, &errBuf))
	reg.Register(NewCacheCommand(stdout, &errBuf))
	reg.Register(NewProxyCommand(stdout, &errBuf))
	reg.Register(NewCompleteCommand(stdout))
	return reg
}

// normalizeTokens strips the quoting/punctuation of the four script
// formats (bash wraps its word lists in double quotes; powershell emits
// 'word', elements; zsh/fish emit bare words) so command names can be
// matched as exact whitespace-separated tokens.
func normalizeTokens(script string) []string {
	cleaned := strings.NewReplacer("'", "", ",", "", "\"", "").Replace(script)
	return strings.Fields(cleaned)
}

// TestCompleteRealGrammarDrift generates all four scripts from the REAL
// golock grammar and asserts the real command tree appears in them
// (WP E12S2 A2): every registered command, a sample of the nested proxy
// tree (incl. the three-level proxy grant add), and the root flags.
// This catches generator regressions against the live grammar; a full
// golden pin of the real grammar is deliberately not done (every
// grammar change would force a regeneration without extra drift safety
// — docs/tasks/E12S2.log.md records the rationale).
func TestCompleteRealGrammarDrift(t *testing.T) {
	t.Parallel()
	wantTokens := []string{
		// Nested proxy tree (sample) + the three-level grant subcommand.
		"proxy", "run", "tunnel", "daemon", "add",
		// Root flags (kong-synthesised help + the grammar's version).
		"--version", "--help", "-h",
	}
	// Every registered command name — built before the parallel subtests
	// (realRegistry is construction-only; the commands never run here).
	{
		var probeOut bytes.Buffer
		probe := realRegistry(t, &probeOut)
		for _, cmd := range probe.Commands() {
			wantTokens = append(wantTokens, cmd.Name)
		}
	}
	for _, shell := range complete.Shells {
		t.Run(shell, func(t *testing.T) {
			t.Parallel()
			var outBuf, errBuf bytes.Buffer
			reg := realRegistry(t, &outBuf)
			code := runComplete(t, reg, &outBuf, &errBuf, "complete", shell)
			if code != 0 {
				t.Fatalf("complete %s: exit code = %d, want 0 (stderr: %q)", shell, code, errBuf.String())
			}
			if outBuf.Len() < 1024 {
				t.Fatalf("complete %s: script suspiciously short (%d bytes)", shell, outBuf.Len())
			}
			tokens := normalizeTokens(outBuf.String())
			tokenSet := make(map[string]bool, len(tokens))
			for _, tok := range tokens {
				tokenSet[tok] = true
			}
			for _, want := range wantTokens {
				if !tokenSet[want] {
					t.Errorf("complete %s: real-grammar token %q missing from the generated script", shell, want)
				}
			}
		})
	}
}
