package cli

import (
	"strings"
	"testing"
)

// TestRunBareInvocationWithRegisteredCommands pins the E3S2
// forward-compat decision (docs/tasks/E3S2.log.md): once commands are
// registered, a bare `golock` invocation must still produce the
// friendly missing-command hint (usage + "missing command" on stderr,
// exit 1) instead of kong's checkMissingChildren ParseError
// ("expected one of ..."). The root grammar carries a no-op Run
// method for exactly this reason; this test is the regression guard.
func TestRunBareInvocationWithRegisteredCommands(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	reg.Register(&Command{
		Name: "load",
		Help: "Load the env-spec config.",
		Run:  func(any) error { return nil },
	})
	reg.Register(&Command{
		Name: "run",
		Help: "Run a command.",
	})

	code, stdout, stderr := runApp(t, nil, reg)
	if code != 1 {
		t.Errorf("exit code = %d, want 1 (stderr: %q)", code, stderr)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty", stdout)
	}
	if !strings.Contains(stderr, "missing command") {
		t.Errorf("stderr = %q, want substring %q", stderr, "missing command")
	}
	if !strings.Contains(stderr, "Usage: golock") {
		t.Errorf("stderr = %q, want usage hint", stderr)
	}
	// The kong ParseError wording must NOT surface (that was the bug
	// this decision fixes).
	if strings.Contains(stderr, "expected one of") {
		t.Errorf("stderr = %q, must not contain kong's missing-children error", stderr)
	}
}

// TestRunRegisteredCommandStillDispatches guards the other side of the
// decision: the root Run marker must not swallow command dispatch.
func TestRunRegisteredCommandStillDispatches(t *testing.T) {
	t.Parallel()
	var ran bool
	reg := NewRegistry()
	reg.Register(&Command{
		Name: "ping",
		Help: "Ping.",
		Run:  func(any) error { ran = true; return nil },
	})
	code, _, stderr := runApp(t, []string{"ping"}, reg)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if !ran {
		t.Error("command Run was not dispatched")
	}
}
