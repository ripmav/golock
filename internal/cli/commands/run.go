package commands

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"sort"
	"strings"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/errs"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/resolve"
)

// RunEnvMarker is the environment variable set in the child process to
// signal that golock injected the environment (WP E3S3 scope item 5,
// epic test criterion).
const RunEnvMarker = "__GOLOCK_RUN"

// RunArgs are the flags of the run command (WP E3S3).
type RunArgs struct {
	// Path is the data-source path (--path): a directory (base
	// auto-load) or a single file. Empty selects the working
	// directory. Unlike load, run uses a flag (not a positional)
	// because its positional slot belongs to the child command.
	Path string `name:"path" placeholder:"PATH" help:"Data source (directory or file). Defaults to the current directory."`
	// Env is the --env fallback for @currentEnv selection (E2S3).
	Env string `name:"env" placeholder:"ENV" help:"Current environment (fallback for @currentEnv)."`
	// Cmd is the child command with its arguments: everything after
	// the command name (kong passthrough; a leading -- separator is
	// stripped in runRun). Required.
	Cmd []string `arg:"" passthrough:"" required:"" placeholder:"CMD" help:"Command to run with resolved variables injected."`
}

// NewRunCommand returns the run command (WP E3S3): it loads the
// env-spec config via load.Load, resolves values via
// resolve.Resolve and starts a child process whose environment is the
// ambient environment plus the resolved values (run values win), with
// __GOLOCK_RUN=1 set. The child's stdout/stderr pass through a
// redaction pipe (errs.Scrubber) so @sensitive values cannot leak via
// child output. The child exit code is propagated via cli.ExitError
// (signal kills use the 128+N convention).
func NewRunCommand(stdout, stderr io.Writer) *cli.Command {
	return &cli.Command{
		Name: "run",
		Help: "Run a command with the resolved env-spec variables injected.",
		Args: &RunArgs{},
		Run: func(args any) error {
			return runRun(args.(*RunArgs), stdout, stderr)
		},
	}
}

// runRun is the run command implementation.
func runRun(ra *RunArgs, stdout, stderr io.Writer) error {
	cmdArgs := childArgs(ra.Cmd)
	if len(cmdArgs) == 0 {
		return fmt.Errorf("no command given (usage: golock run [flags] -- <cmd> [args...])")
	}
	path := ra.Path
	if path == "" {
		path = "."
	}
	cfg, err := load.Load(path, load.LoadOptions{Env: ra.Env})
	if err != nil {
		return err
	}
	for _, warning := range cfg.Warnings {
		_, _ = fmt.Fprintf(stderr, "warning: %s\n", warning)
	}
	res, err := resolve.NewEngine().Resolve(cfg)
	if err != nil {
		// WP E4S2: resolve errors can quote raw values (§6.2 error
		// scrubbing); secrets are removed with the *** placeholder.
		return scrubbedError(cfg, nil, err)
	}
	scrubber := errs.NewScrubber(decoratedSecrets(cfg, res)...)
	// shortcut: context.Background — no timeout/cancellation wiring;
	// signal forwarding to the child (SIGTERM/INT/...) is a documented
	// follow-up (docs/tasks/E3S3.md out-of-scope list). Only the exit
	// code propagates.
	child := exec.CommandContext(context.Background(), cmdArgs[0], cmdArgs[1:]...)
	child.Env = childEnv(res)
	child.Stdout = scrubWriter{w: stdout, s: scrubber}
	child.Stderr = scrubWriter{w: stderr, s: scrubber}
	// shortcut: child stdin is not wired (deterministic core behavior;
	// stdin forwarding is a follow-up, not in the E3S3 scope).
	if err := child.Run(); err != nil {
		if _, ok := errors.AsType[*exec.ExitError](err); ok {
			return &cli.ExitError{Code: childExitCode(child.ProcessState)}
		}
		// Spawn failure (e.g. command not found): a golock error.
		return err
	}
	return nil
}

// childArgs extracts the child command from the parsed passthrough
// args: kong may keep the leading -- separator token in the passthrough
// slice; strip exactly one leading "--" if present.
func childArgs(cmd []string) []string {
	if len(cmd) > 0 && cmd[0] == "--" {
		return cmd[1:]
	}
	return cmd
}

// childEnv builds the child environment (WP E3S3 scope item 2, all
// mode): the ambient environment plus every resolved value (run values
// override ambient keys), plus __GOLOCK_RUN=1. Keys are sorted for
// deterministic output.
func childEnv(res resolve.Result) []string {
	env := make(map[string]string, len(os.Environ())+len(res)+1)
	for _, entry := range os.Environ() {
		if key, value, ok := strings.Cut(entry, "="); ok {
			env[key] = value
		}
	}
	maps.Copy(env, res)
	env[RunEnvMarker] = "1"
	keys := make([]string, 0, len(env))
	for key := range env {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(env))
	for _, key := range keys {
		out = append(out, key+"="+env[key])
	}
	return out
}

// scrubWriter wraps an io.Writer and redacts registered secrets from
// everything written through it (WP E3S3 scope item 4, redaction
// pipe). Scrubbing happens per Write chunk: a secret split across two
// chunk boundaries would not be caught; in practice pipes deliver
// coherent chunks and the scrubber is longest-first exact matching
// (§6 inspiration), so this is an accepted core limitation
// (docs/tasks/E3S3.log.md).
type scrubWriter struct {
	w io.Writer
	s *errs.Scrubber
}

// Write scrubs the payload and writes it to the wrapped writer. The
// scrubbed text may be shorter than p (redaction replaces secrets with
// shorter placeholders); io.Writer semantics require reporting len(p)
// when the underlying write fully succeeded (os/exec would otherwise
// raise io.ErrShortWrite).
func (sw scrubWriter) Write(p []byte) (int, error) {
	if _, err := sw.w.Write([]byte(sw.s.Scrub(string(p)))); err != nil {
		return 0, err
	}
	return len(p), nil
}
