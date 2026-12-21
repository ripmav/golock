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
	"sync"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/resolve"
	"github.com/ripmav/golock/internal/streamredact"
)

// RunEnvMarker is the environment variable set in the child process to
// signal that golock injected the environment (WP E3S3 scope item 5,
// epic test criterion).
const RunEnvMarker = "__GOLOCK_RUN"

// RunRedactEnvVar is the environment variable that overrides the
// per-stream redaction auto decision for the child's stdout (WP
// E4S3, §6.2 `_VARLOCK_REDACT_STDOUT` inspiration; the code uses the
// GOLOCK name per naming decision D9). Valid values are `true`/`false`
// (also `1`/`0`, case-insensitive); anything else warns and falls back
// to the auto decision. CLI flags (--redact) override the env var.
const RunRedactEnvVar = "_GOLOCK_REDACT_STDOUT"

// RunArgs are the flags of the run command (WP E3S3, E4S3).
type RunArgs struct {
	// Path is the data-source path (--path): a directory (base
	// auto-load) or a single file. Empty selects the working
	// directory. Unlike load, run uses a flag (not a positional)
	// because its positional slot belongs to the child command.
	Path string `name:"path" placeholder:"PATH" help:"Data source (directory or file). Defaults to the current directory."`
	// Env is the --env fallback for @currentEnv selection (E2S3).
	Env string `name:"env" placeholder:"ENV" help:"Current environment (fallback for @currentEnv)."`
	// Redact selects the child-output stream redaction mode (WP
	// E4S3): auto (TTY passes through raw, pipe/redirect scrubbed,
	// _GOLOCK_REDACT_STDOUT may override stdout), force (always
	// scrub) or off (never scrub). Flags override the env var.
	Redact string `name:"redact" placeholder:"MODE" default:"auto" enum:"auto,force,off" help:"Child-output redaction: auto (TTY raw, pipes scrubbed), force, or off."`
	// Frozen activates frozen loading (WP E6S3, §7.1): the E6S2
	// frozen env artifact is applied instead of loading and resolving
	// a data source at runtime (no schema/.env reading, no resolver
	// credentials); the child environment carries the frozen values
	// (frozen wins over the ambient environment). The path value is
	// optional (--frozen=PATH or --frozen PATH); the bare flag uses
	// .golock-frozen-env. Also activatable via the
	// _GOLOCK_USE_FROZEN_ENV env var (see resolveFrozen). With frozen
	// loading --path and --env are rejected; because the space form of
	// --frozen consumes the following plain token, place the flag as
	// --frozen=PATH (or before the -- separator) when naming the child
	// command directly after it.
	Frozen frozenFlag `name:"frozen" placeholder:"PATH" help:"Apply the frozen env artifact instead of a data source (optional path, default .golock-frozen-env; use --frozen=PATH before a bare child command)."`
	// Cmd is the child command with its arguments: everything after
	// the command name (kong passthrough; a leading -- separator is
	// stripped in runRun). Required.
	Cmd []string `arg:"" passthrough:"" required:"" placeholder:"CMD" help:"Command to run with resolved variables injected."`
}

// NewRunCommand returns the run command (WP E3S3): it loads the
// env-spec config via load.Load, resolves values via
// resolve.Resolve and starts a child process whose environment is the
// ambient environment plus the resolved values (run values win), with
// __GOLOCK_RUN=1 set. Since E5S4 the golock() resolver is wired in:
// golock("local:…") values are decrypted, golock(<prompt>)
// placeholders prompt (stderr) and write back (E5S3 resolver). Since
// E6S3 the command also supports frozen loading (--frozen /
// _GOLOCK_USE_FROZEN_ENV): the E6S2 frozen env artifact is applied
// instead of runtime resolution (no resolver is wired in frozen mode)
// and the frozen values win over the ambient environment. The
// child's stdout/stderr pass through
// streamredaction pipes (WP E4S3, §6.2): per-stream auto policy (TTY
// raw, pipe/redirect scrubbed, --redact and _GOLOCK_REDACT_STDOUT
// overrides), 100ms chunk holdback with secret-prefix retention, split
// warning and post-exit drain; the secrets come from the E4S1
// sensitivity model and are replaced by the §6.2 ▒-mask (E4S2 output
// route). The child exit code is propagated via cli.ExitError (signal
// kills use the 128+N convention).
func NewRunCommand(stdout, stderr io.Writer) *cli.Command {
	return newRunCommand(stdout, stderr, defaultIsTTY, frozenEnv{getenv: os.Getenv, lookup: os.LookupEnv})
}

// newRunCommand builds the run command with the given dependencies
// (see frozenEnv; tests inject their own environment).
func newRunCommand(stdout, stderr io.Writer, isTTY func(io.Writer) bool, env frozenEnv) *cli.Command {
	if env.getenv == nil {
		env.getenv = os.Getenv
	}
	if env.lookup == nil {
		env.lookup = os.LookupEnv
	}
	return &cli.Command{
		Name: "run",
		Help: "Run a command with the resolved env-spec variables injected.",
		Args: &RunArgs{},
		Run: func(args any) error {
			return runRun(args.(*RunArgs), stdout, stderr, isTTY, env)
		},
	}
}

// runRun is the run command implementation. isTTY reports whether a
// stream is a terminal device (injectable for tests; defaultIsTTY in
// production). In frozen mode (WP E6S3) the frozen artifact replaces
// the load+resolve pipeline: freeze.Read + freeze.Apply produce the
// result directly (boot-key overrides included) and a synthetic config
// feeds the redaction routes; any frozen error is hard (no runtime
// fallback). In injected-env mode (WP E6S4, __GOLOCK_ENV blob) the
// encrypted blob replaces the pipeline like the frozen file, but a
// drifted data source (freeze.CheckDrift) re-resolves through the
// normal load+resolve route; structural blob errors stay hard.
func runRun(ra *RunArgs, stdout, stderr io.Writer, isTTY func(io.Writer) bool, env frozenEnv) error {
	cmdArgs := childArgs(ra.Cmd)
	if len(cmdArgs) == 0 {
		return fmt.Errorf("no command given (usage: golock run [flags] -- <cmd> [args...])")
	}
	frozenPath, frozenActive := resolveFrozen(ra.Frozen, env)
	// WP E6S4: the __GOLOCK_ENV blob transport sits BETWEEN the frozen
	// file route and runtime resolution: --frozen wins (explicit flag);
	// otherwise an active injected env either REUSES the blob (drift
	// check passed — no re-resolution) or falls through to the normal
	// load+resolve pipeline (drift). Structural blob errors are hard.
	var (
		cfg      *load.Config
		res      resolve.Result
		injected = false
	)
	switch {
	case frozenActive:
		if err := checkFrozenRejections("--path", ra.Path, nil, ra.Env, env); err != nil {
			return err
		}
		var warnings []string
		var err error
		cfg, res, warnings, err = loadFrozen(frozenPath, env)
		if err != nil {
			return err
		}
		for _, warning := range warnings {
			_, _ = fmt.Fprintf(stderr, "warning: %s\n", warning)
		}
		injected = true
	default:
		if _, active := injectedBlob(env); active {
			if filter := env.getenv(LoadFilterEnvVar); filter != "" {
				return fmt.Errorf("injected env mode does not accept %s (no runtime resolution while the blob is reused); unset %s or drop %s", LoadFilterEnvVar, LoadFilterEnvVar, UseInjectedEnvVar)
			}
			srcPath := ra.Path
			if srcPath == "" {
				srcPath = "."
			}
			var (
				warnings    []string
				driftReason string
				err         error
			)
			cfg, res, warnings, driftReason, err = loadInjectedBlob(env, srcPath, ra.Env)
			if err != nil {
				return err
			}
			if driftReason != "" {
				// Provenance drifted (WP E6S4): re-resolve through the
				// normal pipeline (the blob is stale, not corrupt).
				_, _ = fmt.Fprintf(stderr, "warning: injected env drifted (%s): re-resolving the data source\n", driftReason)
			} else {
				for _, warning := range warnings {
					_, _ = fmt.Fprintf(stderr, "warning: %s\n", warning)
				}
				injected = true
			}
		}
	}
	if !injected {
		path := ra.Path
		if path == "" {
			path = "."
		}
		var err error
		cfg, err = load.Load(path, load.LoadOptions{Env: ra.Env})
		if err != nil {
			return err
		}
		for _, warning := range cfg.Warnings {
			_, _ = fmt.Fprintf(stderr, "warning: %s\n", warning)
		}
		res, err = resolve.NewEngine(newLockOption(stderr)).Resolve(cfg)
		if err != nil {
			// WP E4S2: resolve errors can quote raw values (§6.2 error
			// scrubbing); secrets are removed with the *** placeholder.
			return scrubbedError(cfg, nil, err)
		}
	}
	// WP E4S3: split warnings go to the raw stderr writer (bypassing
	// the scrub pipe) and never quote the partial secret.
	warn := func(format string, args ...any) {
		_, _ = fmt.Fprintf(stderr, "warning: "+format+"\n", args...)
	}
	stdoutW, drainStdout := newStreamWriter(cfg, res, ra.Redact, stdout, os.Getenv(RunRedactEnvVar), warn, isTTY)
	stderrW, drainStderr := newStreamWriter(cfg, res, ra.Redact, stderr, "", warn, isTTY)
	// shortcut: context.Background — no timeout/cancellation wiring;
	// signal forwarding to the child (SIGTERM/INT/...) is a documented
	// follow-up (docs/tasks/E3S3.md out-of-scope list). Only the exit
	// code propagates.
	child := exec.CommandContext(context.Background(), cmdArgs[0], cmdArgs[1:]...)
	child.Env = childEnv(res)
	child.Stdout = stdoutW
	child.Stderr = stderrW
	// shortcut: child stdin is not wired (deterministic core behavior;
	// stdin forwarding is a follow-up, not in the E3S3 scope).
	if err := child.Run(); err != nil {
		// The child has exited and exec waited for the copy
		// goroutines: drain the redaction buffers before reporting.
		_, isExit := errors.AsType[*exec.ExitError](err)
		if drainErr := drainStreams(drainStdout, drainStderr); drainErr != nil && !isExit {
			return drainErr
		}
		if isExit {
			return &cli.ExitError{Code: childExitCode(child.ProcessState)}
		}
		// Spawn failure (e.g. command not found): a golock error.
		return err
	}
	if err := drainStreams(drainStdout, drainStderr); err != nil {
		return err
	}
	return nil
}

// drainStreams drains both stream redactors (post-child-exit flush,
// §6.2 max ~2s each) concurrently and returns the first error.
func drainStreams(drainStdout, drainStderr func() error) error {
	var (
		wg  sync.WaitGroup
		mu  sync.Mutex
		err error
	)
	for _, drain := range []func() error{drainStdout, drainStderr} {
		wg.Go(func() {
			if derr := drain(); derr != nil {
				mu.Lock()
				if err == nil {
					err = derr
				}
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	return err
}

// newStreamWriter builds the redaction writer for one stream and
// returns its Drain func. The per-stream policy (WP E4S3, §6.2):
// --redact force/off wins; otherwise _GOLOCK_REDACT_STDOUT (stdout
// only, per its name) overrides the auto decision; otherwise auto —
// TTY passes through raw, pipe/redirect scrubs. When redaction is on,
// the secrets are the E4S1-model redactable values replaced by the
// §6.2 ▒-mask (collectMaskedSecrets, E4S2 output route); when off, a
// pass-through writer is returned.
func newStreamWriter(cfg *load.Config, res resolve.Result, mode string, w io.Writer, envValue string, warn func(string, ...any), isTTY func(io.Writer) bool) (io.Writer, func() error) {
	redact, warning := decideRedaction(mode, envValue, w, isTTY)
	if warning != "" {
		warn("%s", warning)
	}
	if !redact {
		return w, func() error { return nil }
	}
	redactor := &streamredact.Redactor{
		Replacements: streamReplacements(cfg, res),
		Warn:         warn,
	}
	writer := redactor.NewWriter(w)
	return writer, writer.Drain
}

// decideRedaction resolves the per-stream redaction decision and
// returns it plus an optional warning (invalid env value). Precedence:
// flag force/off → env override (valid values only) → auto (TTY raw,
// non-TTY scrubbed).
func decideRedaction(mode, envValue string, w io.Writer, isTTY func(io.Writer) bool) (redact bool, warning string) {
	switch mode {
	case "force":
		return true, ""
	case "off":
		return false, ""
	}
	if envValue != "" {
		switch strings.ToLower(envValue) {
		case "true", "1":
			return true, ""
		case "false", "0":
			return false, ""
		default:
			warning = fmt.Sprintf("%s=%q is not true/false; using the auto decision", RunRedactEnvVar, envValue)
		}
	}
	return !isTTY(w), warning
}

// defaultIsTTY reports whether w is a terminal-like character device
// (WP E4S3 TTY detection). Any *os.File whose mode carries
// ModeCharDevice counts (TTY, /dev/null, ...); non-file writers
// (buffers, pipes via os.Pipe are files but pipes lack the char-device
// bit) are not TTYs. The approximation is fail-safe in the direction
// that matters: pipes, files and unknown writers are scrubbed; the
// only false "raw" classification is a discarded char device
// (e.g. `run ... > /dev/null`), where raw output is harmless.
func defaultIsTTY(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	if err != nil {
		return false
	}
	return st.Mode()&os.ModeCharDevice != 0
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

// streamReplacements converts the E4S2 masked secrets (E4S1
// sensitivity model: Redacts() items, ▒-mask via sensitivity.Mask)
// into streamredact replacements (WP E4S3), replacing the E3S3
// stopgap (decoratedSecrets + errs.Scrubber/***).
func streamReplacements(cfg *load.Config, res resolve.Result) []streamredact.Replacement {
	pairs := collectMaskedSecrets(cfg, res)
	repls := make([]streamredact.Replacement, 0, len(pairs))
	for _, p := range pairs {
		repls = append(repls, streamredact.Replacement{Secret: p.secret, Text: p.masked})
	}
	return repls
}
