// Package cli provides the golock CLI skeleton (WP E3S1).
//
// It wraps github.com/alecthomas/kong (ADR 0004) with a command registry
// that supports lazy command registration: later work packages (E3S2-E3S6)
// add commands additively via Registry.Register without touching the root
// grammar. The package enforces strict flags (unknown flags and
// subcommands are rejected by kong), provides --help/--version, and maps
// every error to stderr with exit code 1 (success: exit code 0).
//
// The package is intentionally free of business logic; E3S1 registers no
// functional commands.
package cli

import (
	"errors"
	"fmt"
	"io"

	"github.com/alecthomas/kong"
)

// Version is the reported CLI version. It is set at build time via
// -ldflags "-X github.com/ripmav/golock/internal/cli.Version=x.y.z";
// the default is "dev".
var Version = "dev"

// AppName is the program name used in usage and error output.
const AppName = "golock"

// exitSignal is panicked through kong.Exit to short-circuit parsing when
// a hook (--help, --version) has already written its output. This keeps
// the library free of os.Exit calls and thus testable.
type exitSignal struct{ code int }

// Command is a single CLI subcommand. Commands are registered lazily with
// the Registry and are only materialised into the kong grammar when the
// parser is built, so E3S2-E3S6 can plug commands in additively.
type Command struct {
	// Name is the subcommand name as typed on the command line.
	Name string
	// Help is the one-line description shown in --help output.
	Help string
	// Args is an optional pointer to a struct with kong-tagged fields
	// describing the command's flags and positionals. It must be nil or
	// a pointer to a struct; kong populates it during parsing. Commands
	// without arguments leave it nil.
	Args any
	// Run executes the command with its parsed Args (nil if unset).
	// A non-nil error is reported on stderr with exit code 1; a panic
	// inside Run is converted to an error the same way, so a buggy
	// command implementation never crashes the CLI.
	Run func(args any) error
}

// Registry holds the registered commands. Registration is lazy in the
// sense that commands are descriptions only; they become part of the kong
// grammar when the App parses.
type Registry struct {
	commands []*Command
}

// NewRegistry returns an empty command registry.
func NewRegistry() *Registry { return &Registry{} }

// Register adds a command to the registry. E3S2-E3S6 call this for
// load/run/printenv/explain/init; E3S1 registers none.
func (r *Registry) Register(cmd *Command) {
	r.commands = append(r.commands, cmd)
}

// Commands returns the registered commands in registration order.
func (r *Registry) Commands() []*Command { return r.commands }

// ExitError lets a command request a specific process exit code
// (WP E3S3: run propagates the child process exit code, including the
// 128+N convention for signal kills). App.Run returns the code without
// printing an error message: a non-zero child exit is a result, not a
// golock failure.
type ExitError struct {
	// Code is the desired process exit code.
	Code int
}

// Error implements the error interface.
func (e *ExitError) Error() string {
	return fmt.Sprintf("exit status %d", e.Code)
}

// App is a built golock CLI bound to a command registry.
type App struct {
	registry *Registry
}

// New creates an App from a command registry.
func New(registry *Registry) *App { return &App{registry: registry} }

// versionFlag implements --version: it prints the version (from the
// Version build variable, default "dev") and requests exit 0.
type versionFlag bool

// BeforeReset is a kong hook invoked when --version is present.
func (v versionFlag) BeforeReset(ctx *kong.Context) error {
	_, _ = fmt.Fprintf(ctx.Stdout, "%s %s\n", AppName, Version)
	ctx.Exit(0)
	return nil
}

// root is the top-level grammar: only the --version flag; commands are
// attached dynamically from the registry (see kong.DynamicCommand).
type root struct {
	Version versionFlag `help:"Print the golock version and exit."`
}

// Run is a no-op marker method: its only purpose is to make the root
// node "runnable" for kong's checkMissingChildren (E3S2
// forward-compat decision, docs/tasks/E3S2.log.md): without it, kong
// would reject a bare invocation with "expected one of <commands>"
// while commands are registered, killing the friendly missing-command
// hint below. App.Run never invokes this method (it dispatches via
// findCommand itself); kong only calls Run methods through
// kong.Context.Run, which this package does not use.
func (r *root) Run() error { return nil }

// Run parses args and dispatches to the selected command. It returns the
// process exit code: 0 on success, 1 on any error. Errors and usage hints
// are written to stderr; help/version output goes to stdout. Run never
// panics and never calls os.Exit.
func (a *App) Run(args []string, stdout, stderr io.Writer) (code int) {
	k, err := a.build(stdout, stderr)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", AppName, err)
		return 1
	}
	res := parse(k, args)
	if res.exit != nil {
		// --help/--version already produced output.
		return *res.exit
	}
	if res.err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", AppName, res.err)
		_, _ = fmt.Fprintf(stderr, "Run '%s --help' for usage.\n", AppName)
		return 1
	}
	cmd := a.findCommand(res.ctx)
	if cmd == nil {
		// No command given: show usage as a hint, no crash.
		k.Stdout = stderr
		_ = parse(k, []string{"--help"})
		_, _ = fmt.Fprintf(stderr, "%s: missing command\n", AppName)
		return 1
	}
	if cmd.Run == nil {
		_, _ = fmt.Fprintf(stderr, "%s: command %q is not implemented\n", AppName, cmd.Name)
		return 1
	}
	if err := safeRun(cmd); err != nil {
		if exitErr, ok := errors.AsType[*ExitError](err); ok {
			// Command-requested exit code (WP E3S3 run): a
			// non-zero child exit is a result, reported silently.
			return exitErr.Code
		}
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", AppName, err)
		return 1
	}
	return 0
}

// safeRun executes cmd.Run, converting a panic inside the command
// implementation into an error. This upholds App.Run's "never panics"
// contract: a buggy registered command is reported like any other
// error (stderr, exit code 1) instead of crashing with a stack trace.
func safeRun(cmd *Command) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("command %q panicked: %v", cmd.Name, r)
		}
	}()
	return cmd.Run(cmd.Args)
}

// build creates the kong parser: strict flags (kong default rejects
// unknown flags/subcommands), registered commands attached dynamically.
func (a *App) build(stdout, stderr io.Writer) (*kong.Kong, error) {
	options := []kong.Option{
		kong.Name(AppName),
		kong.Exit(func(code int) { panic(exitSignal{code: code}) }),
	}
	for _, cmd := range a.registry.commands {
		// kong requires an addressable struct target: always pass a
		// pointer (empty struct for commands without arguments).
		var args any
		if cmd.Args != nil {
			args = cmd.Args
		} else {
			empty := struct{}{}
			args = &empty
		}
		options = append(options, kong.DynamicCommand(cmd.Name, cmd.Help, "", args))
	}
	k, err := kong.New(&root{}, options...)
	if err != nil {
		return nil, err
	}
	k.Stdout = stdout
	k.Stderr = stderr
	return k, nil
}

// findCommand returns the registered command selected by a successful
// parse, or nil if none was selected.
func (a *App) findCommand(ctx *kong.Context) *Command {
	for _, p := range ctx.Path {
		if p.Command == nil {
			continue
		}
		for _, cmd := range a.registry.commands {
			if cmd.Name == p.Command.Name {
				return cmd
			}
		}
	}
	return nil
}

// parseResult is the outcome of a parse attempt.
type parseResult struct {
	ctx  *kong.Context
	err  error
	exit *int // non-nil when a hook (--help/--version) requested exit
}

// parse runs k.Parse, converting kong.Exit panics (see exitSignal) into
// a recorded exit code. Non-signal panics (e.g. from a broken hook or
// mapper) are converted into a parse error rather than re-raised, so
// that App.Run's "never panics" contract also holds for the parse path.
func parse(k *kong.Kong, args []string) (res parseResult) {
	defer func() {
		if r := recover(); r != nil {
			sig, ok := r.(exitSignal)
			if !ok {
				res.err = fmt.Errorf("parse panicked: %v", r)
				return
			}
			code := sig.code
			res.exit = &code
		}
	}()
	ctx, err := k.Parse(args)
	res.ctx = ctx
	res.err = err
	return res
}
