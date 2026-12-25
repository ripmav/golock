// Package cli provides the golock CLI skeleton (WP E3S1).
//
// It wraps github.com/alecthomas/kong (ADR 0004) with a command registry
// supporting lazy registration: work packages add commands additively via
// Registry.Register without touching the root grammar. The package
// enforces strict flags, provides --help/--version, and maps every error
// to stderr with exit code 1 (success: 0). It is intentionally free of
// business logic and registers no functional commands itself.
package cli

import (
	"errors"
	"fmt"
	"io"

	"github.com/alecthomas/kong"
)

// Version is the reported CLI version, set at build time via -ldflags
// "-X github.com/ripmav/golock/internal/cli.Version=x.y.z"; default "dev".
var Version = "dev"

const AppName = "golock"

// exitSignal is panicked through kong.Exit to short-circuit parsing when
// a hook (--help, --version) has already written its output. This keeps
// the library free of os.Exit calls and thus testable.
type exitSignal struct{ code int }

// Command is a single CLI subcommand. Commands are registered lazily with
// the Registry and are only materialised into the kong grammar when the
// parser is built, so commands can be plugged in additively.
type Command struct {
	Name string // subcommand name as typed on the command line
	Help string // one-line description shown in --help output
	// Args is an optional pointer to a struct with kong-tagged fields
	// describing the command's flags and positionals; nil or a pointer
	// to a struct, populated by kong during parsing.
	Args any
	// Run executes the command with its parsed Args (nil if unset).
	// A non-nil error is reported on stderr with exit code 1; a panic
	// inside Run is converted to an error the same way, so a buggy
	// command implementation never crashes the CLI.
	Run func(args any) error
	// RunPath is the alternative to Run for command GROUPS with nested
	// subcommands (kong pre-allocates every pointer cmd field, so the
	// Args struct alone cannot reveal the selection): it receives the
	// parsed Args plus the selected nested command names below the
	// command itself (e.g. ["grant", "add"]). When set, App.Run calls
	// it instead of Run. Panics are converted like in Run.
	RunPath func(args any, selected []string) error
	// RunGrammar is the alternative to Run/RunPath for commands that
	// need the kong grammar model itself (WP E12S2: the `complete`
	// command generating shell completion scripts): it receives the
	// parsed Args plus the *kong.Kong whose Model field is the grammar
	// tree. The three run hooks are mutually exclusive; when more than
	// one is set, RunGrammar wins. Panics are converted like in Run.
	RunGrammar func(args any, k *kong.Kong) error
}

// Registry holds the registered commands; commands become part of the
// kong grammar when the App parses.
type Registry struct {
	commands []*Command
}

func NewRegistry() *Registry { return &Registry{} }

func (r *Registry) Register(cmd *Command) {
	r.commands = append(r.commands, cmd)
}

func (r *Registry) Commands() []*Command { return r.commands }

// ExitError lets a command request a specific process exit code
// (WP E3S3: run propagates the child process exit code, including the
// 128+N convention for signal kills). App.Run returns the code without
// printing an error message: a non-zero child exit is a result, not a
// golock failure.
type ExitError struct {
	Code int
}

func (e *ExitError) Error() string {
	return fmt.Sprintf("exit status %d", e.Code)
}

// App is a built golock CLI bound to a command registry.
type App struct {
	registry *Registry
}

func New(registry *Registry) *App { return &App{registry: registry} }

// versionFlag implements --version: it prints the version and requests
// exit 0.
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

// Run is a no-op marker method: it makes the root node "runnable" for
// kong's checkMissingChildren (E3S2 forward-compat decision,
// docs/tasks/E3S2.log.md) — without it, kong would reject a bare
// invocation with "expected one of <commands>" while commands are
// registered, killing the friendly missing-command hint below. App.Run
// never invokes this method; kong only calls Run methods through
// kong.Context.Run, which this package does not use.
func (r *root) Run() error { return nil }

// Run parses args and dispatches to the selected command, returning the
// process exit code (0 on success, 1 on any error). Errors and usage
// hints go to stderr; help/version output goes to stdout. Run never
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
	if cmd.Run == nil && cmd.RunPath == nil && cmd.RunGrammar == nil {
		_, _ = fmt.Fprintf(stderr, "%s: command %q is not implemented\n", AppName, cmd.Name)
		return 1
	}
	if err := runCommand(cmd, res.ctx); err != nil {
		if exitErr, ok := errors.AsType[*ExitError](err); ok {
			// Command-requested exit code (WP E3S3 run): a non-zero
			// child exit is a result, reported silently.
			return exitErr.Code
		}
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", AppName, err)
		return 1
	}
	return 0
}

// runCommand dispatches the selected command: RunGrammar (grammar-aware
// commands; see Command.RunGrammar), RunPath (command groups with nested
// subcommands; see Command.RunPath) or Run. A panic inside the command
// implementation becomes an error — App.Run's "never panics" contract: a
// buggy registered command is reported like any other error instead of
// crashing with a stack trace.
func runCommand(cmd *Command, ctx *kong.Context) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("command %q panicked: %v", cmd.Name, r)
		}
	}()
	if cmd.RunGrammar != nil {
		return cmd.RunGrammar(cmd.Args, ctx.Kong)
	}
	if cmd.RunPath == nil {
		return cmd.Run(cmd.Args)
	}
	return cmd.RunPath(cmd.Args, selectedCommands(cmd.Name, ctx))
}

// selectedCommands returns the nested command names selected below the
// command itself (for "proxy grant add" with name "proxy":
// ["grant", "add"]).
func selectedCommands(name string, ctx *kong.Context) []string {
	var out []string
	seenSelf := false
	for _, p := range ctx.Path {
		if p.Command == nil {
			continue
		}
		if !seenSelf {
			if p.Command.Name == name {
				seenSelf = true
			}
			continue
		}
		out = append(out, p.Command.Name)
	}
	return out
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

type parseResult struct {
	ctx  *kong.Context
	err  error
	exit *int // non-nil when a hook (--help/--version) requested exit
}

// parse runs k.Parse, converting kong.Exit panics (see exitSignal) into
// a recorded exit code. Non-signal panics are converted into a parse
// error rather than re-raised, so App.Run's "never panics" contract
// also holds for the parse path.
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
