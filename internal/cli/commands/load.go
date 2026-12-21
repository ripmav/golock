// Package commands provides the functional golock CLI commands
// (WP E3S2+).
//
// Each command is exposed as a *cli.Command for the E3S1 registry.
// Command implementations capture their output streams at construction
// time (see NewLoadCommand): the cli skeleton stays free of business
// logic and keeps its existing dispatch contract (Command.Run takes
// only the parsed args), while commands remain fully testable by
// injecting buffers.
package commands

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/filter"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/resolve"
)

// LoadArgs are the flags of the load command (WP E3S2).
type LoadArgs struct {
	// Path is the data-source path: a directory (base auto-load) or a
	// single file. Empty selects the working directory.
	Path string `arg:"" optional:"" placeholder:"PATH" help:"Data source (directory or file). Defaults to the current directory."`
	// Format selects the output format (env or json). Empty selects
	// the default (env); --agent forces json. Validated in loadFormat
	// (kong's enum tag requires a default, which would erase the
	// "explicitly set" distinction the --agent conflict check needs).
	// shortcut: pretty/shell/json-full are deferred follow-ups.
	Format string `name:"format" placeholder:"FORMAT" help:"Output format: env or json (default: env)."`
	// Agent redacts sensitive values with the §6.2 mask and implies
	// json output. WP E4S2: sensitivity follows the E4S1 determination
	// model — items are sensitive by default unless @public /
	// @sensitive=false / prefix inference says otherwise.
	Agent bool `name:"agent" help:"Redact sensitive values (sensitive by default); implies JSON output."`
	// Env is the --env fallback for @currentEnv selection (E2S3);
	// a @currentEnv decorator overrides it.
	Env string `name:"env" placeholder:"ENV" help:"Current environment (fallback for @currentEnv)."`
	// Filter holds repeated --filter selector expressions (WP E3S5):
	// keys, globs (*/?), negation (!sel) and decorator/tag selectors
	// (@name, #tag). Union-minus-negation semantics; applied to the
	// merged config BEFORE resolution/validation, so only matching keys
	// are resolved. No match → warning + success with empty output.
	// shortcut: _GOLOCK_FILTER env fallback and @internal rules are
	// deferred follow-ups (docs/tasks/E3S5.md out-of-scope list); E6S3
	// rejects a set _GOLOCK_FILTER together with frozen loading.
	Filter []string `name:"filter" placeholder:"SELECTORS" help:"Select keys to load (keys, globs * ?, !negation, @decorator, #tag; repeatable, comma-separated)."`
	// Frozen activates frozen loading (WP E6S3, §7.1): the E6S2 frozen
	// env artifact is loaded instead of resolving a data source at
	// runtime (no schema/.env reading, no resolver credentials). The
	// path value is optional (--frozen=PATH or --frozen PATH); the
	// bare flag uses .golock-frozen-env. Also activatable via the
	// _GOLOCK_USE_FROZEN_ENV env var (see resolveFrozen). With frozen
	// loading the data-source PATH, --filter and --env are rejected.
	Frozen frozenFlag `name:"frozen" placeholder:"PATH" help:"Load the frozen env artifact instead of a data source (optional path, default .golock-frozen-env; also _GOLOCK_USE_FROZEN_ENV)."`
}

// NewLoadCommand returns the load command (WP E3S2): it loads the
// env-spec config via load.Load, resolves values via resolve.Resolve
// and renders them to stdout in the selected format. Non-fatal load
// warnings are written to stderr. Since E5S4 the golock() resolver is
// wired in: golock("local:…") values are decrypted, golock(<prompt>)
// placeholders prompt (stderr) and write back (E5S3 resolver). Since
// E6S3 the command also supports frozen loading (--frozen /
// _GOLOCK_USE_FROZEN_ENV): the E6S2 frozen env artifact is applied
// instead of runtime resolution (no resolver is wired in frozen mode).
func NewLoadCommand(stdout, stderr io.Writer) *cli.Command {
	return newLoadCommand(stdout, stderr, frozenEnv{getenv: os.Getenv, lookup: os.LookupEnv})
}

// newLoadCommand builds the load command with the given dependencies
// (see frozenEnv; tests inject their own environment).
func newLoadCommand(stdout, stderr io.Writer, env frozenEnv) *cli.Command {
	if env.getenv == nil {
		env.getenv = os.Getenv
	}
	if env.lookup == nil {
		env.lookup = os.LookupEnv
	}
	return &cli.Command{
		Name: "load",
		Help: "Load the env-spec config, resolve its values and print them.",
		Args: &LoadArgs{},
		Run: func(args any) error {
			return runLoad(args.(*LoadArgs), stdout, stderr, env)
		},
	}
}

// runLoad is the load command implementation. In frozen mode (WP
// E6S3) the frozen artifact replaces the load+resolve pipeline:
// freeze.Read + freeze.Apply produce the result directly (boot-key
// overrides included) and a synthetic config feeds the redaction
// routes; any frozen error is hard (no runtime fallback).
func runLoad(la *LoadArgs, stdout, stderr io.Writer, env frozenEnv) error {
	format, err := loadFormat(la)
	if err != nil {
		return err
	}
	frozenPath, frozenActive := resolveFrozen(la.Frozen, env)
	var (
		cfg *load.Config
		res resolve.Result
	)
	if frozenActive {
		if err := checkFrozenRejections("positional PATH", la.Path, la.Filter, la.Env, env); err != nil {
			return err
		}
		var warnings []string
		cfg, res, warnings, err = loadFrozen(frozenPath, env)
		if err != nil {
			return err
		}
		for _, warning := range warnings {
			_, _ = fmt.Fprintf(stderr, "warning: %s\n", warning)
		}
	} else {
		path := la.Path
		if path == "" {
			path = "."
		}
		cfg, err = load.Load(path, load.LoadOptions{Env: la.Env})
		if err != nil {
			return err
		}
		for _, warning := range cfg.Warnings {
			_, _ = fmt.Fprintf(stderr, "warning: %s\n", warning)
		}
		cfg, err = applyLoadFilter(cfg, la.Filter, stderr)
		if err != nil {
			return err
		}
		res, err = resolve.NewEngine(newLockOption(stderr)).Resolve(cfg)
		if err != nil {
			// WP E4S2: resolve errors can quote raw values (§6.2 error
			// scrubbing); secrets are removed with the *** placeholder.
			return scrubbedError(cfg, nil, err)
		}
	}
	if la.Agent {
		res = redactSecrets(cfg, res)
	}
	switch format {
	case formatEnv:
		return renderEnv(res, stdout)
	default: // formatJSON
		return renderJSON(res, stdout)
	}
}

// applyLoadFilter applies the --filter selector language to cfg
// BEFORE resolution (WP E3S5 scope item 3: only matching items are
// resolved/validated). A filter that matches nothing is a warning on
// stderr, not an error (success with empty output).
func applyLoadFilter(cfg *load.Config, exprs []string, stderr io.Writer) (*load.Config, error) {
	if len(exprs) == 0 {
		return cfg, nil
	}
	f, err := filter.ParseList(exprs)
	if err != nil {
		return nil, err
	}
	out := f.Apply(cfg)
	if len(out.Items) == 0 {
		_, _ = fmt.Fprintf(stderr, "warning: filter %q matched no items\n", strings.Join(exprs, ","))
	}
	return out, nil
}

// loadFormat resolves the effective output format: --agent implies
// json (and conflicts with an explicit non-json --format); without
// --agent the --format flag applies, defaulting to env.
func loadFormat(la *LoadArgs) (string, error) {
	if la.Format != "" && la.Format != formatEnv && la.Format != formatJSON {
		return "", fmt.Errorf("unknown format %q (want %s or %s)", la.Format, formatEnv, formatJSON)
	}
	switch {
	case la.Agent && la.Format != "" && la.Format != formatJSON:
		return "", fmt.Errorf("--agent implies JSON output; --format %q conflicts", la.Format)
	case la.Agent:
		return formatJSON, nil
	case la.Format != "":
		return la.Format, nil
	default:
		return formatEnv, nil
	}
}

// Output format names (WP E3S2 scope item 3).
const (
	formatEnv  = "env"
	formatJSON = "json"
)

// shortcut: pretty, shell and json-full formats are deferred
// follow-ups (docs/tasks/E3S2.md out-of-scope list); kong's enum
// currently accepts only env and json.
// shortcut: extra load flags (--compact, --show-all,
// --include-internal, --summary-*,
// --path multiple, cache flags) are deferred follow-ups; E3S2 wires
// the minimal flag set (format/agent/env + optional PATH). E3S5 added
// --filter (selector language).
