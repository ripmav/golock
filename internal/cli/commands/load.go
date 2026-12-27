// Package commands provides the functional golock CLI commands
// (WP E3S2+). Each command is exposed as a *cli.Command for the E3S1
// registry; command implementations capture their output streams at
// construction time (see NewLoadCommand), keeping the cli skeleton free
// of business logic while commands remain testable via injected buffers.
package commands

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/filter"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/plugin"
	"github.com/ripmav/golock/internal/plugins/bitwarden"
	"github.com/ripmav/golock/internal/plugins/dashlane"
	"github.com/ripmav/golock/internal/plugins/keepass"
	"github.com/ripmav/golock/internal/plugins/onepassword"
	"github.com/ripmav/golock/internal/plugins/pass"
	"github.com/ripmav/golock/internal/plugins/protonpass"
	"github.com/ripmav/golock/internal/resolve"
)

// builtinPlugins is the compiled-in plugin registry of the CLI (E10S2):
// the first-party plugins register here explicitly (E10S3: pass,
// bitwarden, 1password, proton-pass, keepass and dashlane —
// internal/plugins/pass, internal/plugins/bitwarden,
// internal/plugins/onepassword, internal/plugins/protonpass,
// internal/plugins/keepass, internal/plugins/dashlane);
// @plugin(...) declarations validate against this registry and fail
// loudly on unknown names.
var builtinPlugins = newBuiltinPlugins()

// newBuiltinPlugins builds the compiled-in plugin registry: every
// first-party plugin registers explicitly (no init() magic — the
// contrib model's rule). A registration error on a fresh registry is a
// programming error (a duplicate or builtin-shadowing name); it panics
// at startup rather than shipping a silently broken binary.
func newBuiltinPlugins() *plugin.Registry {
	r := plugin.NewRegistry()
	if err := pass.Register(r); err != nil {
		panic("commands: builtin plugin registration: " + err.Error())
	}
	if err := bitwarden.Register(r); err != nil {
		panic("commands: builtin plugin registration: " + err.Error())
	}
	if err := onepassword.Register(r); err != nil {
		panic("commands: builtin plugin registration: " + err.Error())
	}
	if err := protonpass.Register(r); err != nil {
		panic("commands: builtin plugin registration: " + err.Error())
	}
	if err := keepass.Register(r); err != nil {
		panic("commands: builtin plugin registration: " + err.Error())
	}
	if err := dashlane.Register(r); err != nil {
		panic("commands: builtin plugin registration: " + err.Error())
	}
	return r
}

// LoadArgs are the flags of the load command (WP E3S2).
type LoadArgs struct {
	// CacheFlags are the global cache flags (WP E9S1),
	// accepted by every command.
	CacheFlags
	// Path is the data-source path: a directory or a single file; empty
	// selects the working directory.
	Path string `arg:"" optional:"" placeholder:"PATH" help:"Data source (directory or file). Defaults to the current directory."`
	// Format selects the output format (env or json); empty selects the
	// default (env), --agent forces json. Validated in loadFormat
	// (kong's enum tag requires a default, which would erase the
	// "explicitly set" distinction the --agent conflict check needs).
	// shortcut: pretty/shell/json-full are deferred follow-ups.
	Format string `name:"format" placeholder:"FORMAT" help:"Output format: env or json (default: env)."`
	// Agent redacts sensitive values with the §6.2 mask and implies json
	// output; sensitivity follows the E4S1 determination model (WP
	// E4S2).
	Agent bool `name:"agent" help:"Redact sensitive values (sensitive by default); implies JSON output."`
	// Env is the --env fallback for @currentEnv selection (E2S3); a
	// @currentEnv decorator overrides it.
	Env string `name:"env" placeholder:"ENV" help:"Current environment (fallback for @currentEnv)."`
	// Filter holds repeated --filter selector expressions (WP E3S5):
	// union-minus-negation semantics, applied to the merged config
	// BEFORE resolution/validation, so only matching keys are resolved.
	// No match → warning + success with empty output.
	// shortcut: _GOLOCK_FILTER env fallback and @internal rules are
	// deferred follow-ups (docs/tasks/E3S5.md out-of-scope list); E6S3
	// rejects a set _GOLOCK_FILTER together with frozen loading.
	Filter []string `name:"filter" placeholder:"SELECTORS" help:"Select keys to load (keys, globs * ?, !negation, @decorator, #tag; repeatable, comma-separated)."`
	// Frozen activates frozen loading (WP E6S3, §7.1): the frozen env
	// artifact is loaded instead of resolving a data source at runtime.
	// The path value is optional (--frozen=PATH or --frozen PATH), also
	// activatable via _GOLOCK_USE_FROZEN_ENV (see resolveFrozen); with
	// frozen loading the data-source PATH, --filter and --env are
	// rejected.
	Frozen frozenFlag `name:"frozen" placeholder:"PATH" help:"Load the frozen env artifact instead of a data source (optional path, default .golock-frozen-env; also _GOLOCK_USE_FROZEN_ENV)."`
}

// NewLoadCommand returns the load command (WP E3S2): it loads the
// env-spec config, resolves its values and renders them to stdout in
// the selected format; non-fatal load warnings go to stderr. Since E5S4
// the golock() resolver is wired in (decrypt, prompt, write-back —
// E5S3); since E6S3 frozen loading replaces runtime resolution
// (--frozen / _GOLOCK_USE_FROZEN_ENV, no resolver wired in frozen mode);
// since E10S2 the plugin activation runs (declaration validation,
// scoped standardVars warnings, declared resolvers, init instances);
// since E10S3 the activation reaches the instance-aware resolver
// contributions (the first-party plugins) — the frozen path stays
// activation-free: plugins are a runtime-resolution feature.
func NewLoadCommand(stdout, stderr io.Writer) *cli.Command {
	return newLoadCommand(stdout, stderr, frozenEnv{getenv: os.Getenv, lookup: os.LookupEnv}, builtinPlugins)
}

// newLoadCommand builds the load command with injectable dependencies
// (tests inject their own environment and plugin registry).
func newLoadCommand(stdout, stderr io.Writer, env frozenEnv, plugins *plugin.Registry) *cli.Command {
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
			return runLoad(args.(*LoadArgs), stdout, stderr, env, plugins)
		},
	}
}

// runLoad: in frozen mode (WP E6S3)
// the frozen artifact replaces the load+resolve pipeline
// (freeze.Read + freeze.Apply, boot-key overrides included, synthetic
// config feeds the redaction routes); any frozen error is hard (no
// runtime fallback).
func runLoad(la *LoadArgs, stdout, stderr io.Writer, env frozenEnv, plugins *plugin.Registry) error {
	if err := applyCacheFlags(&la.CacheFlags, stderr, env.getenv); err != nil {
		return err
	}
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
		// E10S2: no plugin activation on the frozen path — the artifact
		// replaces load+resolve; plugin resolvers ran when the artifact
		// was built (adoption there arrives with E10S3).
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
		// E10S2 activation: the @plugin(...) declarations and @init...
		// decorators of the loaded files validate against the compiled
		// registry — abort-on-error: a failed declaration fails the load
		// (no partial activation, no half-wired engine).
		decl, err := plugin.Declare(cfg, plugins)
		if err != nil {
			return err
		}
		for _, warning := range plugins.StandardVarWarnings(env.lookup, decl.ActiveSet()) {
			_, _ = fmt.Fprintf(stderr, "warning: %s\n", warning.Message())
		}
		cfg, err = applyLoadFilter(cfg, la.Filter, stderr)
		if err != nil {
			return err
		}
		eng := resolve.NewEngine(newLockOption(stderr), newCacheOption(&la.CacheFlags))
		if err := decl.ApplyResolvers(eng); err != nil {
			return err
		}
		// E10S3 activation: instantiate BEFORE resolution — the
		// instance-aware resolver contributions (the first-party
		// plugins) read the activation through the registry during
		// Resolve; abort-on-error: a failed instantiation fails the
		// load before any activation is recorded. The $ITEM init
		// references resolve through a pre-resolution lookup (the
		// schema holds the reference, the instance receives the
		// resolved value).
		act, err := decl.Instantiate(preResolveItemLookup(cfg, env.lookup))
		if err != nil {
			// §6.2: the pre-resolve lookup can quote exec diagnostics from
			// an init-referenced item's graph — scrub like the Resolve route.
			return scrubbedError(cfg, nil, err)
		}
		plugins.SetActivation(act)
		res, err = eng.Resolve(cfg)
		if err != nil {
			// §6.2: resolve errors can quote raw values — scrub secrets
			// with the *** placeholder.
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

// preResolveItemLookup resolves $ITEM init-argument references before
// the main resolution (E10S3): process.env first, then the referenced
// item's schema graph — the item plus its transitive schema references —
// through a base-resolver engine. Plugin resolvers are not available
// here (the activation this lookup feeds is what they read), so a
// reference into a plugin-resolved item fails loudly.
func preResolveItemLookup(cfg *load.Config, lookupEnv func(string) (string, bool)) plugin.ItemLookup {
	base := resolve.NewEngine(resolve.WithEnvLookup(lookupEnv))
	memo := map[string]string{}
	return func(item string) (string, error) {
		if v, ok := lookupEnv(item); ok {
			return v, nil
		}
		if v, ok := memo[item]; ok {
			return v, nil
		}
		if _, ok := cfg.Items[item]; !ok {
			return "", fmt.Errorf("unknown schema item %q", item)
		}
		// The referenced item's graph: the item plus every schema item
		// it (transitively) references — the base engine resolves the
		// sub-config in one topological pass.
		sub := &load.Config{}
		var queue []string
		seen := map[string]bool{}
		queue = append(queue, item)
		for len(queue) > 0 {
			key := queue[0]
			queue = queue[1:]
			if seen[key] {
				continue
			}
			seen[key] = true
			it, ok := cfg.Items[key]
			if !ok {
				// Not a schema item (env-only, builtin, unknown or
				// filter-excluded ref): the base engine's lookup layers
				// resolve it or fail it loudly.
				continue
			}
			sub.Set(it)
			refs, err := exprRefNames(it.RawValue)
			if err != nil {
				return "", fmt.Errorf("item %q: %w", key, err)
			}
			queue = append(queue, refs...)
		}
		res, err := base.Resolve(sub)
		if err != nil {
			return "", err
		}
		v := res[item]
		memo[item] = v
		return v, nil
	}
}

// exprRefNames collects the $-reference names of a raw value. The
// walker mirrors resolve.collectRefs (unexported) extended to call,
// object and array arguments — a local copy keeps internal/resolve
// untouched (the wiring-seam rule).
func exprRefNames(raw string) ([]string, error) {
	ex, err := envspec.ParseValueExpr(raw)
	if err != nil {
		return nil, err
	}
	return collectExprRefs(ex, nil), nil
}

func collectExprRefs(ex envspec.Expr, out []string) []string {
	switch ex.Kind {
	case envspec.ExprRef:
		out = append(out, ex.Text)
	case envspec.ExprConcat:
		for _, p := range ex.Parts {
			out = collectExprRefs(p, out)
		}
	case envspec.ExprFallback:
		if ex.Ref != nil {
			out = collectExprRefs(*ex.Ref, out)
		}
		if ex.Default != nil {
			out = collectExprRefs(*ex.Default, out)
		}
	case envspec.ExprCall:
		for _, arg := range ex.Args {
			out = collectExprRefs(arg, out)
		}
	case envspec.ExprObject:
		for _, entry := range ex.Entries {
			out = collectExprRefs(entry.Value, out)
		}
	case envspec.ExprArray:
		for _, el := range ex.Elements {
			out = collectExprRefs(el, out)
		}
	}
	return out
}

// applyLoadFilter applies the --filter selector language to cfg
// BEFORE resolution (WP E3S5 scope item 3). A filter that matches
// nothing is a warning on stderr, not an error.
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
