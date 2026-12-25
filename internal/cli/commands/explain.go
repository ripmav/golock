package commands

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/platform"
	"github.com/ripmav/golock/internal/resolve"
)

// ExplainArgs are the flags of the explain command (WP E3S4).
type ExplainArgs struct {
	// CacheFlags are the global cache flags (WP E9S1),
	// accepted by every command.
	CacheFlags
	// Path is the data-source path (--path): a directory (base
	// auto-load) or a single file. Empty selects the working
	// directory (same contract as run/load).
	Path string `name:"path" placeholder:"PATH" help:"Data source (directory or file). Defaults to the current directory."`
	// Env is the --env fallback for @currentEnv selection (E2S3).
	Env string `name:"env" placeholder:"ENV" help:"Current environment (fallback for @currentEnv)."`
	// Key is the config key to explain.
	Key string `arg:"" required:"" placeholder:"KEY" help:"Key to explain (origin and resolution steps)."`
}

// NewExplainCommand returns the explain command (WP E3S4): it loads
// the env-spec config, resolves it and reports for KEY where the key
// is defined (file, imported flag, raw value) and how it resolves
// (ref chain with per-ref origin, process.env override). The trace is
// reconstructed from the config AST without changing the resolve
// engine (WP E3S4 decision: variant b, see docs/tasks/E3S4.log.md).
func NewExplainCommand(stdout, stderr io.Writer) *cli.Command {
	return &cli.Command{
		Name: "explain",
		Help: "Explain where a key comes from and how it resolves.",
		Args: &ExplainArgs{},
		Run: func(args any) error {
			return runExplain(args.(*ExplainArgs), stdout, stderr)
		},
	}
}

func runExplain(ea *ExplainArgs, stdout, stderr io.Writer) error {
	if err := applyCacheFlags(&ea.CacheFlags, stderr, os.Getenv); err != nil {
		return err
	}
	path := ea.Path
	if path == "" {
		path = "."
	}
	cfg, err := load.Load(path, load.LoadOptions{Env: ea.Env})
	if err != nil {
		return err
	}
	for _, warning := range cfg.Warnings {
		_, _ = fmt.Fprintf(stderr, "warning: %s\n", warning)
	}
	res, err := resolve.NewEngine(newCacheOption(&ea.CacheFlags)).Resolve(cfg)
	if err != nil {
		// WP E4S2: resolve errors can quote raw values (§6.2 error
		// scrubbing); secrets are removed with the *** placeholder.
		return scrubbedError(cfg, nil, err)
	}
	item := cfg.Get(ea.Key)
	var out strings.Builder
	fmt.Fprintf(&out, "KEY: %s\n", ea.Key)
	if item == nil {
		// No config item: the key may still exist in process.env
		// (resolve's highest precedence layer).
		value, ok := os.LookupEnv(ea.Key)
		if !ok {
			return fmt.Errorf("key %q not found", ea.Key)
		}
		fmt.Fprintf(&out, "source: process.env (no config item)\n")
		fmt.Fprintf(&out, "resolved: %s\n", value)
		// WP E4S2: sensitive values registered in the config are
		// masked even in the process.env-only branch (they could be
		// embedded in the ambient value).
		_, _ = fmt.Fprint(stdout, scrubOutput(cfg, res, out.String()))
		return nil
	}
	fmt.Fprintf(&out, "source: %s\n", sourceLabel(item))
	fmt.Fprintf(&out, "raw value: %s\n", item.RawValue)
	// Resolution steps: walk the parsed AST for refs and report each
	// ref's origin (process.env > config item > GOLOCK_* builtin >
	// unknown), recursing into config-defined refs.
	ex, err := envspec.ParseValueExpr(item.RawValue)
	if err != nil {
		return err
	}
	// Override note FIRST: if process.env defines the key, it wins and
	// the entire config resolution below is superseded — say so before
	// showing the (then hypothetical) resolution trace, so the trace is
	// not misread as the origin of the final value.
	if _, ok := os.LookupEnv(ea.Key); ok {
		fmt.Fprintf(&out, "override: process.env[%s] wins; the config resolution below is superseded\n", ea.Key)
	}
	refs := collectRefNames(ex)
	if len(refs) > 0 {
		fmt.Fprint(&out, "resolution:\n")
		walkExplainRefs(&out, cfg, refs, 1, map[string]bool{ea.Key: true})
	}
	fmt.Fprintf(&out, "resolved: %s\n", res[ea.Key])
	// WP E4S2: the whole explain output is scrubbed with the §6.2
	// mask — raw values, resolved values and secrets embedded in any
	// of them (raw value lines of sensitive items included).
	_, _ = fmt.Fprint(stdout, scrubOutput(cfg, res, out.String()))
	return nil
}

// sourceLabel renders the origin line of a config item: its source
// file, marked when the item entered via @import.
func sourceLabel(item *load.Item) string {
	if item.Imported {
		return item.Source + " (imported)"
	}
	return item.Source
}

// walkExplainRefs writes one step line per ref (indent level depth)
// and recurses into refs defined by config items. seen guards against
// reference cycles (resolve would have failed on a true cycle before
// we get here; the guard is defensive).
func walkExplainRefs(out *strings.Builder, cfg *load.Config, refs []string, depth int, seen map[string]bool) {
	indent := strings.Repeat("  ", depth)
	for _, ref := range refs {
		if _, ok := os.LookupEnv(ref); ok {
			fmt.Fprintf(out, "%s- $%s → process.env\n", indent, ref)
			continue
		}
		target := cfg.Get(ref)
		if target == nil {
			// E12S3 bug round 1: GOLOCK_* builtin refs resolve through
			// the platform-detection layer (Scope.lookup: process.env >
			// config values > builtins > UnknownRefError) — trace them as
			// builtin-sourced, never "unknown" (which would contradict
			// the resolved line). Checked after cfg.Get so a config item
			// named GOLOCK_* keeps shadowing the builtin (values-layer
			// precedence, recorded in Scope.lookup).
			if platform.IsBuiltinName(ref) {
				fmt.Fprintf(out, "%s- $%s → builtin (platform detection)\n", indent, ref)
				continue
			}
			fmt.Fprintf(out, "%s- $%s → unknown (not in config, not in process.env)\n", indent, ref)
			continue
		}
		fmt.Fprintf(out, "%s- $%s → %s\n", indent, ref, sourceLabel(target))
		if seen[ref] {
			fmt.Fprintf(out, "%s  (cycle)\n", indent)
			continue
		}
		seen[ref] = true
		ex, err := envspec.ParseValueExpr(target.RawValue)
		if err != nil {
			continue // unparseable target: resolve would have failed earlier
		}
		walkExplainRefs(out, cfg, collectRefNames(ex), depth+1, seen)
		delete(seen, ref) // allow the same key under different branches
	}
}

// collectRefNames returns the unique ref names of ex in first-
// appearance order (recursing into concat parts, fallback ref/default,
// call args, object entries and array elements; exec command text is
// opaque to the dependency graph, mirroring resolve).
func collectRefNames(ex envspec.Expr) []string {
	var names []string
	seen := make(map[string]bool)
	var walk func(envspec.Expr)
	walk = func(e envspec.Expr) {
		switch e.Kind {
		case envspec.ExprRef:
			if !seen[e.Text] {
				seen[e.Text] = true
				names = append(names, e.Text)
			}
		case envspec.ExprConcat:
			for _, p := range e.Parts {
				walk(p)
			}
		case envspec.ExprFallback:
			if e.Ref != nil {
				walk(*e.Ref)
			}
			if e.Default != nil {
				walk(*e.Default)
			}
		case envspec.ExprCall:
			for _, a := range e.Args {
				walk(a)
			}
		case envspec.ExprObject:
			for _, entry := range e.Entries {
				walk(entry.Value)
			}
		case envspec.ExprArray:
			for _, elem := range e.Elements {
				walk(elem)
			}
		}
	}
	walk(ex)
	return names
}

// shortcut: --format variants (json/full) and multi-key explain output
// are deferred follow-ups (docs/tasks/E3S4.md out-of-scope list);
// extended explanations for unresolvable/ref-error configs beyond the
// base origin setup are deferred as well.
