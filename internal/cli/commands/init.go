package commands

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/typeconv"
)

// initScanFiles are the .env files init scans in the target directory
// (WP E3S6 scope item 2).
var initScanFiles = []string{".env", ".env.example", ".env.sample", ".env.schema"}

// initSchemaFile is the generated artifact.
const initSchemaFile = ".env.schema"

// initExampleFiles are the generation sources, in precedence order:
// .env.example wins over .env.sample.
var initExampleFiles = []string{".env.example", ".env.sample"}

// InitArgs are the flags of the init command (WP E3S6).
type InitArgs struct {
	// Path is the target directory to scan (--path). Empty selects
	// the working directory (same contract as load/run/printenv).
	Path string `name:"path" placeholder:"PATH" help:"Directory to scan. Defaults to the current directory."`
	// Agent selects non-interactive, deterministic mode: no prompts,
	// reproducible (sorted) output. Interactive prompt flows are a
	// documented follow-up, so --agent currently matches the default
	// mode except for the suppressed human-oriented next-step hints.
	Agent bool `name:"agent" help:"Non-interactive deterministic mode (no prompts, stable output)."`
}

// NewInitCommand returns the init command (WP E3S6): it scans the
// .env files in --path (default cwd), reports what it found and
// generates a .env.schema from .env.example (falling back to
// .env.sample) when no .env.schema exists yet. Existing files are
// never overwritten. An existing .env.schema is reported as a
// warning with exit code 0 (init is a re-runnable onboarding helper;
// see docs/tasks/E3S6.log.md for the rationale).
func NewInitCommand(stdout, stderr io.Writer) *cli.Command {
	return &cli.Command{
		Name: "init",
		Help: "Onboard a directory: scan .env files and generate .env.schema.",
		Args: &InitArgs{},
		Run: func(args any) error {
			return runInit(args.(*InitArgs), stdout, stderr)
		},
	}
}

// runInit is the init command implementation.
func runInit(ia *InitArgs, stdout, stderr io.Writer) error {
	dir := ia.Path
	if dir == "" {
		dir = "."
	}
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("init: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("init: %s is not a directory", dir)
	}

	// Scan: report the known .env files present in dir, sorted. os.Stat
	// follows symlinks: a dangling symlink yields an error (not found),
	// and directories are skipped — only regular file entries count as
	// findings (bug review round 1, item 3).
	var found []string
	for _, name := range initScanFiles {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || info.IsDir() {
			continue
		}
		found = append(found, name)
	}
	sort.Strings(found)
	for _, name := range found {
		_, _ = fmt.Fprintf(stdout, "found %s\n", name)
	}

	// Never overwrite: an existing .env.schema is left untouched.
	// Warning + exit 0 (docs/tasks/E3S6.log.md): init must stay
	// re-runnable; an existing schema is a normal state, not a failure.
	if slices.Contains(found, initSchemaFile) {
		_, _ = fmt.Fprintf(stderr, "warning: %s already exists; leaving it untouched\n", initSchemaFile)
		return nil
	}

	// Pick the generation source: .env.example, else .env.sample.
	source := ""
	for _, name := range initExampleFiles {
		if slices.Contains(found, name) {
			source = name
			break
		}
	}
	if source == "" {
		_, _ = fmt.Fprintln(stdout, "no .env.example or .env.sample found; nothing to generate")
		if !ia.Agent {
			_, _ = fmt.Fprintln(stdout, "next: create .env.example with your keys, then run init again")
		}
		return nil
	}

	data, err := os.ReadFile(filepath.Join(dir, source))
	if err != nil {
		return fmt.Errorf("init: read %s: %w", source, err)
	}
	content, nkeys, dups, err := buildSchema(string(data), source)
	if err != nil {
		return fmt.Errorf("init: %w", err)
	}
	// A keyless example (empty or comment-only) yields nothing to
	// generate; no schema is written (bug review round 1, item 2).
	if nkeys == 0 {
		_, _ = fmt.Fprintf(stdout, "%s contains no keys; nothing to generate\n", source)
		return nil
	}
	// Duplicate keys: the last value wins, but the override is
	// surfaced instead of applied silently (bug review round 1, item 1).
	for _, dup := range dups {
		_, _ = fmt.Fprintf(stderr, "warning: %s\n", dup)
	}
	// Self-validation (WP E3S6 scope item 6): the generated schema must
	// be parseable (E1S1) and every type must be a known builtin
	// (E2S5). Validation runs before writing so a bug can never leave
	// an invalid .env.schema behind.
	if err := validateSchema(content); err != nil {
		return fmt.Errorf("init: generated schema failed self-validation: %w", err)
	}
	// O_EXCL: never overwrite, even against a concurrent creator.
	f, err := os.OpenFile(filepath.Join(dir, initSchemaFile),
		os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return fmt.Errorf("init: create %s: %w", initSchemaFile, err)
	}
	if _, err := f.WriteString(content); err != nil {
		_ = f.Close()
		return fmt.Errorf("init: write %s: %w", initSchemaFile, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("init: close %s: %w", initSchemaFile, err)
	}
	// Key count comes from the parsed items, not a text rescan of the
	// generated content (bug review round 1, item 4).
	_, _ = fmt.Fprintf(stdout, "created %s from %s (%d keys)\n", initSchemaFile, source, nkeys)
	if !ia.Agent {
		_, _ = fmt.Fprintf(stdout, "next: review %s and add real values to .env\n", initSchemaFile)
	}
	return nil
}

// buildSchema derives a .env.schema document from an example file's
// content. Keys are taken in sorted order (deterministic output);
// values are emitted empty (an example's placeholder values are not
// defaults — real values belong in .env, and empty values skip type
// validation). Types are derived from the example values via
// envspec.InferType and mapped onto the typeconv builtin names
// (docs/tasks/E3S6.log.md): bool→boolean, int/float→number,
// everything else→string. Duplicate keys resolve last-value-wins;
// each override is reported as a warning string (caller prints it).
// Returns the schema content, the derived key count, and duplicate
// warnings.
func buildSchema(example, source string) (content string, nkeys int, dups []string, err error) {
	file, err := envspec.Parse(example)
	if err != nil {
		return "", 0, nil, fmt.Errorf("parse %s: %w", source, err)
	}
	types := map[string]string{}
	for _, node := range file.Nodes {
		item, ok := node.(*envspec.ConfigItem)
		if !ok {
			continue
		}
		if _, dup := types[item.Key]; dup {
			dups = append(dups, fmt.Sprintf("duplicate key %s in %s; using last value", item.Key, source))
		}
		types[item.Key] = schemaTypeFor(item.Value)
	}
	keys := make([]string, 0, len(types))
	for k := range types {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var b strings.Builder
	fmt.Fprintf(&b, "# Generated by golock init from %s.\n", source)
	fmt.Fprintf(&b, "# shortcut: interactive prompts, schema editing and .env generation are follow-ups (WP E3S6).\n")
	for _, k := range keys {
		fmt.Fprintf(&b, "\n# @type=%s\n%s=\n", types[k], k)
	}
	return b.String(), len(keys), dups, nil
}

// schemaTypeFor maps an inferred envspec type onto a typeconv builtin
// type name. envspec.InferType never fails (unknown shapes yield
// TypeString), so this mapping is total.
func schemaTypeFor(raw string) string {
	switch envspec.InferType(raw) {
	case envspec.TypeBool:
		return "boolean"
	case envspec.TypeInt, envspec.TypeFloat:
		return "number"
	default:
		return "string"
	}
}

// validateSchema checks that content parses as an env-spec document
// (E1S1) and that every @type decorator carries a type spec whose type
// name is a builtin of the typeconv registry (E2S5).
func validateSchema(content string) error {
	file, err := envspec.Parse(content)
	if err != nil {
		return fmt.Errorf("not parseable: %w", err)
	}
	reg := typeconv.NewRegistry()
	for _, node := range file.Nodes {
		item, ok := node.(*envspec.ConfigItem)
		if !ok {
			continue
		}
		for _, d := range item.Decorators {
			if d.Name != "type" {
				continue
			}
			// Decorator.Raw holds the value behind `@type=` verbatim
			// (E1S3); validate it as a type spec against the E2S5
			// builtin registry.
			ts, err := typeconv.ParseSpec(strings.TrimSpace(d.Raw))
			if err != nil {
				return fmt.Errorf("key %s: %w", item.Key, err)
			}
			if !reg.Has(ts.Name) {
				return fmt.Errorf("key %s: unknown type %q", item.Key, ts.Name)
			}
		}
	}
	return nil
}
