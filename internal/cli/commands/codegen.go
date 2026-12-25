package commands

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/codegen"
	"github.com/ripmav/golock/internal/load"
)

// The codegen command (WP E8S2) runs the codegen decorators
// (@generate*, functional analysis §4.7) found on the schema file
// headers and writes their output files. It works on SCHEMA
// DEFINITIONS only: the generated code is deterministic and never
// embeds resolved values, and keys that exist only in value files
// (.env/.env.local, and analogously current-env files) are ignored +
// reported (functional analysis §3.4, codegen row).
//
// There is no plugin system (D4 / ADR 0003): emitters are built-in
// and registered in binary (internal/codegen.Registry); unknown
// @generate* decorators (e.g. @generateKotlinEnv — no such emitter)
// are reported as warnings and skipped, so schemas targeting newer
// emitters stay usable. WP E8S3 registers the remaining documented
// emitters (@generateTsTypes, @generatePythonEnv, @generateRustEnv,
// @generatePhpEnv, @generateJavaEnv, @generateCsharpEnv,
// @generatePwshEnv) and the deprecated @generateTypes alias; the
// typegen command is the deprecated alias of codegen (functional
// analysis §3.4 command table, §7.6).

// CodegenArgs are the flags of the codegen command (WP E8S2).
type CodegenArgs struct {
	// Path is the data-source path: a directory (its .env.schema plus
	// imports are the definitions) or a single schema file. Empty
	// selects the working directory. The functional analysis lists
	// --path as the codegen option (the data source — the OUTPUT
	// paths come from the decorators' path= arguments); golock's
	// load/run commands take the same value positionally, the
	// analysis keeps it a flag here (docs/tasks/E8S2.log.md).
	Path string `name:"path" placeholder:"PATH" help:"Data source (directory or schema file). Defaults to the current directory."`
}

// NewCodegenCommand returns the codegen command (WP E8S2): it loads
// the schema definitions of the data source, runs the @generate*
// decorators' emitters (built-in registry; @generateGoEnv in E8S2,
// the full documented emitter set in E8S3) and writes the generated
// files.
func NewCodegenCommand(stdout, stderr io.Writer) *cli.Command {
	return &cli.Command{
		Name: "codegen",
		Help: "Run the codegen decorators (@generateGoEnv, @generateTsTypes, @generatePythonEnv, …) from the schema and write the generated files.",
		Args: &CodegenArgs{},
		Run: func(args any) error {
			return runCodegen(args.(*CodegenArgs), stdout, stderr)
		},
	}
}

// NewTypegenCommand returns the deprecated typegen command (WP E8S3):
// an alias of codegen that reports a deprecation warning (functional
// analysis §3.4 command table: "typegen | deprecated alias of
// codegen | warns"; §7.6). The warning goes to stderr (house
// observability rule); the run itself is the codegen implementation
// unchanged.
func NewTypegenCommand(stdout, stderr io.Writer) *cli.Command {
	return &cli.Command{
		Name: "typegen",
		Help: "Deprecated alias of codegen.",
		Args: &CodegenArgs{},
		Run: func(args any) error {
			_, _ = fmt.Fprintln(stderr, "warning: typegen is deprecated; use codegen instead")
			return runCodegen(args.(*CodegenArgs), stdout, stderr)
		},
	}
}

// codegenFileMode is the file mode of generated files: generated code
// is a build artifact without secrets (values are never embedded), so
// it gets the normal writable mode — unlike the frozen env artifact
// (0600) and the key store.
const codegenFileMode = 0o644

// runCodegen is the codegen command implementation.
func runCodegen(ca *CodegenArgs, stdout, stderr io.Writer) error {
	path := ca.Path
	if path == "" {
		path = "."
	}
	// The full load provides the key universe (schema + value files),
	// which the ignored-key report needs.
	full, err := load.Load(path, load.LoadOptions{})
	if err != nil {
		return fmt.Errorf("codegen: %w", err)
	}
	for _, warning := range full.Warnings {
		_, _ = fmt.Fprintf(stderr, "warning: %s\n", warning)
	}
	schema, err := codegenDefinitions(path, full)
	if err != nil {
		return err
	}
	invs, err := codegen.Discover(schema)
	if err != nil {
		return err
	}
	for _, name := range codegen.ItemDecoratorNames(schema) {
		_, _ = fmt.Fprintf(stderr, "warning: codegen: item-level @%s is ignored (codegen decorators belong in the schema file header)\n", name)
	}
	if len(invs) == 0 {
		_, _ = fmt.Fprintln(stderr, "codegen: no @generate* decorators found in the schema definitions")
		return nil
	}
	// Keys that exist only in value files are ignored + reported
	// (schema definitions only).
	reportIgnoredKeys(full, schema, stderr)

	registry, err := codegen.NewRegistry(
		codegen.NewGoEnvEmitter(),
		codegen.NewTsTypesEmitter(),
		codegen.NewGenerateTypesEmitter(),
		codegen.NewPythonEnvEmitter(),
		codegen.NewRustEnvEmitter(),
		codegen.NewPhpEnvEmitter(),
		codegen.NewJavaEnvEmitter(),
		codegen.NewCsharpEnvEmitter(),
		codegen.NewPwshEnvEmitter(),
	)
	if err != nil {
		return fmt.Errorf("codegen: %w", err)
	}
	generated, err := runCodegenInvocations(invs, registry, schema, stdout, stderr)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stderr, "codegen: generated %d file(s)\n", generated)
	return nil
}

// runCodegenInvocations runs every invocation and writes its output
// file; it returns the number of written files.
func runCodegenInvocations(invs []*codegen.Invocation, registry *codegen.Registry, schema *load.Config, stdout, stderr io.Writer) (int, error) {
	written := 0
	claimed := make(map[string]string, len(invs)) // output path -> claiming decorator
	for _, inv := range invs {
		emitter, ok := registry.Lookup(inv.Name)
		if !ok {
			// Unknown emitters stay forward-compatible: a schema
			// using an emitter this golock version does not have
			// (e.g. @generateKotlinEnv) is usable today with a
			// warning (docs/tasks/E8S2.log.md).
			_, _ = fmt.Fprintf(stderr, "warning: codegen: %s:%d: no emitter for @%s in this golock version; skipped\n",
				inv.File, inv.Line, inv.Name)
			continue
		}
		if replacement, deprecated := codegen.DeprecatedEmitterReplacements[inv.Name]; deprecated {
			// Deprecated decorator aliases generate the replacement's
			// output unchanged but warn on every run (WP E8S3).
			_, _ = fmt.Fprintf(stderr, "warning: codegen: %s:%d: @%s is deprecated; use @%s instead\n",
				inv.File, inv.Line, inv.Name, replacement)
		}
		keys, ok := codegen.SelectKeys(schema, inv.Options)
		if !ok {
			_, _ = fmt.Fprintf(stderr, "warning: codegen: %s:%d: @%s produced no keys (filter matched nothing, or only @internal keys); skipped\n",
				inv.File, inv.Line, inv.Name)
			continue
		}
		data, err := emitter.Generate(codegen.Request{Keys: keys, Args: inv.Args, Positional: inv.Positional})
		if err != nil {
			return written, fmt.Errorf("codegen: %s:%d: %w", inv.File, inv.Line, err)
		}
		out := inv.OutputPath()
		if owner, dup := claimed[out]; dup {
			return written, fmt.Errorf("codegen: %s:%d: output path %s is already targeted by %s (one output file per decorator)",
				inv.File, inv.Line, out, owner)
		}
		claimed[out] = fmt.Sprintf("@%s at %s:%d", inv.Name, inv.File, inv.Line)
		if err := writeCodegenFile(out, data); err != nil {
			return written, fmt.Errorf("codegen: %s:%d: %w", inv.File, inv.Line, err)
		}
		_, _ = fmt.Fprintf(stdout, "codegen: wrote %s (%d key(s))\n", out, len(keys))
		written++
	}
	return written, nil
}

// writeCodegenFile writes one generated file, creating parent
// directories as needed. Generated code is overwritten on every run
// (it is a derived artifact; determinism makes the rewrite a no-op
// for unchanged schemas).
func writeCodegenFile(path string, data []byte) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("writing %s: %w", path, err)
		}
	}
	if err := os.WriteFile(path, data, codegenFileMode); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	return nil
}

// codegenDefinitions returns the config holding the SCHEMA
// definitions of the data source:
//
//   - directory source: its .env.schema (with @import resolution) if
//     it exists, otherwise an empty config (value files alone define
//     nothing for codegen);
//   - file source: the file itself — an explicitly given file is the
//     definition source, consistent with load's rule that explicit
//     roots are never env-specific.
func codegenDefinitions(path string, full *load.Config) (*load.Config, error) {
	src, err := load.NewSource(path)
	if err != nil {
		return nil, fmt.Errorf("codegen: %w", err)
	}
	if src.Kind == load.KindFile {
		return full, nil
	}
	schemaPath := filepath.Join(src.Path, ".env.schema")
	if !fileExistsCodegen(schemaPath) {
		return &load.Config{}, nil
	}
	schema, err := load.Load(schemaPath, load.LoadOptions{})
	if err != nil {
		return nil, fmt.Errorf("codegen: %w", err)
	}
	// The schema file's load warnings are already reported via the
	// full load's Warnings (it loads the same .env.schema first); no
	// duplicate report here.
	return schema, nil
}

// fileExistsCodegen reports whether path names an existing regular
// file (same rule as the load pipeline's existence check).
func fileExistsCodegen(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// reportIgnoredKeys warns about every key of the full load that is
// NOT defined by the schema definitions (it exists only in value
// files — .env, .env.local, current-env files — or nowhere in the
// schema layer): codegen ignores them (functional analysis §3.4:
// "keys that exist only in .env/.env.local are ignored + reported").
// The report lists one line per key with the file the value came
// from; keys are reported in sorted order (deterministic).
func reportIgnoredKeys(full, schema *load.Config, stderr io.Writer) {
	var ignored []string
	for key, item := range full.Items {
		if schema.Get(key) != nil {
			continue
		}
		source := item.Source
		if source == "" {
			source = "value files"
		}
		ignored = append(ignored, fmt.Sprintf("%s (from %s)", key, source))
	}
	if len(ignored) == 0 {
		return
	}
	slices.Sort(ignored)
	_, _ = fmt.Fprintf(stderr, "warning: codegen: %d key(s) are only defined outside the schema definitions; ignored (schema definitions only)\n", len(ignored))
	for _, entry := range ignored {
		_, _ = fmt.Fprintf(stderr, "warning: codegen: ignored %s\n", entry)
	}
}
