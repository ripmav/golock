package codegen

import (
	"fmt"
	"slices"
	"strings"
)

// TsTypesEmitterName is the decorator name of the TypeScript types
// emitter.
const TsTypesEmitterName = "generateTsTypes"

// GenerateTypesEmitterName is the decorator name of the deprecated
// TS-only alias of @generateTsTypes (functional analysis §4.7:
// "@generateTypes() is the deprecated TS-only alias").
const GenerateTypesEmitterName = "generateTypes"

// DeprecatedEmitterReplacements maps deprecated codegen decorator
// names to their replacement decorator. The codegen command reports a
// deprecation warning (stderr) for every invocation of a deprecated
// name; the alias emitter generates the replacement's output
// unchanged (E8S3).
var DeprecatedEmitterReplacements = map[string]string{
	GenerateTypesEmitterName: TsTypesEmitterName,
}

// TsTypesEmitter generates the TypeScript type definitions of the
// schema keys (functional analysis §4.7: "@generateTsTypes()" with
// the extra args exposeEnv, processEnv, importMetaEnv, icons).
//
// Clean-room contract (golock's own design, ADR 0002 / D1): the
// generated file is a value-free type definition — an Env interface
// (one readonly member per schema key, all string; @type-aware fields
// are deferred, E8S2 D-4) plus a SENSITIVE_KEYS list following the
// E4S1 sensitivity model. Schema keys are valid TypeScript identifiers
// by the schema grammar ([A-Za-z_][A-Za-z0-9_]*), so the keys are used
// as-is (no Go-ification; reserved words are legal as interface
// members and property accesses in TypeScript).
//
// Emitter-specific options (all boolean, matched case-insensitively
// like the common options; unknown arguments rejected):
//
//   - exposeEnv (default false): emit loadEnv(), a runtime accessor
//     reading the process environment — the TypeScript mirror of the
//     Go emitter's Load(): a missing variable yields the empty string.
//   - processEnv (default true): type the NodeJS process environment
//     (global NodeJS.ProcessEnv augmentation; members optional because
//     a missing variable is undefined there).
//   - importMetaEnv (default false): type the Vite-style
//     import.meta.env surface (global ImportMetaEnv/ImportMeta
//     augmentation; a project's own declarations merge with it).
//   - icons: parsed and validated but WITHOUT behaviour — in varlock
//     it feeds the VS Code extension's per-item icon display; golock
//     has no editor integration (out of scope per the epics). Same
//     deferral precedent as auto/executeWhenImported (E8S2 D-2).
type TsTypesEmitter struct{}

// NewTsTypesEmitter returns the built-in @generateTsTypes emitter.
func NewTsTypesEmitter() *TsTypesEmitter { return &TsTypesEmitter{} }

// Name implements Emitter.
func (*TsTypesEmitter) Name() string { return TsTypesEmitterName }

// tsTypesOptions are the parsed emitter-specific options of
// @generateTsTypes.
type tsTypesOptions struct {
	exposeEnv     bool
	processEnv    bool
	importMetaEnv bool
}

// tsTypesOptionNames are the emitter-specific option names (icons is
// validated but deliberately not stored — it has no behaviour).
var tsTypesOptionNames = []string{"exposeEnv", "processEnv", "importMetaEnv", "icons"}

// Generate implements Emitter: it renders the TypeScript type
// definition file. The output is deterministic and always ends in a
// newline, so the same Request always produces byte-identical output.
func (*TsTypesEmitter) Generate(req Request) ([]byte, error) {
	if len(req.Positional) > 0 {
		return nil, fmt.Errorf("@%s: unexpected positional argument(s) %q (the emitter only takes named options)",
			TsTypesEmitterName, strings.Join(req.Positional, ", "))
	}
	opts, err := parseTsTypesOptions(req.Args)
	if err != nil {
		return nil, err
	}
	var sensitive []string
	for _, key := range req.Keys {
		if key.Sensitive {
			sensitive = append(sensitive, key.Name)
		}
	}
	var sb strings.Builder
	sb.WriteString("// " + doNotEdit + "\n")
	writeTsEnvInterface(&sb, req.Keys)
	writeTsSensitiveKeys(&sb, sensitive)
	if opts.exposeEnv {
		writeTsLoadEnv(&sb, req.Keys)
	}
	if opts.processEnv {
		writeTsProcessEnv(&sb, req.Keys)
	}
	if opts.importMetaEnv {
		writeTsImportMetaEnv(&sb, req.Keys)
	}
	return []byte(sb.String()), nil
}

// writeTsEnvInterface renders the Env interface (one readonly member
// per key; sensitive keys carry the sensitivity note in JSDoc).
func writeTsEnvInterface(sb *strings.Builder, keys []Key) {
	sb.WriteString("\n/**\n" +
		" * Env is the environment contract defined by the golock schema.\n" +
		" *\n" +
		" * Value-free type definitions: no values are embedded (schema\n" +
		" * definitions only). Every key is a string — @type-aware fields are\n" +
		" * deferred (E8S2). Schema keys are valid TypeScript identifiers by\n" +
		" * the schema grammar ([A-Za-z_][A-Za-z0-9_]*), so the keys are used\n" +
		" * as-is.\n" +
		" */\n")
	if len(keys) == 0 {
		sb.WriteString("export interface Env {}\n")
		return
	}
	sb.WriteString("export interface Env {\n")
	for _, key := range keys {
		sb.WriteString("  /** " + memberDoc(key) + " */\n")
		sb.WriteString("  readonly " + key.Name + ": string;\n")
	}
	sb.WriteString("}\n")
}

// writeTsSensitiveKeys renders the SENSITIVE_KEYS list.
func writeTsSensitiveKeys(sb *strings.Builder, sensitive []string) {
	sb.WriteString("\n/** SENSITIVE_KEYS lists the sensitive environment variable names (E4S1 sensitivity model). */\n")
	sb.WriteString("export const SENSITIVE_KEYS: readonly string[] = [")
	sb.WriteString(strings.Join(quoteStrings(sensitive), ", "))
	sb.WriteString("];\n")
}

// writeTsLoadEnv renders the exposeEnv accessor: a runtime read of
// the process environment (the TypeScript mirror of Load()).
func writeTsLoadEnv(sb *strings.Builder, keys []Key) {
	sb.WriteString("\n// exposeEnv: a runtime accessor reading the process environment (the\n" +
		"// TypeScript mirror of the Go emitter's Load()): a missing variable\n" +
		"// yields the empty string. Requires @types/node in scope.\n")
	sb.WriteString("export function loadEnv(): Env {\n")
	sb.WriteString("  return {\n")
	for _, key := range keys {
		sb.WriteString("    " + key.Name + ": process.env." + key.Name + " ?? \"\",\n")
	}
	sb.WriteString("  };\n")
	sb.WriteString("}\n")
}

// writeTsProcessEnv renders the processEnv augmentation: the NodeJS
// process environment is typed (members optional — a missing variable
// is undefined there).
func writeTsProcessEnv(sb *strings.Builder, keys []Key) {
	sb.WriteString("\n// processEnv (default true): the NodeJS process environment is typed —\n" +
		"// a missing variable is undefined there, hence the optional members.\n" +
		"// Requires @types/node in scope.\n")
	sb.WriteString("declare global {\n")
	sb.WriteString("  namespace NodeJS {\n")
	if len(keys) == 0 {
		sb.WriteString("    interface ProcessEnv {}\n")
		sb.WriteString("  }\n")
		sb.WriteString("}\n")
		return
	}
	sb.WriteString("    interface ProcessEnv {\n")
	for _, key := range keys {
		sb.WriteString("      readonly " + key.Name + "?: string;\n")
	}
	sb.WriteString("    }\n")
	sb.WriteString("  }\n")
	sb.WriteString("}\n")
}

// writeTsImportMetaEnv renders the importMetaEnv augmentation: the
// Vite-style import.meta.env surface (global interface merging).
func writeTsImportMetaEnv(sb *strings.Builder, keys []Key) {
	sb.WriteString("\n// importMetaEnv: the Vite-style import.meta.env surface is typed\n" +
		"// (global interface merging; a project's own ImportMetaEnv declarations\n" +
		"// merge with this one).\n")
	sb.WriteString("declare global {\n")
	if len(keys) == 0 {
		sb.WriteString("  interface ImportMetaEnv {}\n")
		sb.WriteString("  interface ImportMeta {\n")
		sb.WriteString("    readonly env: ImportMetaEnv;\n")
		sb.WriteString("  }\n")
		sb.WriteString("}\n")
		return
	}
	sb.WriteString("  interface ImportMetaEnv {\n")
	for _, key := range keys {
		sb.WriteString("    readonly " + key.Name + "?: string;\n")
	}
	sb.WriteString("  }\n")
	sb.WriteString("  interface ImportMeta {\n")
	sb.WriteString("    readonly env: ImportMetaEnv;\n")
	sb.WriteString("  }\n")
	sb.WriteString("}\n")
}

// parseTsTypesOptions parses the emitter-specific options. Option
// names are matched case-insensitively (like the common options);
// two spellings of the same option are a duplicate error, so the
// result never depends on map iteration order. Defaults (E8S3
// interpretation, docs/tasks/E8S3.log.md): processEnv=true (Node is
// the dominant TypeScript env surface), exposeEnv/importMetaEnv/
// icons=false.
func parseTsTypesOptions(args map[string]string) (tsTypesOptions, error) {
	opts := tsTypesOptions{processEnv: true}
	names := make([]string, 0, len(args))
	for name := range args {
		names = append(names, name)
	}
	slices.Sort(names)
	matches := make(map[string][]string, len(tsTypesOptionNames))
	for _, name := range names {
		canonical := ""
		for _, known := range tsTypesOptionNames {
			if strings.EqualFold(name, known) {
				canonical = known
				break
			}
		}
		if canonical == "" {
			return opts, fmt.Errorf("@%s: unknown option %q (supported: %s)",
				TsTypesEmitterName, name, strings.Join(tsTypesOptionNames, ", "))
		}
		matches[canonical] = append(matches[canonical], name)
	}
	for _, name := range tsTypesOptionNames {
		switch found := matches[name]; len(found) {
		case 0:
		case 1:
			value, err := parseBoolArg(name, args[found[0]])
			if err != nil {
				return opts, fmt.Errorf("@%s: %w", TsTypesEmitterName, err)
			}
			switch name {
			case "exposeEnv":
				opts.exposeEnv = value
			case "processEnv":
				opts.processEnv = value
			case "importMetaEnv":
				opts.importMetaEnv = value
			case "icons":
				// icons: validated, NOT stored — no behaviour (see the
				// TsTypesEmitter doc; E8S2 D-2 deferral precedent).
			}
		default:
			return opts, fmt.Errorf("@%s: duplicate option %q", TsTypesEmitterName, found[0])
		}
	}
	return opts, nil
}

// GenerateTypesEmitter is the deprecated TS-only alias of
// @generateTsTypes (@generateTypes — functional analysis §4.7). It
// generates exactly the @generateTsTypes output; the codegen command
// reports a deprecation warning for every invocation
// (DeprecatedEmitterReplacements).
type GenerateTypesEmitter struct {
	inner *TsTypesEmitter
}

// NewGenerateTypesEmitter returns the built-in deprecated
// @generateTypes alias emitter.
func NewGenerateTypesEmitter() *GenerateTypesEmitter {
	return &GenerateTypesEmitter{inner: NewTsTypesEmitter()}
}

// Name implements Emitter.
func (*GenerateTypesEmitter) Name() string { return GenerateTypesEmitterName }

// Generate implements Emitter: it delegates to the @generateTsTypes
// emitter unchanged.
func (e *GenerateTypesEmitter) Generate(req Request) ([]byte, error) {
	return e.inner.Generate(req)
}

// quoteStrings renders each element as a TypeScript double-quoted
// string literal. Schema keys are grammar-safe
// ([A-Za-z_][A-Za-z0-9_]*), so no escaping is needed (documented
// assumption).
func quoteStrings(s []string) []string {
	out := make([]string, len(s))
	for i, v := range s {
		out[i] = "\"" + v + "\""
	}
	return out
}
