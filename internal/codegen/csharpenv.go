package codegen

import (
	"strings"
)

// CsharpEnvEmitterName is the decorator name of the C# emitter.
const CsharpEnvEmitterName = "generateCsharpEnv"

// CsharpEnvEmitter generates the C# env class: a sealed Env class in
// the Golock namespace (one init-only property per schema key), a
// SensitiveKeys list following the E4S1 sensitivity model and a Load()
// factory reading the process environment (functional analysis §4.7:
// "@generateCsharpEnv() (.NET 6+)").
//
// Clean-room contract (golock's own design, ADR 0002 / D1): the
// generated class is the type definition — property names are the
// PascalCased schema keys, every property is a string, and Load() maps
// a missing variable (GetEnvironmentVariable returns null) to the
// empty string (the golock Go-emitter contract, mirrored here; E8S2
// D-4). The .NET 6+ features used are file-scoped namespaces,
// init-only properties and target-typed new. Schema keys are
// grammar-safe ([A-Za-z_][A-Za-z0-9_]*); PascalCase uppercases the
// first rune of every key, so a property name can never collide with
// a (lowercase) C# keyword — no keyword handling is needed (the same
// argument as the E8S2 Go emitter). The fixed namespace Golock keeps
// the generated type out of the global namespace (a clean-room choice
// — the analysis lists no namespace option). No emitter-specific
// options (the analysis lists only the common args); unknown
// arguments are rejected (requireNoOptions).
type CsharpEnvEmitter struct{}

// NewCsharpEnvEmitter returns the built-in @generateCsharpEnv emitter.
func NewCsharpEnvEmitter() *CsharpEnvEmitter { return &CsharpEnvEmitter{} }

// Name implements Emitter.
func (*CsharpEnvEmitter) Name() string { return CsharpEnvEmitterName }

// Generate implements Emitter: it renders the generated C# class. The
// output is deterministic and always ends in a newline, so the same
// Request always produces byte-identical output.
func (*CsharpEnvEmitter) Generate(req Request) ([]byte, error) {
	if err := requireNoOptions(CsharpEnvEmitterName, req); err != nil {
		return nil, err
	}
	names, err := memberNames(CsharpEnvEmitterName, "C#", req.Keys, pascalCase)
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
	sb.WriteString("// " + doNotEdit + "\n" +
		"\n" +
		"using System;\n" +
		"\n" +
		"namespace Golock;\n" +
		"\n" +
		"/// <summary>\n" +
		"/// Env holds the environment variables defined in the golock schema.\n" +
		"///\n" +
		"/// <para>Value-free type definitions: no values are embedded (schema\n" +
		"/// definitions only). The accessors read the process environment; a missing\n" +
		"/// variable yields the empty string. Requires .NET 6+ (file-scoped\n" +
		"/// namespaces, init-only properties, target-typed new).</para>\n" +
		"/// </summary>\n" +
		"public sealed class Env\n" +
		"{\n")
	for i, key := range req.Keys {
		sb.WriteString("    /// <summary>" + memberDoc(key) + "</summary>\n")
		sb.WriteString("    public string " + names[i] + " { get; init; } = string.Empty;\n\n")
	}
	sb.WriteString("    /// <summary>SensitiveKeys lists the sensitive environment variable names (E4S1 sensitivity model).</summary>\n")
	if len(sensitive) == 0 {
		sb.WriteString("    public static readonly string[] SensitiveKeys = Array.Empty<string>();\n")
	} else {
		sb.WriteString("    public static readonly string[] SensitiveKeys = { " + strings.Join(quoteStrings(sensitive), ", ") + " };\n")
	}
	sb.WriteString("\n" +
		"    /// <summary>\n" +
		"    /// Load reads the schema's environment variables from the process\n" +
		"    /// environment; a missing variable yields the empty string.\n" +
		"    /// </summary>\n")
	if len(names) == 0 {
		sb.WriteString("    public static Env Load() => new();\n")
	} else {
		sb.WriteString("    public static Env Load() => new()\n" +
			"    {\n")
		for i, key := range req.Keys {
			sb.WriteString("        " + names[i] + " = Environment.GetEnvironmentVariable(\"" + key.Name + "\") ?? string.Empty,\n")
		}
		sb.WriteString("    };\n")
	}
	sb.WriteString("}\n")
	return []byte(sb.String()), nil
}
