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
// argument as the E8S2 Go emitter). A key whose PascalCase rendering
// collides with a member the generated class uses itself gets a
// trailing underscore (csharpReservedMembers) — the keyword-suffix
// mechanism of the Python/Java/Rust emitters, extended from keywords
// to the emitter's own members, so the generated file compiles for
// every grammar-valid key (E8S3 bug round 1, bug 1). The fixed
// namespace Golock keeps the generated type out of the global
// namespace (a clean-room choice — the analysis lists no namespace
// option). No emitter-specific options (the analysis lists only the
// common args); unknown arguments are rejected (requireNoOptions).
type CsharpEnvEmitter struct{}

// csharpReservedMembers are the member names the generated Env class
// uses for itself: a key whose PascalCase rendering equals one of them
// gets a trailing underscore (the keyword-suffix mechanism of the
// Python/Java/Rust emitters), so the class has no duplicate member for
// any grammar-valid key (E8S3 bug round 1, bug 1):
//
//   - Load, SensitiveKeys: the static factory method and the static
//     sensitive-keys field. C# member names are unique per type
//     regardless of the member kind, so a property of the same name is
//     a duplicate-member error (CS0102) — the reported collision.
//   - Env: the enclosing class name. A member named like its enclosing
//     type is rejected by the C# compiler (CS0542: member names cannot
//     be the same as their enclosing type).
//   - Array, Environment: the types the generated expressions
//     reference (Array.Empty<string>(), Environment.
//     GetEnvironmentVariable); inside the class body a member of the
//     same name shadows the type reference (CS0118 class).
//
// Load/SensitiveKeys are the verified collision (C# member-name
// uniqueness, CS0102); Env/Array/Environment close the remaining names
// the generated file references, so the goal "the generated file
// compiles for every grammar-valid key" holds without a local C#
// toolchain to verify the exotic key shapes (docs/tasks/E8S3.log.md).
// PascalCase capitalizes the first rune, so no C# keyword (all
// lowercase) can collide — no keyword set is needed here.
var csharpReservedMembers = map[string]bool{
	"Array": true, "Env": true, "Environment": true, "Load": true,
	"SensitiveKeys": true,
}

// csharpMember renders a schema key as a C# property name: PascalCase,
// with a trailing underscore when the rendering collides with a name
// the generated class uses itself (csharpReservedMembers) — the same
// mechanism javaMember applies to Java keywords and reserved record
// component names. The bare "_" key cannot be rendered.
func csharpMember(key string) (string, bool) {
	name, ok := pascalCase(key)
	if !ok {
		return "", false
	}
	if csharpReservedMembers[name] {
		name += "_"
	}
	return name, true
}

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
	names, err := memberNames(CsharpEnvEmitterName, "C#", req.Keys, csharpMember)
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
