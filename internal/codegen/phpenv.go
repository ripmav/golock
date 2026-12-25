package codegen

import (
	"strings"
)

// PhpEnvEmitterName is the decorator name of the PHP emitter.
const PhpEnvEmitterName = "generatePhpEnv"

// PhpEnvEmitter generates the PHP env class: a final Env class with
// one readonly promoted-constructor property per schema key, a
// SENSITIVE_KEYS constant following the E4S1 sensitivity model and a
// load() factory reading the process environment (functional analysis
// §4.7: "@generatePhpEnv() (PHP 8.1+)").
//
// Clean-room contract (golock's own design, ADR 0002 / D1): the
// generated class is the type definition — property names are the
// camelCased schema keys, every property is a string, and load() maps
// a missing variable (getenv returns false) to the empty string (the
// golock Go-emitter contract, mirrored here; E8S2 D-4). The PHP 8.1+
// features used are readonly properties and constructor property
// promotion. Schema keys are grammar-safe ([A-Za-z_][A-Za-z0-9_]*);
// PHP property names have no keyword restrictions, so only identifier
// validity matters (a digit-leading camelCase result gets a leading
// underscore). No emitter-specific options (the analysis lists only
// the common args); unknown arguments are rejected
// (requireNoOptions).
type PhpEnvEmitter struct{}

// NewPhpEnvEmitter returns the built-in @generatePhpEnv emitter.
func NewPhpEnvEmitter() *PhpEnvEmitter { return &PhpEnvEmitter{} }

// Name implements Emitter.
func (*PhpEnvEmitter) Name() string { return PhpEnvEmitterName }

// phpMember renders a schema key as a PHP property name: camelCase
// (API_KEY → apiKey, DATABASE_URL → databaseUrl). PHP property names
// have no keyword restrictions; the bare "_" key cannot be rendered.
func phpMember(key string) (string, bool) {
	return camelCase(key)
}

// Generate implements Emitter: it renders the generated PHP class. The
// output is deterministic and always ends in a newline, so the same
// Request always produces byte-identical output.
func (*PhpEnvEmitter) Generate(req Request) ([]byte, error) {
	if err := requireNoOptions(PhpEnvEmitterName, req); err != nil {
		return nil, err
	}
	names, err := memberNames(PhpEnvEmitterName, "PHP", req.Keys, phpMember)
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
	sb.WriteString("<?php\n" +
		"\n" +
		"// " + doNotEdit + "\n" +
		"\n" +
		"declare(strict_types=1);\n" +
		"\n" +
		"/**\n" +
		" * Env holds the environment variables defined in the golock schema.\n" +
		" *\n" +
		" * Value-free type definitions: no values are embedded (schema definitions\n" +
		" * only). The accessors read the process environment; a missing variable\n" +
		" * yields the empty string. Requires PHP 8.1+ (readonly properties,\n" +
		" * constructor property promotion).\n" +
		" */\n" +
		"final class Env\n" +
		"{\n" +
		"    /** SENSITIVE_KEYS lists the sensitive environment variable names (E4S1 sensitivity model). */\n" +
		"    public const SENSITIVE_KEYS = [")
	sb.WriteString(strings.Join(quoteStrings(sensitive), ", "))
	sb.WriteString("];\n")
	sb.WriteString("\n" +
		"    /**\n" +
		"     * load reads the schema's environment variables from the process\n" +
		"     * environment; a missing variable yields the empty string.\n" +
		"     */\n" +
		"    public static function load(): self\n" +
		"    {\n")
	if len(names) == 0 {
		sb.WriteString("        return new self();\n")
	} else {
		sb.WriteString("        return new self(\n")
		for i, key := range req.Keys {
			separator := ","
			if i == len(req.Keys)-1 {
				separator = ""
			}
			sb.WriteString("            " + names[i] + ": self::env('" + key.Name + "')" + separator + "\n")
		}
		sb.WriteString("        );\n")
	}
	sb.WriteString("    }\n")
	if len(names) > 0 {
		sb.WriteString("\n" +
			"    /**\n" +
			"     * env reads one environment variable; getenv returns false when\n" +
			"     * the variable is unset, which maps to the empty string.\n" +
			"     */\n" +
			"    private static function env(string $name): string\n" +
			"    {\n" +
			"        $value = getenv($name);\n" +
			"\n" +
			"        return $value === false ? '' : $value;\n" +
			"    }\n")
	}
	sb.WriteString("\n")
	if len(names) == 0 {
		sb.WriteString("    private function __construct()\n" +
			"    {\n" +
			"    }\n")
	} else {
		sb.WriteString("    /**\n")
		for _, key := range req.Keys {
			sb.WriteString("     * " + memberDoc(key) + "\n")
		}
		sb.WriteString("     */\n")
		sb.WriteString("    private function __construct(\n")
		for i := range req.Keys {
			separator := ","
			if i == len(req.Keys)-1 {
				separator = ""
			}
			sb.WriteString("        public readonly string $" + names[i] + separator + "\n")
		}
		sb.WriteString("    ) {\n" +
			"    }\n")
	}
	sb.WriteString("}\n")
	return []byte(sb.String()), nil
}
