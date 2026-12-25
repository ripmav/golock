package codegen

import (
	"strings"
)

// PythonEnvEmitterName is the decorator name of the Python emitter.
const PythonEnvEmitterName = "generatePythonEnv"

// PythonEnvEmitter generates the Python env module: an Env class
// (one property per schema key) reading the process environment and a
// SENSITIVE_KEYS frozenset following the E4S1 sensitivity model
// (functional analysis §4.7: "@generatePythonEnv()").
//
// Clean-room contract (golock's own design, ADR 0002 / D1): Python
// has no static type layer, so the "type definition" is a typed
// accessor class — property names are the snake_cased schema keys,
// every property returns the environment variable as a string, and a
// missing variable reads as the empty string (the golock Go-emitter
// contract, mirrored here; E8S2 D-4). Schema keys are grammar-safe
// ([A-Za-z_][A-Za-z0-9_]*), so lowercasing yields valid Python member
// names; Python keywords get a trailing underscore (the Python
// convention for keyword collisions). The `os` import is emitted only
// when the schema has at least one key — the properties are its only
// users (the E8S2 Go-template precedent: import "os" only when the
// struct has fields; E8S3 bug round 1, bug 3). The generated code
// requires Python 3.9+ (builtin generic annotations). No
// emitter-specific options (the analysis lists only the common args);
// unknown arguments are rejected (requireNoOptions).
type PythonEnvEmitter struct{}

// NewPythonEnvEmitter returns the built-in @generatePythonEnv emitter.
func NewPythonEnvEmitter() *PythonEnvEmitter { return &PythonEnvEmitter{} }

// Name implements Emitter.
func (*PythonEnvEmitter) Name() string { return PythonEnvEmitterName }

// pyMember renders a schema key as a Python member name: the key
// lowercased (SCREAMING_SNAKE keys map 1:1 to snake_case names);
// Python keywords get a trailing underscore; the bare "_" key cannot
// be rendered ("_" is not a usable attribute name in a property
// definition).
func pyMember(key string) (string, bool) {
	name := strings.ToLower(key)
	if !isPlainIdentifier(name) || name == "_" {
		return "", false
	}
	if pythonKeywords[name] {
		name += "_"
	}
	return name, true
}

// pythonKeywords are the hard Python keywords (3.13; soft keywords
// match/case/_ are deliberately NOT in the list — they are usable as
// identifiers; the keywords are case-sensitive, and member names are
// lowercased before the check, so the capitalized literals False/
// None/True can never collide).
var pythonKeywords = map[string]bool{
	"and": true, "as": true, "assert": true, "async": true,
	"await": true, "break": true, "class": true, "continue": true,
	"def": true, "del": true, "elif": true, "else": true,
	"except": true, "finally": true, "for": true, "from": true,
	"global": true, "if": true, "import": true, "in": true,
	"is": true, "lambda": true, "nonlocal": true, "not": true,
	"or": true, "pass": true, "raise": true, "return": true,
	"try": true, "while": true, "with": true, "yield": true,
}

// Generate implements Emitter: it renders the generated Python module.
// The output is deterministic and always ends in a newline, so the
// same Request always produces byte-identical output.
func (*PythonEnvEmitter) Generate(req Request) ([]byte, error) {
	if err := requireNoOptions(PythonEnvEmitterName, req); err != nil {
		return nil, err
	}
	names, err := memberNames(PythonEnvEmitterName, "Python", req.Keys, pyMember)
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
	sb.WriteString("# " + doNotEdit + "\n")
	sb.WriteString("\"\"\"Environment variables defined in the golock schema.\n" +
		"\n" +
		"Value-free type definitions: no values are embedded (schema definitions\n" +
		"only). The Env accessors read the process environment; a missing variable\n" +
		"yields the empty string. Requires Python 3.9+.\n" +
		"\"\"\"\n" +
		"\n")
	if len(req.Keys) > 0 {
		// os is only referenced by the per-key properties — a
		// key-less class would carry the import unused (the E8S2
		// Go-template precedent: import "os" only when the struct
		// has fields).
		sb.WriteString("import os\n")
	}
	sb.WriteString("from typing import Final\n" +
		"\n" +
		"\n" +
		"class Env:\n" +
		"    \"\"\"Typed view of the schema's environment variables.\n" +
		"\n" +
		"    Members are snake_cased schema keys; a missing variable reads as\n" +
		"    the empty string.\n" +
		"    \"\"\"\n")
	for i, key := range req.Keys {
		sb.WriteString("\n" +
			"    @property\n" +
			"    def " + names[i] + "(self) -> str:\n")
		sb.WriteString("        \"\"\"" + memberDoc(key) + "\"\"\"\n")
		sb.WriteString("        return os.environ.get(\"" + key.Name + "\", \"\")\n")
	}
	sb.WriteString("\n\n")
	sb.WriteString("SENSITIVE_KEYS: Final[frozenset[str]] = frozenset(")
	if len(sensitive) > 0 {
		sb.WriteString("{" + strings.Join(quoteStrings(sensitive), ", ") + "}")
	}
	sb.WriteString(")\n")
	return []byte(sb.String()), nil
}
