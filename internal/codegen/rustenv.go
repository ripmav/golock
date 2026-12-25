package codegen

import (
	"strings"
)

// RustEnvEmitterName is the decorator name of the Rust emitter.
const RustEnvEmitterName = "generateRustEnv"

// RustEnvEmitter generates the Rust env module: an Env struct (one
// field per schema key) deriving serde::Deserialize, a load() function
// reading the process environment and a SENSITIVE_KEYS slice following
// the E4S1 sensitivity model (functional analysis §4.7:
// "@generateRustEnv() (serde)").
//
// Clean-room contract (golock's own design, ADR 0002 / D1): the
// generated struct is the type definition — field names are the
// snake_cased schema keys, every field is a String, and load() reads
// the process environment with a missing variable becoming the empty
// string (the golock Go-emitter contract, mirrored here; E8S2 D-4).
// The serde derive (the analysis's "(serde)" note) makes an
// env-name-keyed blob deserializable into the struct: fields whose
// snake_case name differs from the key carry #[serde(rename = "KEY")],
// so the original environment variable names are the JSON keys. The
// generated code requires the serde crate with the derive feature and
// a Rust edition of 2018 or later. Schema keys are grammar-safe
// ([A-Za-z_][A-Za-z0-9_]*), so lowercasing yields valid Rust field
// names; Rust keywords get a trailing underscore (a uniform suffix —
// raw identifiers r#type would not work for self/super/crate/Self, so
// one mechanism keeps the rendering predictable). No emitter-specific
// options (the analysis lists only the common args); unknown arguments
// are rejected (requireNoOptions).
type RustEnvEmitter struct{}

// NewRustEnvEmitter returns the built-in @generateRustEnv emitter.
func NewRustEnvEmitter() *RustEnvEmitter { return &RustEnvEmitter{} }

// Name implements Emitter.
func (*RustEnvEmitter) Name() string { return RustEnvEmitterName }

// rustMember renders a schema key as a Rust field name: the key
// lowercased (SCREAMING_SNAKE keys map 1:1 to snake_case names); Rust
// keywords get a trailing underscore; the bare "_" key cannot be
// rendered ("_" is not a valid struct field name in Rust).
func rustMember(key string) (string, bool) {
	name := strings.ToLower(key)
	if !isPlainIdentifier(name) || name == "_" {
		return "", false
	}
	if rustKeywords[name] {
		name += "_"
	}
	return name, true
}

// rustKeywords are the reserved Rust keywords (strict, edition 2018+;
// edition-2024's gen is deliberately NOT in the list — a trailing
// underscore for it would rename unnecessarily on older editions; the
// list is compared against lowercased names, so the capitalized
// literal Self can never collide).
var rustKeywords = map[string]bool{
	"as": true, "async": true, "await": true, "break": true,
	"const": true, "continue": true, "crate": true, "dyn": true,
	"else": true, "enum": true, "extern": true, "false": true,
	"fn": true, "for": true, "if": true, "impl": true, "in": true,
	"let": true, "loop": true, "match": true, "mod": true,
	"move": true, "mut": true, "pub": true, "ref": true,
	"return": true, "self": true, "static": true,
	"struct": true, "super": true, "trait": true, "true": true,
	"type": true, "unsafe": true, "use": true, "where": true,
	"while": true,
}

// Generate implements Emitter: it renders the generated Rust module.
// The output is deterministic and always ends in a newline, so the
// same Request always produces byte-identical output.
func (*RustEnvEmitter) Generate(req Request) ([]byte, error) {
	if err := requireNoOptions(RustEnvEmitterName, req); err != nil {
		return nil, err
	}
	names, err := memberNames(RustEnvEmitterName, "Rust", req.Keys, rustMember)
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
		"//! Environment variables defined in the golock schema.\n" +
		"//!\n" +
		"//! Value-free type definitions: no values are embedded (schema definitions\n" +
		"//! only). Env derives serde::Deserialize so an env-name-keyed blob deserializes\n" +
		"//! into it; the generated code requires the serde crate with the derive\n" +
		"//! feature and a Rust edition of 2018 or later.\n" +
		"\n" +
		"use serde::Deserialize;\n" +
		"\n" +
		"/// Env holds the environment variables defined in the schema.\n" +
		"#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]\n")
	if len(names) == 0 {
		sb.WriteString("pub struct Env {}\n")
	} else {
		sb.WriteString("pub struct Env {\n")
		for i, key := range req.Keys {
			sb.WriteString("    /// " + memberDoc(key) + "\n")
			if names[i] != key.Name {
				sb.WriteString("    #[serde(rename = \"" + key.Name + "\")]\n")
			}
			sb.WriteString("    pub " + names[i] + ": String,\n")
		}
		sb.WriteString("}\n")
	}
	sb.WriteString("\n" +
		"impl Env {\n" +
		"    /// load reads the schema's environment variables from the process\n" +
		"    /// environment; a missing variable yields the empty string.\n" +
		"    pub fn load() -> Self {\n" +
		"        Self {\n")
	for i, key := range req.Keys {
		sb.WriteString("            " + names[i] + ": std::env::var(\"" + key.Name + "\").unwrap_or_default(),\n")
	}
	sb.WriteString("        }\n" +
		"    }\n" +
		"}\n")
	sb.WriteString("\n" +
		"/// SENSITIVE_KEYS lists the sensitive environment variable names (E4S1 sensitivity model).\n" +
		"pub const SENSITIVE_KEYS: &[&str] = &[")
	sb.WriteString(strings.Join(quoteStrings(sensitive), ", "))
	sb.WriteString("];\n")
	return []byte(sb.String()), nil
}
