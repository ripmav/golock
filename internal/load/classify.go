package load

import "slices"

import "strings"

// Class is the classification of an env-spec file by its filename
// suffix (WP E2S1, clean-room per docs/varlock-functional-analysis.md §5.2).
//
// Filename pattern: `.env[.<env>][.<suffix>]`. The suffix determines the
// class; any remaining part is the env qualifier (applyForEnv).
type Class uint8

const (
	// ClassValues is the default class: a plain value file (`.env` or
	// `.env.<env>`). These files are loaded as value sources.
	ClassValues Class = iota
	// ClassSchema marks a schema file (`.env.schema`): loaded first in the
	// base auto-load order.
	ClassSchema
	// ClassExample marks example/sample files (`.env.sample`, `.env.example`).
	// Example files are NOT loaded as value files.
	ClassExample
	// ClassDefaults marks defaults files (`.env.default`, `.env.defaults`).
	ClassDefaults
	// ClassOverrides marks override files (`.env.local`, `.env.override`,
	// `.env.<env>.local`): loaded last among the applicable layers.
	ClassOverrides
)

// String returns the canonical class name.
func (c Class) String() string {
	switch c {
	case ClassValues:
		return "values"
	case ClassSchema:
		return "schema"
	case ClassExample:
		return "example"
	case ClassDefaults:
		return "defaults"
	case ClassOverrides:
		return "overrides"
	default:
		return "unknown"
	}
}

// ClassifyFile classifies an env-spec filename per the pattern
// `.env[.<env>][.<suffix>]` (WP E2S1 scope item 2, §5.2 inspiration).
//
// Rules (clean-room decision, documented per WP design notes):
//
//   - The name must be exactly `.env` or start with `.env.`; anything
//     else (`.envrc`, `.environment`, `foo.env`) does not match.
//   - Dot segments after the `.env` prefix are inspected: if the LAST
//     segment is a known suffix keyword it determines the class and the
//     preceding segments form the env qualifier; otherwise the class is
//     ClassValues and the whole remainder is the env qualifier.
//   - Known suffixes: `schema` → ClassSchema, `sample`|`example` →
//     ClassExample, `default`|`defaults` → ClassDefaults,
//     `local`|`override` → ClassOverrides.
//   - Empty segments (e.g. `.env.`, `.env..local`) do not match.
//
// ClassifyFile reports the class and env qualifier, and whether the name
// matched the pattern at all (second result).
func ClassifyFile(name string) (class Class, env string, ok bool) {
	const prefix = ".env"
	if name == prefix {
		return ClassValues, "", true
	}
	if !strings.HasPrefix(name, prefix+".") {
		return ClassValues, "", false
	}
	segments := strings.Split(name[len(prefix)+1:], ".")
	if slices.Contains(segments, "") {
		return ClassValues, "", false
	}
	if len(segments) == 1 {
		if c, isSuffix := suffixClass(segments[0]); isSuffix {
			return c, "", true
		}
		return ClassValues, segments[0], true
	}
	if c, isSuffix := suffixClass(segments[len(segments)-1]); isSuffix {
		return c, strings.Join(segments[:len(segments)-1], "."), true
	}
	// Unknown trailing segment(s) (e.g. `.env.development.bak`): the
	// whole remainder is the env qualifier.
	return ClassValues, strings.Join(segments, "."), true
}

// suffixClass maps a single dot segment onto a class if it is a known
// suffix keyword (case-sensitive, exact match).
func suffixClass(seg string) (Class, bool) {
	switch seg {
	case "schema":
		return ClassSchema, true
	case "sample", "example":
		return ClassExample, true
	case "default", "defaults":
		return ClassDefaults, true
	case "local", "override":
		return ClassOverrides, true
	}
	return ClassValues, false
}
