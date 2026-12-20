package envspec

import (
	"errors"
	"fmt"
	"strings"
)

// ParseValueExpr parses a raw value into an Expr AST, extending E1S4's
// Expand with the value forms of §4.3/§4.5 that go beyond simple values
// (WP E1S6). It parses only — resolution/execution lives in E2.
//
// Dispatch (after trimming leading/trailing whitespace, §4.3):
//
//   - `{key=value, …}` → ExprObject. Keys are identifiers and the
//     separator is `=` (not JSON `:`); a trailing comma is allowed;
//     entries nest (values are parsed recursively).
//   - `[…]` → ExprArray. Elements nest; a trailing comma is allowed.
//   - `name(…)` → ExprCall with positional and named (`key=value`)
//     arguments, mixed and nestable. Named arguments are represented as
//     single-entry ExprObject values inside Args (the WP-prescribed
//     field list gives ExprCall only Name + []Expr; ExprEntry is the
//     only key/value pair type). Known limitation for E2: a
//     single-entry positional object argument `fn({a=1})` is therefore
//     indistinguishable from the named argument `fn(a=1)` — multi-entry
//     positional objects are unambiguous (more than one entry).
//   - everything else (leaf) is delegated to Expand (E1S4): `$VAR` →
//     Ref, `$(cmd)` → Exec, plain text → Literal, single-quoted →
//     verbatim Literal. Quote handling stays E1S2's job (input
//     contract per Expand).
//
// Fallback rules (§4.3):
//
//   - An unparseable value starting with `{` or `[` falls back to a
//     verbatim Literal string — never an error. The fallback text is
//     NOT expanded: a fallback must never fail, and Expand itself can
//     fail on unterminated quotes/parens inside such values.
//   - A value that looks like a call (identifier immediately followed
//     by `(`) but does not parse — e.g. `fn(foo bar)`, whose argument
//     contains an unquoted space (§4.3) — is an error, never a string.
//   - Other Expand syntax errors in leaf positions (e.g. an
//     unterminated single-quoted section) propagate as errors, per
//     Expand's E1S4 contract.
//
// Multi-line literals (WP E1S5): object/array/call values may span
// multiple lines with `#` comments inside. The line-joining and
// comment-stripping happen in the document parser (parser.go
// scanLiteral); by the time a raw value reaches ParseValueExpr it is a
// single string with LF-joined continuation lines and no comments, which
// this parser handles directly (bracket scanning and part trimming are
// newline-agnostic). Single-line literals/calls parse exactly as before.
func ParseValueExpr(raw string) (Expr, error) {
	s := strings.TrimSpace(raw)
	switch {
	case s == "":
		return Expr{}, nil
	case s[0] == '{':
		obj, err := parseObject(s)
		if err != nil {
			if _, ok := errors.AsType[callSyntaxError](err); ok {
				return Expr{}, err // call-like inside: error, not string (§4.3)
			}
			return Expr{Kind: ExprLiteral, Text: s}, nil // string fallback
		}
		return obj, nil
	case s[0] == '[':
		arr, err := parseArray(s)
		if err != nil {
			if _, ok := errors.AsType[callSyntaxError](err); ok {
				return Expr{}, err
			}
			return Expr{Kind: ExprLiteral, Text: s}, nil
		}
		return arr, nil
	}
	if name, parenIdx, ok := splitCallName(s); ok {
		return parseCall(s, name, parenIdx)
	}
	return Expand(s) // leaf: E1S4 delegation
}

// callSyntaxError marks a value that looks like a function call but
// cannot be parsed as one. Per §4.3 such a value is an error, never a
// fallback string (unlike unparseable `{`/`[` values, which fall back).
type callSyntaxError struct{ msg string }

func (e callSyntaxError) Error() string { return e.msg }

// parseObject parses an object literal `{…}`; s must start with `{`
// (and be trimmed). Structural problems (unbalanced braces, trailing
// content, bad entries) are plain errors — ParseValueExpr turns them
// into the §4.3 string fallback. Errors from entry values are wrapped
// with %w so a nested callSyntaxError stays recognizable.
func parseObject(s string) (Expr, error) {
	close, ok := findBracketClose(s, 0)
	if !ok || s[close] != '}' || close != len(s)-1 {
		return Expr{}, fmt.Errorf("envspec: unparseable object literal %q", s)
	}
	inner := s[1:close]
	if strings.TrimSpace(inner) == "" {
		return Expr{Kind: ExprObject}, nil // `{}` — no entries
	}
	parts := splitTopLevel(inner)
	if parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1] // trailing comma allowed
	}
	var entries []ExprEntry
	for _, part := range parts {
		if part == "" {
			return Expr{}, fmt.Errorf("envspec: empty entry in object literal %q", s)
		}
		key, valText, err := parseObjectEntry(part, s)
		if err != nil {
			return Expr{}, err
		}
		val, err := ParseValueExpr(valText) // recursive; entries nest
		if err != nil {
			return Expr{}, fmt.Errorf("envspec: object entry %q in %q: %w", key, s, err)
		}
		entries = append(entries, ExprEntry{Key: key, Value: val})
	}
	return Expr{Kind: ExprObject, Entries: entries}, nil
}

// parseObjectEntry splits one object entry `key=value` (whitespace
// around `=` is tolerated) into key and value text. The key must be a
// full identifier (§4.3: Keys = Identifier, `=` not `:`).
func parseObjectEntry(part, whole string) (key, valText string, err error) {
	i := 0
	for i < len(part) && isNameChar(part[i]) && (i > 0 || isNameStart(part[0])) {
		i++
	}
	if i == 0 {
		return "", "", fmt.Errorf("envspec: object entry %q in %q: key must be an identifier", part, whole)
	}
	key = part[:i]
	rest := strings.TrimSpace(part[i:])
	if rest == "" || rest[0] != '=' {
		return "", "", fmt.Errorf("envspec: object entry %q in %q: missing %q after key %q", part, whole, "=", key)
	}
	return key, strings.TrimSpace(rest[1:]), nil
}

// parseArray parses an array literal `[…]`; s must start with `[` (and
// be trimmed). Structural problems are plain errors → §4.3 string
// fallback; nested call errors propagate (wrapped with %w).
func parseArray(s string) (Expr, error) {
	close, ok := findBracketClose(s, 0)
	if !ok || s[close] != ']' || close != len(s)-1 {
		return Expr{}, fmt.Errorf("envspec: unparseable array literal %q", s)
	}
	inner := s[1:close]
	if strings.TrimSpace(inner) == "" {
		return Expr{Kind: ExprArray}, nil // `[]` — no elements
	}
	parts := splitTopLevel(inner)
	if parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1] // trailing comma allowed
	}
	var elements []Expr
	for _, part := range parts {
		if part == "" {
			return Expr{}, fmt.Errorf("envspec: empty element in array literal %q", s)
		}
		elem, err := ParseValueExpr(part) // recursive; elements nest
		if err != nil {
			return Expr{}, fmt.Errorf("envspec: array element %q in %q: %w", part, s, err)
		}
		elements = append(elements, elem)
	}
	return Expr{Kind: ExprArray, Elements: elements}, nil
}

// splitCallName reports whether s starts with a call `name(` (identifier
// immediately followed by `(`, no space) and returns the name plus the
// index of that `(`.
func splitCallName(s string) (name string, parenIdx int, ok bool) {
	if s == "" || !isNameStart(s[0]) {
		return "", 0, false
	}
	i := 1
	for i < len(s) && isNameChar(s[i]) {
		i++
	}
	if i < len(s) && s[i] == '(' {
		return s[:i], i, true
	}
	return "", 0, false
}

// parseCall parses a call `name(…)`; s is the trimmed whole value, name
// the function name and parenIdx the index of its `(`. Every failure is
// a callSyntaxError: the value looked like a call, so per §4.3 it is an
// error, never a fallback string.
func parseCall(s, name string, parenIdx int) (Expr, error) {
	callErr := func(reason string) error {
		return callSyntaxError{msg: fmt.Sprintf("envspec: %s in call %q", reason, s)}
	}
	close, ok := findBracketClose(s, parenIdx)
	if !ok || s[close] != ')' || close != len(s)-1 {
		return Expr{}, callErr("unparseable")
	}
	inner := s[parenIdx+1 : close]
	if strings.TrimSpace(inner) == "" {
		return Expr{Kind: ExprCall, Name: name}, nil // `fn()` — no args
	}
	parts := splitTopLevel(inner)
	if parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1] // trailing comma allowed
	}
	var args []Expr
	for _, part := range parts {
		if part == "" {
			return Expr{}, callErr("empty argument")
		}
		// §4.3: unquoted function arguments may not contain spaces,
		// commas, `)` or newlines — arguments with spaces must be
		// quoted. Spaces inside nested brackets/quotes are fine
		// (self-delimiting sub-expressions).
		if hasUnquotedSpace(part) {
			return Expr{}, callErr(fmt.Sprintf("argument %q contains unquoted whitespace", part))
		}
		if key, valText, named := splitNamedArg(part); named {
			val, err := ParseValueExpr(valText) // recursive; args nest
			if err != nil {
				return Expr{}, fmt.Errorf("envspec: named argument %q in call %q: %w", key, s, err)
			}
			// Named arguments are single-entry ExprObjects (see
			// ParseValueExpr doc for the representation rationale).
			args = append(args, Expr{Kind: ExprObject, Entries: []ExprEntry{{Key: key, Value: val}}})
			continue
		}
		arg, err := ParseValueExpr(part) // recursive; args nest
		if err != nil {
			return Expr{}, fmt.Errorf("envspec: argument %q in call %q: %w", part, s, err)
		}
		args = append(args, arg)
	}
	return Expr{Kind: ExprCall, Name: name, Args: args}, nil
}

// splitNamedArg reports whether part is a named call argument
// `key=value` (key = full identifier) and returns key and value text.
func splitNamedArg(part string) (key, valText string, named bool) {
	i := 0
	for i < len(part) && isNameChar(part[i]) && (i > 0 || isNameStart(part[0])) {
		i++
	}
	if i == 0 || i >= len(part) || part[i] != '=' {
		return "", "", false
	}
	return part[:i], part[i+1:], true
}

// findBracketClose returns the index at which the bracket nesting that
// was opened at s[open] closes again, counting `{`, `[` and `(` together
// and skipping quoted sections (`'`, `"` and backtick until the matching
// quote byte; `\X` escapes the next byte outside quotes — same scanning
// style as scanExec). The caller verifies that the closing byte is the
// one it expects. It reports false when there is no match (unbalanced)
// or a quote is unterminated.
func findBracketClose(s string, open int) (int, bool) {
	depth := 0
	for i := open; i < len(s); i++ {
		switch c := s[i]; c {
		case '\\':
			i++ // escaped byte cannot open/close anything
		case '\'', '"', '`':
			// Quoted sections are skipped whole; the scan stops at
			// the first matching quote byte (no escape processing
			// inside — single quotes are verbatim per Expand, and
			// the scanner only needs bracket/quote boundaries).
			for i++; i < len(s) && s[i] != c; i++ {
			}
			if i == len(s) {
				return 0, false // unterminated quoted section
			}
		case '{', '[', '(':
			depth++
		case '}', ']', ')':
			depth--
			if depth == 0 {
				return i, true
			}
		}
	}
	return 0, false
}

// splitTopLevel splits s at commas that are at bracket nesting depth 0
// and outside quoted sections (same scanning rules as
// findBracketClose) and trims every part. The number of parts is the
// number of commas plus one; an all-empty s yields one empty part.
func splitTopLevel(s string) []string {
	var parts []string
	depth := 0
	start := 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\':
			i++
		case c == '\'':
			for i++; i < len(s) && s[i] != '\''; i++ {
			}
		case c == '"' || c == '`':
			for i++; i < len(s) && s[i] != c; i++ {
			}
		case c == '{' || c == '[' || c == '(':
			depth++
		case c == '}' || c == ']' || c == ')':
			depth--
		case c == ',' && depth == 0:
			parts = append(parts, strings.TrimSpace(s[start:i]))
			start = i + 1
		}
	}
	return append(parts, strings.TrimSpace(s[start:]))
}

// hasUnquotedSpace reports whether s contains a space, tab, carriage
// return or newline at bracket nesting depth 0 and outside quoted
// sections (§4.3: unquoted function arguments must not contain these).
func hasUnquotedSpace(s string) bool {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\':
			i++
		case c == '\'':
			for i++; i < len(s) && s[i] != '\''; i++ {
			}
		case c == '"' || c == '`':
			for i++; i < len(s) && s[i] != c; i++ {
			}
		case c == '{' || c == '[' || c == '(':
			depth++
		case c == '}' || c == ']' || c == ')':
			depth--
		case depth == 0 && (c == ' ' || c == '\t' || c == '\n' || c == '\r'):
			return true
		}
	}
	return false
}
