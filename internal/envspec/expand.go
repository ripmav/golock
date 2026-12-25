package envspec

import (
	"fmt"
	"strings"
)

// ExprKind identifies the node type of an expression AST (WP E1S4).
type ExprKind int

const (
	// ExprLiteral is plain text (also the zero value: an empty literal).
	ExprLiteral ExprKind = iota
	// ExprRef is a variable reference; Text holds the variable name.
	ExprRef
	// ExprConcat joins Parts in order.
	ExprConcat
	// ExprFallback is `${NAME:-default}` / `${NAME-default}`; Ref holds
	// the referenced expression, Default the fallback expression.
	ExprFallback
	// ExprExec is a command substitution `$(cmd)`; Text holds the command.
	ExprExec
	// ExprCall is a function call `name(args)` (WP E1S6); Name holds the
	// function name, Args the argument expressions. Named arguments
	// (`key=value`) are single-entry ExprObject values inside Args — see
	// ParseValueExpr (literal.go).
	ExprCall
	// ExprObject is an object literal `{key=value, …}` (WP E1S6); Entries
	// holds the parsed key/value pairs.
	ExprObject
	// ExprArray is an array literal `[v1, v2, …]` (WP E1S6); Elements
	// holds the parsed element expressions.
	ExprArray
)

// ExprEntry is one key/value pair of an ExprObject (WP E1S6). Key is a
// plain identifier (`=`-syntax, not JSON `:`); Value is a full
// expression (parsed recursively).
type ExprEntry struct {
	Key   string
	Value Expr
}

// Expr is a parsed expansion expression (WP E1S4).
//
// Like Value (E1S2) it is a single tagged struct, not an interface
// hierarchy. The zero value is a usable ExprLiteral with empty Text;
// "no expansion at all" is expressed by the caller context (E2), not by
// a dedicated kind.
type Expr struct {
	Kind ExprKind // selects the active fields below
	// Text holds the literal text (ExprLiteral), the variable name
	// (ExprRef) or the command (ExprExec).
	Text string
	// Parts holds the sub-expressions of ExprConcat.
	Parts []Expr
	// Ref holds the referenced expression of ExprFallback.
	Ref *Expr
	// Default holds the fallback expression of ExprFallback (itself a
	// full expression). A pointer, not a value: Go forbids recursive
	// value fields (technical deviation from the WP sketch
	// `Default Expr`). Expand always sets it — an empty default
	// `${FOO:-}` yields a pointer to the zero-value literal; a
	// manually-built Fallback with nil Default means "empty default"
	// to the E2 resolver.
	Default *Expr
	// Name holds the function name of an ExprCall (WP E1S6).
	Name string
	// Args holds the argument expressions of an ExprCall; positional and
	// named arguments may be mixed, a named argument (`key=value`) is a
	// single-entry ExprObject (see literal.go) (WP E1S6).
	Args []Expr
	// Entries holds the key/value pairs of an ExprObject (WP E1S6).
	Entries []ExprEntry
	// Elements holds the element expressions of an ExprArray (WP E1S6).
	Elements []Expr
}

// Expand parses the expansion syntax of a raw value into an Expr AST
// (WP E1S4), single-pass (Abweichung 3: no multi-pass ordering model)
// and quote-aware. Input contract: Expand receives the raw value text
// (which may include quotes); quoting/unquoting is E1S2's job — a
// single-quoted section is kept verbatim with no expansion.
//
//   - `'…'` single-quoted sections are literal: no expansion, no escape
//     processing (§4.8); an unterminated section is an error.
//   - `$NAME` → ExprRef (NAME = `[A-Za-z_][A-Za-z0-9_]*`, no dots).
//   - `${NAME}` → ExprRef (dots allowed in NAME).
//   - `${NAME:-default}` / `${NAME-default}` → ExprFallback; the two
//     operators are NOT distinguished, the default runs to the matching
//     `}` (nested `${…}` counted) and is parsed as a full expression —
//     Abweichung 1: this fixes the varlock multi-pass defect instead of
//     replicating it.
//   - `$(cmd)` → ExprExec with the raw command text (balanced
//     parentheses plus quote/backslash awareness while scanning; the
//     Text itself is not rewritten). An unbalanced `$(cmd` is an error.
//   - `\$` → literal `$` in ALL contexts (Abweichung 2: varlock keeps
//     `\$` unquoted; golock normalizes to `$`, consistent with E1S2);
//     any other backslash escape is kept verbatim.
//   - A `$` that introduces no known construct is a literal `$`.
//
// Mixed forms collapse into ExprConcat; a lone expression is returned
// directly (minimal nesting); an empty raw string yields the zero value.
func Expand(raw string) (Expr, error) {
	var parts []Expr
	var lit strings.Builder
	flush := func() {
		if lit.Len() > 0 {
			parts = append(parts, Expr{Kind: ExprLiteral, Text: lit.String()})
			lit.Reset()
		}
	}
	for i := 0; i < len(raw); {
		c := raw[i]
		switch {
		case c == '\'':
			// Single-quoted section: literal content, no expansion, no
			// escape processing (§4.8: single-quoted strings never expand).
			j := i + 1
			for j < len(raw) && raw[j] != '\'' {
				j++
			}
			if j == len(raw) {
				return Expr{}, fmt.Errorf("envspec: unterminated single-quoted section in %q", raw)
			}
			lit.WriteString(raw[i+1 : j])
			i = j + 1
		case c == '\\':
			// Abweichung 2: `\$` → `$` in all contexts; other backslashes
			// are kept verbatim (same rule as E1S2's unescape).
			if i+1 < len(raw) && raw[i+1] == '$' {
				lit.WriteByte('$')
				i += 2
				continue
			}
			lit.WriteByte(c)
			i++
		case c == '$' && i+1 < len(raw):
			switch n := raw[i+1]; {
			case n == '{':
				flush()
				expr, next, err := parseBraced(raw, i+1)
				if err != nil {
					return Expr{}, err
				}
				parts = append(parts, expr)
				i = next
				continue
			case n == '(':
				flush()
				cmd, next, err := scanExec(raw, i+1)
				if err != nil {
					return Expr{}, err
				}
				parts = append(parts, Expr{Kind: ExprExec, Text: cmd})
				i = next
				continue
			case isNameStart(n):
				flush()
				j := i + 2
				for j < len(raw) && isNameChar(raw[j]) {
					j++
				}
				parts = append(parts, Expr{Kind: ExprRef, Text: raw[i+1 : j]})
				i = j
				continue
			}
			lit.WriteByte('$')
			i++
		default:
			lit.WriteByte(c)
			i++
		}
	}
	flush()
	return minimize(parts), nil
}

// minimize collapses a part list: a single part is returned directly,
// an empty list the zero-value literal. Literal merging is already
// guaranteed by the single accumulation buffer in Expand.
func minimize(parts []Expr) Expr {
	switch len(parts) {
	case 0:
		return Expr{}
	case 1:
		return parts[0]
	default:
		return Expr{Kind: ExprConcat, Parts: parts}
	}
}

// parseBraced parses a `${…}` group starting at raw[i] == '{' and returns
// its Expr plus the index just after the closing brace.
func parseBraced(raw string, i int) (Expr, int, error) {
	close, ok := findBraceClose(raw, i)
	if !ok {
		return Expr{}, 0, fmt.Errorf("envspec: unbalanced ${…} expression in %q", raw)
	}
	inner := raw[i+1 : close]
	ref, err := parseBracedName(inner)
	if err != nil {
		return Expr{}, 0, fmt.Errorf("envspec: %w in %q", err, raw)
	}
	return ref, close + 1, nil
}

// parseBracedName turns the inside of a `${…}` group into a Ref or
// Fallback. The name is `[A-Za-z_][A-Za-z0-9_.]*` (dots allowed); the
// `:-` and `-` operators are NOT distinguished (§4.8).
func parseBracedName(inner string) (Expr, error) {
	if inner == "" || !isNameStart(inner[0]) {
		return Expr{}, fmt.Errorf("invalid variable name")
	}
	k := 1
	for k < len(inner) && isBraceNameChar(inner[k]) {
		k++
	}
	name, rest := inner[:k], inner[k:]
	ref := Expr{Kind: ExprRef, Text: name}
	switch {
	case rest == "":
		return ref, nil
	case strings.HasPrefix(rest, ":-"):
		// fallthrough to default parsing below
	case strings.HasPrefix(rest, "-"):
		// fallthrough to default parsing below
	default:
		return Expr{}, fmt.Errorf("unexpected %q after variable name %q", rest, name)
	}
	opLen := 1 // `-`; `:-` takes two chars
	if strings.HasPrefix(rest, ":-") {
		opLen = 2
	}
	defText := rest[opLen:]
	// Abweichung 1: the default is parsed as a full expression, so
	// `${FOO:-$BAR}` yields Fallback{Ref(FOO), Ref(BAR)}.
	if defText == "" {
		// Empty default: pointer to the zero-value literal (default
		// exists but is empty — same as shell `${FOO:-}`).
		return Expr{Kind: ExprFallback, Ref: &ref, Default: &Expr{}}, nil
	}
	def, err := Expand(defText)
	if err != nil {
		return Expr{}, err
	}
	return Expr{Kind: ExprFallback, Ref: &ref, Default: &def}, nil
}

// findBraceClose returns the index of the `}` matching the `{` at raw[i],
// counting nested `${…}` and ignoring braces inside single-quoted
// sections. It reports false when there is no match.
func findBraceClose(raw string, i int) (int, bool) {
	depth := 0
	inQuote := false
	for j := i; j < len(raw); j++ {
		c := raw[j]
		switch {
		case inQuote:
			if c == '\'' {
				inQuote = false
			}
		case c == '\\':
			j++ // escaped byte cannot open/close anything
		case c == '\'':
			inQuote = true
		case c == '{':
			depth++
		case c == '}':
			depth--
			if depth == 0 {
				return j, true
			}
		}
	}
	return 0, false
}

// scanExec scans a `$(cmd)` group starting at raw[i] == '(' and returns
// the raw command text plus the index just after the closing `)`. It is
// paren-balanced and quote-aware (single, double and backtick quotes and
// `\X` escapes are skipped while scanning — except inside single quotes,
// where `\` is verbatim per shell semantics); the command Text itself
// stays raw. Unbalanced input is an error.
func scanExec(raw string, i int) (string, int, error) {
	depth := 0
	for j := i; j < len(raw); j++ {
		c := raw[j]
		switch {
		case c == '\\':
			j++ // escaped byte cannot open/close anything
		case isQuoteByte(c):
			q := c
			for j++; j < len(raw) && raw[j] != q; j++ {
				if raw[j] == '\\' && q != '\'' {
					j++ // escapes apply in double/backtick quotes only;
					// single quotes are verbatim (shell semantics)
				}
			}
			if j == len(raw) {
				return "", 0, fmt.Errorf("envspec: unterminated quote in command substitution in %q", raw)
			}
		case c == '(':
			depth++
		case c == ')':
			depth--
			if depth == 0 {
				return raw[i+1 : j], j + 1, nil
			}
		}
	}
	return "", 0, fmt.Errorf("envspec: unbalanced $(…) expression in %q", raw)
}

// isNameStart reports whether c can start an unbraced variable name
// (`[A-Za-z_]`; no dots — §4.8).
func isNameStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// isNameChar reports whether c can continue an unbraced variable name.
func isNameChar(c byte) bool {
	return isNameStart(c) || (c >= '0' && c <= '9')
}

// isBraceNameChar reports whether c can continue a `${…}` variable name
// (dots allowed, §4.8).
func isBraceNameChar(c byte) bool {
	return isNameChar(c) || c == '.'
}
