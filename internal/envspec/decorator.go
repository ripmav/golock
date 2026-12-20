package envspec

import (
	"fmt"
	"strings"
)

// DecoratorKind distinguishes the three decorator syntax forms (§4.2).
type DecoratorKind uint8

const (
	// DecoratorBare is `@name` (equivalent to `@name=true`).
	DecoratorBare DecoratorKind = iota
	// DecoratorValue is `@name=value`.
	DecoratorValue
	// DecoratorCall is a bare call `@name(args)`.
	DecoratorCall
)

// Decorator is one parsed decorator line (`# @…`), WP E1S3.
//
// Only the decorator *syntax* is captured here; value semantics (what
// `@type=…` means), option objects, and full call/literal parsing are
// downstream (E1S6/E2).
type Decorator struct {
	// Name is the permissively scanned decorator name (without `@`).
	Name string
	// Kind is the syntax form.
	Kind DecoratorKind
	// Raw is the raw value (DecoratorValue) or the raw arguments
	// (DecoratorCall); empty for DecoratorBare. It is kept verbatim —
	// E1S3 does not validate its content (downstream).
	Raw string
	// Position points at the `@` of the decorator.
	Position Position
}

// ParseDecorator parses decorator comment content — the text after `#`,
// possibly with leading whitespace — into a Decorator (WP E1S3).
//
// The grammar is permissive: the name runs until `=`, `(`, whitespace or
// end; strict name validation is ValidateDecoratorName (downstream
// warnings, not parse errors). Leading whitespace is trimmed; the raw
// value/arguments are otherwise kept verbatim. An unterminated call `(`
// (no `)` at all) is a *ParseError positioned at the `(`.
func ParseDecorator(raw string) (*Decorator, error) {
	return parseDecoratorAt(raw, Position{Line: 1, Column: 1})
}

// parseDecoratorAt parses decorator content at a source position. pos
// points at raw[0], which may carry leading whitespace.
func parseDecoratorAt(raw string, pos Position) (*Decorator, error) {
	lead := len(raw) - len(strings.TrimLeft(raw, " \t"))
	raw = raw[lead:]
	pos.Column += lead
	pos.Offset += lead

	if raw == "" || raw[0] != '@' {
		return nil, &ParseError{
			Message: fmt.Sprintf("expected decorator '@...', found %q", firstWord(raw)),
			Line:    pos.Line,
			Column:  pos.Column,
			Offset:  pos.Offset,
		}
	}

	// Permissive name scan: run until `=`, `(`, whitespace or end.
	s := raw[1:]
	i := 0
	for i < len(s) && s[i] != '=' && s[i] != '(' && !isSpaceByte(s[i]) {
		i++
	}
	d := &Decorator{Name: s[:i], Position: pos}
	switch {
	case i < len(s) && s[i] == '=':
		// Value form: everything behind `=` is the raw value, verbatim
		// (possibly empty); full value parsing is E1S6.
		d.Kind = DecoratorValue
		d.Raw = s[i+1:]
	case i < len(s) && s[i] == '(':
		// Bare call: the arguments end at the last `)` of the content.
		// Quote- and nesting-aware literal validation is E1S6; E1S3 only
		// requires that a closing `)` exists somewhere.
		rest := s[i+1:]
		j := strings.LastIndexByte(rest, ')')
		if j < 0 {
			return nil, &ParseError{
				Message: "unbalanced '(': decorator call has no closing ')'",
				Line:    pos.Line,
				// pos.Column/Offset already point at the `@`; the `(`
				// sits 1+i bytes behind it (s = raw[1:], s[i] == '(').
				Column: pos.Column + 1 + i,
				Offset: pos.Offset + 1 + i,
			}
		}
		d.Kind = DecoratorCall
		d.Raw = rest[:j]
	default:
		// End of content, or the name terminated on whitespace: bare
		// form. Any content behind a whitespace-terminated name is
		// ignored (permissive grammar; strict checks are downstream).
		d.Kind = DecoratorBare
	}
	return d, nil
}

// ValidateDecoratorName reports whether name matches the strict
// decorator-name grammar `[a-zA-Z][a-zA-Z0-9_]*` (§4.2). The parser is
// permissive; this free function exists for downstream warning emission
// (E2), not for parse errors.
func ValidateDecoratorName(name string) bool {
	if name == "" || !isDecoratorNameStart(name[0]) {
		return false
	}
	for i := 1; i < len(name); i++ {
		if !isDecoratorNameChar(name[i]) {
			return false
		}
	}
	return true
}

func isDecoratorNameStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isDecoratorNameChar(c byte) bool {
	return isDecoratorNameStart(c) || (c >= '0' && c <= '9') || c == '_'
}
