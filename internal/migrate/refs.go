package migrate

import "strings"

// renameBuiltinRefs rewrites varlock builtin references to their
// golock equivalents (D9 naming): VARLOCK_*/_VARLOCK_*/__VARLOCK_*
// names become GOLOCK_*/_GOLOCK_*/__GOLOCK_*. Only reference positions
// are touched — after `$`/`${` and as the argument of a `ref(…)` call;
// single-quoted sections (never expanded, §4.8), `$(…)` command text
// (opaque to the engine) and `\$` escapes are copied verbatim. The
// scanner mirrors envspec.Expand's recognition rules; anything it
// cannot confidently classify is copied unchanged — a missed rename
// fails the verification pass loudly as an unknown reference.
func renameBuiltinRefs(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); {
		c := raw[i]
		switch {
		case c == '\\':
			b.WriteString(raw[i:min(i+2, len(raw))])
			i += 2
		case c == '\'':
			// Single-quoted section: literal content, no expansion.
			j := i + 1
			for j < len(raw) && raw[j] != '\'' {
				j++
			}
			if j >= len(raw) {
				b.WriteString(raw[i:])
				return b.String()
			}
			b.WriteString(raw[i : j+1])
			i = j + 1
		case c == '$' && i+1 < len(raw):
			switch n := raw[i+1]; {
			case n == '{':
				i = writeBracedRef(&b, raw, i)
			case n == '(':
				// Command substitution: the command text stays opaque.
				j := scanExecGroup(raw, i+1)
				b.WriteString(raw[i:j])
				i = j
			case isKeyStart(n):
				j := scanRefName(raw, i+1)
				b.WriteByte(c) // the `$` of the reference
				b.WriteString(renameBuiltinName(raw[i+1 : j]))
				i = j
			default:
				b.WriteByte(c)
				i++
			}
		case isKeyStart(c):
			j := scanRefName(raw, i)
			if raw[i:j] == "ref" && j < len(raw) && raw[j] == '(' {
				if end, ok := writeRefCall(&b, raw, i, j); ok {
					i = end
					continue
				}
			}
			b.WriteString(raw[i:j])
			i = j
		default:
			b.WriteByte(c)
			i++
		}
	}
	return b.String()
}

// writeBracedRef writes the `${NAME…}` reference starting at the `$`
// of raw[i] with the name renamed, including a `:-`/`-` default (a full
// expression per the expansion rules, so references inside it are
// renamed recursively); it returns the index just behind the group.
func writeBracedRef(b *strings.Builder, raw string, i int) int {
	brace := i + 1 // index of the `{`
	nameEnd := scanBraceName(raw, brace+1)
	b.WriteString(raw[i : brace+1]) // `$` + `{`
	b.WriteString(renameBuiltinName(raw[brace+1 : nameEnd]))
	pos := nameEnd
	opEnd := pos
	switch {
	case strings.HasPrefix(raw[pos:], ":-"):
		opEnd = pos + 2
	case strings.HasPrefix(raw[pos:], "-"):
		opEnd = pos + 1
	}
	b.WriteString(raw[pos:opEnd]) // the operator, if any
	close, ok := findBraceClose(raw, brace)
	if !ok {
		b.WriteString(raw[opEnd:])
		return len(raw)
	}
	b.WriteString(renameBuiltinRefs(raw[opEnd:close]))
	b.WriteByte('}')
	return close + 1
}

// writeRefCall rewrites a `ref(…)` call whose argument is a plain (or
// quoted) variable name: the name is renamed, quotes and spacing are
// preserved. ok is false when the argument has any other shape — the
// caller then copies the name and rescans the call content (`$`-form
// arguments are handled by the main scanner).
func writeRefCall(b *strings.Builder, raw string, nameIdx, parenIdx int) (end int, ok bool) {
	k := parenIdx + 1
	ws1 := k
	for ws1 < len(raw) && (raw[ws1] == ' ' || raw[ws1] == '\t') {
		ws1++
	}
	quote := byte(0)
	nameStart := ws1
	if ws1 < len(raw) && isQuoteByte(raw[ws1]) {
		quote = raw[ws1]
		nameStart = ws1 + 1
	}
	nameEnd := scanBraceName(raw, nameStart)
	if nameEnd == nameStart {
		return 0, false // no name
	}
	quoteEnd := nameEnd
	if quote != 0 {
		if quoteEnd < len(raw) && raw[quoteEnd] == quote {
			quoteEnd++
		} else {
			return 0, false // unterminated quote
		}
	}
	ws2 := quoteEnd
	for ws2 < len(raw) && (raw[ws2] == ' ' || raw[ws2] == '\t') {
		ws2++
	}
	if ws2 >= len(raw) || raw[ws2] != ')' {
		return 0, false
	}
	b.WriteString(raw[nameIdx:parenIdx]) // `ref`
	b.WriteByte('(')
	b.WriteString(raw[k:ws1]) // leading whitespace
	if quote != 0 {
		b.WriteByte(quote)
	}
	b.WriteString(renameBuiltinName(raw[nameStart:nameEnd]))
	if quote != 0 {
		b.WriteByte(quote)
	}
	b.WriteString(raw[quoteEnd:ws2]) // trailing whitespace
	b.WriteByte(')')
	return ws2 + 1, true
}

// findBraceClose returns the index of the `}` matching the `{` at
// raw[i], counting nested `${…}` and ignoring braces inside
// single-quoted sections — the mirror of the expansion scanner's rule.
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

// scanExecGroup returns the index just behind the `)` matching the `(`
// at raw[parenIdx], paren-balanced and quote/backslash aware; an
// unbalanced group or quote runs to the end of raw.
func scanExecGroup(raw string, parenIdx int) int {
	depth := 0
	for j := parenIdx; j < len(raw); j++ {
		c := raw[j]
		switch {
		case c == '\\':
			j++
		case isQuoteByte(c):
			q := c
			for j++; j < len(raw) && raw[j] != q; j++ {
				if raw[j] == '\\' && q != '\'' {
					j++ // escapes apply outside single quotes
				}
			}
			if j == len(raw) {
				return len(raw)
			}
		case c == '(':
			depth++
		case c == ')':
			depth--
			if depth == 0 {
				return j + 1
			}
		}
	}
	return len(raw)
}

// scanRefName returns the index behind the unbraced variable name
// starting at raw[i] (`[A-Za-z_][A-Za-z0-9_]*`, no dots — §4.8).
func scanRefName(raw string, i int) int {
	if i >= len(raw) || !isKeyStart(raw[i]) {
		return i
	}
	j := i + 1
	for j < len(raw) && isKeyChar(raw[j]) {
		j++
	}
	return j
}

// scanBraceName returns the index behind the braced variable name
// starting at raw[i] (dots allowed inside `${…}`, §4.8).
func scanBraceName(raw string, i int) int {
	if i >= len(raw) || !isKeyStart(raw[i]) {
		return i
	}
	j := i + 1
	for j < len(raw) && (isKeyChar(raw[j]) || raw[j] == '.') {
		j++
	}
	return j
}

// renameBuiltinName maps a varlock builtin namespace name onto its
// golock equivalent, preserving the leading underscores:
// VARLOCK_X/_VARLOCK_X/__VARLOCK_X become GOLOCK_X/_GOLOCK_X/
// __GOLOCK_X; names outside the builtin namespaces are unchanged.
func renameBuiltinName(name string) string {
	underscores := 0
	for underscores < len(name) && name[underscores] == '_' {
		underscores++
	}
	rest := name[underscores:]
	if !strings.HasPrefix(rest, "VARLOCK_") {
		return name
	}
	return strings.Repeat("_", underscores) + "GOLOCK_" + rest[len("VARLOCK_"):]
}

// isQuoteByte reports whether c opens a quoted section (`'`, `"`,
// backtick) — the scanner's quote-boundary rule.
func isQuoteByte(c byte) bool { return c == '\'' || c == '"' || c == '`' }
