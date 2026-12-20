package envspec

import (
	"fmt"
	"strings"
)

// ParseError describes a syntax error with a source position.
//
// Positions are 1-based and mapped back onto the original input text,
// even when the input used CRLF line endings.
type ParseError struct {
	Message string
	Line    int
	Column  int
	Offset  int
}

func (e *ParseError) Error() string {
	return fmt.Sprintf("envspec: line %d, column %d: %s", e.Line, e.Column, e.Message)
}

// Parse parses an env-spec document from src.
//
// CRLF line endings are normalized before parsing; error positions are
// remapped onto the original src text. The parser never panics: malformed
// input yields a *ParseError.
func Parse(src string) (*File, error) {
	p := newParser(src)
	return p.parse()
}

// lineInfo tracks original offsets of each normalized line.
type lineInfo struct {
	text   string // line content without the line terminator
	line   int    // 1-based
	offset int    // byte offset of the line start in the original src
}

type parser struct {
	src   string
	lines []lineInfo
	pos   int // index into lines, current line being parsed
}

func newParser(src string) *parser {
	return &parser{src: src}
}

// errf builds a *ParseError for the given 0-based line index and 0-based
// column within the normalized line.
func (p *parser) errf(idx, col int, format string, args ...any) *ParseError {
	li := p.lines[idx]
	return &ParseError{
		Message: fmt.Sprintf(format, args...),
		Line:    li.line,
		Column:  col + 1,
		Offset:  li.offset + col,
	}
}

func (p *parser) parse() (*File, error) {
	p.splitLines()

	file := &File{}
	var pending []*Comment
	firstItemSeen := false

	// record appends a node and mirrors it into the header until the
	// first ConfigItem ends header collection.
	record := func(n Node) {
		file.Nodes = append(file.Nodes, n)
		if !firstItemSeen {
			file.Header = append(file.Header, n)
		}
	}

	flushPending := func() error {
		if len(pending) > 0 {
			block := &CommentBlock{Comments: pending, Position: pending[0].Position}
			record(block)
			// Decorator blocks standing alone in the header (not bound to
			// an item) become root decorators (WP E1S3).
			if !firstItemSeen {
				decos, err := parseDecoratorComments(pending)
				if err != nil {
					return err
				}
				file.RootDecorators = append(file.RootDecorators, decos...)
			}
			pending = nil
		}
		return nil
	}

	for p.pos < len(p.lines) {
		li := p.lines[p.pos]
		text := li.text
		trimmed := strings.TrimLeft(text, " \t")

		switch {
		case isBlank(text):
			if err := flushPending(); err != nil { // a blank line breaks comment binding
				return nil, err
			}
			record(&BlankLine{Position: p.position(p.pos, 0)})

		case strings.HasPrefix(trimmed, "#"):
			content := trimmed[1:]
			comment := p.classifyComment(p.pos, 0, content)
			if comment.kind == nodeDivider {
				if err := flushPending(); err != nil { // a divider breaks comment binding
					return nil, err
				}
				record(&Divider{Raw: comment.raw, Position: p.position(p.pos, 0)})
			} else {
				pending = append(pending, comment.comment)
			}

		default:
			item, err := p.parseItem(p.pos, len(text)-len(trimmed))
			if err != nil {
				return nil, err
			}
			if len(pending) > 0 {
				block := &CommentBlock{Comments: pending, Position: pending[0].Position}
				record(block)
				// The same comments are also bound to the item.
				item.PreComments = block.Comments
				// Decorator lines among the pre-comments become item
				// decorators (WP E1S3), in source order.
				decos, err := parseDecoratorComments(pending)
				if err != nil {
					return nil, err
				}
				item.Decorators = decos
				pending = nil
			}
			firstItemSeen = true
			record(item)
		}
		p.pos++
	}
	if err := flushPending(); err != nil {
		return nil, err
	}
	return file, nil
}

// parseDecoratorComments parses the CommentDecorator lines among comments
// into Decorator nodes, preserving source order; plain comments are
// skipped. Comment.Raw may carry leading whitespace (E1S1) —
// parseDecoratorAt trims it. Comment.Position points at the line start;
// Raw starts right behind the `#`, hence the +1 (for indented lines the
// indent is not recoverable from E1S1 data — documented deviation).
func parseDecoratorComments(comments []*Comment) ([]*Decorator, error) {
	var decos []*Decorator
	for _, c := range comments {
		if c.Kind != CommentDecorator {
			continue
		}
		d, err := parseDecoratorAt(c.Raw, Position{
			Line:   c.Position.Line,
			Column: c.Position.Column + 1,
			Offset: c.Position.Offset + 1,
		})
		if err != nil {
			return nil, err
		}
		decos = append(decos, d)
	}
	return decos, nil
}

type commentNodeKind int

const (
	nodeComment commentNodeKind = iota
	nodeDivider
)

type commentNode struct {
	kind    commentNodeKind
	raw     string
	comment *Comment
}

// classifyComment inspects a comment line's content (after `#`).
func (p *parser) classifyComment(lineIdx, col int, content string) commentNode {
	trimmed := strings.TrimLeft(content, " \t")
	switch {
	case strings.HasPrefix(trimmed, "---"), strings.HasPrefix(trimmed, "==="):
		return commentNode{kind: nodeDivider, raw: strings.TrimRight(content, " \t")}
	}
	c := &Comment{Position: p.position(lineIdx, col)}
	c.Kind = CommentPlain
	c.Raw = strings.TrimRight(content, " \t")
	if strings.HasPrefix(trimmed, "@") {
		c.Kind = CommentDecorator
	}
	if isCommentedItem(c.Raw) {
		c.CommentedItem = true
	}
	return commentNode{kind: nodeComment, raw: c.Raw, comment: c}
}

// parseItem parses one ConfigItem line. indent is the 0-based column of the
// indentation only; the `export ` prefix (if any) is added on top when the
// key start is computed.
func (p *parser) parseItem(lineIdx, indent int) (*ConfigItem, error) {
	li := p.lines[lineIdx]
	rest := li.text[indent:]
	col := indent
	rel := 0 // index into the current rest

	// Tolerate and discard an `export ` prefix.
	if strings.HasPrefix(rest, "export") && len(rest) > len("export") && isSpaceByte(rest[len("export")]) {
		rel = len("export ")
		for rel < len(rest) && isSpaceByte(rest[rel]) {
			rel++
		}
		col += rel
		rest = rest[rel:]
		rel = 0
	}

	keyStart := col
	key, next := scanKey(rest)
	if key == "" {
		return nil, p.errf(lineIdx, keyStart, "expected KEY=value, found %q", firstWord(rest))
	}
	col += len(key)
	rel += len(key)
	if next == "" || next[0] != '=' {
		return nil, p.errf(lineIdx, col, "expected '=' after key %q", key)
	}

	valueStart := rel + 1 // index into rest (after '=')
	// rest is a suffix of the line text starting at keyStart (the export
	// prefix was already folded into keyStart), so rest[i] sits at line
	// index and column keyStart+i.
	vraw := rest[valueStart:]
	lead := len(vraw) - len(strings.TrimLeft(vraw, " \t"))
	vtrim := vraw[lead:]

	var valueRaw, postComment string
	var postLine, postCol int // closing line of the post comment + 0-based column
	postHas := false
	switch {
	case strings.HasPrefix(vtrim, `"""`) || strings.HasPrefix(vtrim, "```"):
		// Triple-quote forms are multi-line (WP E1S2): the parser consumes
		// lines until the matching closing triple. Content stays raw — no
		// escape processing inside triple forms; line terminators are
		// normalized to LF like the rest of the document.
		tri := vtrim[:3]
		openIdx := keyStart + valueStart + lead // line index/col of the opener
		content, endLine, endRel, err := p.scanTriple(lineIdx, openIdx, tri)
		if err != nil {
			return nil, err
		}
		valueRaw = tri + content + tri
		// After the closing triple only whitespace or a `#` comment is
		// allowed (consistent with single-line items).
		after := p.lines[endLine].text[endRel:]
		afterVal, afterCom, afterCol := splitPostComment(after)
		if afterVal != "" {
			afterLead := len(after) - len(strings.TrimLeft(after, " \t"))
			return nil, p.errf(endLine, endRel+afterLead, "unexpected content after closing %s", tri)
		}
		postComment, postCol = afterCom, endRel+afterCol
		postLine = endLine
		postHas = postComment != ""
		p.pos = endLine // the main loop's p.pos++ advances past the closing line

	case opensMultiLineLiteral(vtrim):
		// Multi-line literals (WP E1S5): a `{`/`[`/call value whose opener
		// does not close on the opening line consumes following lines until
		// the bracket nest closes. `#` comments outside quotes are stripped
		// (to end of line); continuation lines join with LF. A value that
		// closes on the opening line keeps the single-line path unchanged
		// (raw capture, splitPostComment). An opener that never closes is a
		// *ParseError at the opener (like unterminated triple quotes).
		openIdx := keyStart + valueStart + lead // line index/col of the opener
		value, endLine, endRel, closedFirst, ok := p.scanLiteral(lineIdx, openIdx)
		switch {
		case !ok:
			// Document-killer guard (E1S5 bug-fix round): when a `#`
			// comment was stripped on the opening line but the literal
			// never closes, fall back to the unchanged pre-E1S5 single-
			// line path (raw capture + post-comment split) instead of
			// failing the whole document: `A=fn(a#b)`, `COLORS=[#fff,#000]`
			// and `A=fetch(https://x/p#anchor)` parse as single-line items
			// with a post comment, exactly as before E1S5.
			if _, com, _ := splitPostComment(vraw); com != "" {
				valueRaw, postComment, postCol = splitPostComment(vraw)
				postLine, postHas = lineIdx, postComment != ""
				postCol += keyStart + valueStart
			} else if endLine > lineIdx {
				return nil, p.errf(lineIdx, openIdx, "unterminated multi-line value")
			} else {
				// Never left the opening line (e.g. an unterminated quote
				// inside the literal): do not claim "multi-line".
				return nil, p.errf(lineIdx, openIdx, "unterminated value")
			}
		case closedFirst:
			// Single-line literal: unchanged behavior (regression-safe).
			valueRaw, postComment, postCol = splitPostComment(vraw)
			postLine, postHas = lineIdx, postComment != ""
			postCol += keyStart + valueStart
		default:
			valueRaw = value
			// After the closing bracket only whitespace or a `#` comment is
			// allowed (same rule as triple-quote closings).
			after := p.lines[endLine].text[endRel:]
			afterVal, afterCom, afterCol := splitPostComment(after)
			if afterVal != "" {
				afterLead := len(after) - len(strings.TrimLeft(after, " \t"))
				return nil, p.errf(endLine, endRel+afterLead, "unexpected content after closing bracket")
			}
			postComment, postCol = afterCom, endRel+afterCol
			postLine = endLine
			postHas = postComment != ""
			p.pos = endLine // the main loop's p.pos++ advances past the closing line
		}

	default:
		valueRaw, postComment, postCol = splitPostComment(vraw)
		postLine, postHas = lineIdx, postComment != ""
		postCol += keyStart + valueStart // make postCol an absolute column
		// Single-line quoted forms stay single-line (WP E1S2): an opening
		// quote that does not terminate before the line end is a parse
		// error positioned at the opener.
		if vtrim != "" && isQuoteByte(vtrim[0]) && !quotedTerminated(vtrim) {
			return nil, p.errf(lineIdx, keyStart+valueStart+lead, "unterminated quoted value")
		}
	}

	item := &ConfigItem{
		Key:      key,
		Value:    valueRaw,
		Position: p.position(lineIdx, keyStart),
	}
	if postHas {
		item.PostComment = &Comment{
			Kind:     CommentPlain,
			Raw:      strings.TrimRight(postComment[1:], " \t"),
			Position: p.position(postLine, postCol),
		}
	}
	return item, nil
}

// isQuoteByte reports whether c opens a quoted value (`'`, `"`, backtick).
func isQuoteByte(c byte) bool { return c == '\'' || c == '"' || c == '`' }

// opensMultiLineLiteral reports whether vtrim starts a `{`/`[`/call
// literal — the value forms that may span multiple lines (WP E1S5):
// `{`, `[`, or an identifier immediately followed by `(` (splitCallName
// semantics, no space before the `(`).
func opensMultiLineLiteral(vtrim string) bool {
	if vtrim == "" {
		return false
	}
	if vtrim[0] == '{' || vtrim[0] == '[' {
		return true
	}
	_, _, ok := splitCallName(vtrim)
	return ok
}

// scanLiteral scans the bracket/call literal that opens at line lineIdx,
// absolute column openIdx (the opener itself; for calls this is the start
// of the function name). It returns the raw value text from the opener
// through the matching closing bracket, with `#` comments outside quotes
// stripped (to end of line) and continuation lines joined with LF.
//
// Scanning rules mirror findBracketClose/splitTopLevel (literal.go): `{`,
// `[` and `(` nest together; `'`, `"` and backtick quotes are skipped
// whole (`\X` escapes the next byte); a quote left open at a line end
// continues on the next line. `#` outside quotes at nesting depth > 0
// starts a comment to end of line and is NOT part of the value.
//
// closedFirst reports that the literal closes on the opening line — the
// caller then applies the unchanged single-line path. ok is false when
// the opener never closes (unterminated); endLine/endRel locate the
// closing bracket (index just behind it on that line). When ok is false,
// endLine is the last document line scanned, so the caller can tell a
// line-local unclosed value from one that spanned lines.
func (p *parser) scanLiteral(lineIdx, openIdx int) (value string, endLine, endRel int, closedFirst, ok bool) {
	var b strings.Builder
	depth := 0
	var quote byte
	for li := lineIdx; li < len(p.lines); li++ {
		text := p.lines[li].text
		i := 0
		if li == lineIdx {
			i = openIdx
		}
		var frag strings.Builder
		comment := false
		for ; i < len(text); i++ {
			c := text[i]
			switch {
			case quote != 0:
				frag.WriteByte(c)
				if c == '\\' && i+1 < len(text) {
					i++
					frag.WriteByte(text[i])
				} else if c == quote {
					quote = 0
				}
			case c == '\\' && i+1 < len(text):
				// Escaped byte: literal content, cannot open/close/comment.
				frag.WriteByte(c)
				frag.WriteByte(text[i+1])
				i++
			case c == '#' && depth > 0:
				// `#` comment: skip to end of line (E1S5); not part of the
				// value. A lone `\` at line end falls through to default.
				comment = true
				i = len(text)
			case c == '\'' || c == '"' || c == '`':
				quote = c
				frag.WriteByte(c)
			case c == '{' || c == '[' || c == '(':
				depth++
				frag.WriteByte(c)
			case c == '}' || c == ']' || c == ')':
				depth--
				frag.WriteByte(c)
				if depth == 0 {
					return b.String() + frag.String(), li, i + 1, li == lineIdx, true
				}
			default:
				frag.WriteByte(c)
			}
		}
		fragStr := frag.String()
		if comment {
			// Whitespace between the content and the stripped comment is
			// comment separator, not value content.
			fragStr = strings.TrimRight(fragStr, " \t")
		}
		// The fragment did not close the literal: join the next line with
		// LF. (If the document ends here, the value is unterminated and
		// the accumulated text is discarded by the caller.)
		b.WriteString(fragStr)
		b.WriteByte('\n')
	}
	// Unterminated: report the last document line scanned so the caller
	// can distinguish line-local from multi-line unterminated values.
	return "", len(p.lines) - 1, 0, false, false // unterminated
}

// quotedTerminated reports whether s (which starts with an opening quote)
// has its matching closing quote on the same line. `\<char>` escapes the
// next byte in all quote styles (§4.3).
func quotedTerminated(s string) bool {
	q := s[0]
	for i := 1; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == q {
			return true
		}
	}
	return false
}

// scanTriple scans the triple-quoted value that opens at line index
// openIdx (3-byte opener tri) for its matching closing triple, which may
// sit on a later line. It returns the raw content (lines joined with LF),
// the index of the line holding the closing triple and the index just
// behind it. An unterminated value is a *ParseError at the opener.
func (p *parser) scanTriple(lineIdx, openIdx int, tri string) (content string, endLine, endRel int, err *ParseError) {
	first := p.lines[lineIdx].text[openIdx+len(tri):]
	if i := strings.Index(first, tri); i >= 0 {
		// Closing triple on the opening line; endRel sits behind it.
		return first[:i], lineIdx, openIdx + 2*len(tri) + i, nil
	}
	var b strings.Builder
	b.WriteString(first)
	for li := lineIdx + 1; li < len(p.lines); li++ {
		text := p.lines[li].text
		if i := strings.Index(text, tri); i >= 0 {
			b.WriteString("\n")
			b.WriteString(text[:i])
			return b.String(), li, i + len(tri), nil
		}
		b.WriteString("\n")
		b.WriteString(text)
	}
	return "", 0, 0, p.errf(lineIdx, openIdx, "unterminated triple-quoted value")
}

func isSpaceByte(c byte) bool { return c == ' ' || c == '\t' }

// firstWord returns up to 12 bytes of s for error messages.
func firstWord(s string) string {
	trimmed := strings.TrimLeft(s, " \t")
	if i := strings.IndexAny(trimmed, " \t"); i >= 0 {
		trimmed = trimmed[:i]
	}
	if len(trimmed) > 12 {
		trimmed = trimmed[:12]
	}
	return trimmed
}

// scanKey reads a strict key ([A-Za-z_][A-Za-z0-9_]*) and returns the key
// and the remainder after it.
func scanKey(s string) (key, rest string) {
	if s == "" || !isKeyStart(s[0]) {
		return "", s
	}
	i := 1
	for i < len(s) && isKeyChar(s[i]) {
		i++
	}
	return s[:i], s[i:]
}

func isKeyStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isKeyChar(c byte) bool { return isKeyStart(c) || (c >= '0' && c <= '9') }

// splitPostComment splits a raw value from a trailing `# comment`. The `#`
// only counts when outside quoted regions; the returned value has no
// trailing whitespace. postCol is the 0-based column of the `#` within the
// scanned text. A `\X` outside quotes escapes the next byte (spec §5:
// `\#` does not start a comment, the backslash stays in the value),
// mirroring scanLiteral — comment detection is line-break independent.
func splitPostComment(s string) (value, comment string, commentCol int) {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			// `\<char>` escape in all three quote styles (spec §4.3:
			// `\<quote>` → quote, all styles); the scanner only needs
			// quote-region boundaries for post-comment detection.
			if c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
		case c == '\\' && i+1 < len(s):
			// Escaped byte outside quotes: cannot open a quote region or
			// a comment (spec §5 `\#`); the backslash stays in the value.
			i++
		case c == '\'' || c == '"' || c == '`':
			quote = c
		case c == '#':
			return strings.TrimRight(s[:i], " \t"), s[i:], i
		}
	}
	return strings.TrimRight(s, " \t"), "", -1
}

// isCommentedItem reports whether raw matches the commented-out-item
// pattern: a strict key followed by optional whitespace and `=`.
func isCommentedItem(raw string) bool {
	key, rest := scanKey(strings.TrimLeft(raw, " \t"))
	if key == "" {
		return false
	}
	rest = strings.TrimLeft(rest, " \t")
	return strings.HasPrefix(rest, "=")
}

func (p *parser) position(lineIdx, col int) Position {
	li := p.lines[lineIdx]
	return Position{Line: li.line, Column: col + 1, Offset: li.offset + col}
}

// splitLines normalizes CRLF to LF and records line boundaries so that
// positions can be remapped onto the original text.
func (p *parser) splitLines() {
	src := p.src
	start := 0
	line := 1
	for i := 0; i < len(src); {
		c := src[i]
		if c == '\n' {
			end := i
			text := src[start:end]
			p.lines = append(p.lines, lineInfo{text: text, line: line, offset: start})
			i++
			line++
			start = i
			continue
		}
		if c == '\r' && i+1 < len(src) && src[i+1] == '\n' {
			text := src[start:i]
			p.lines = append(p.lines, lineInfo{text: text, line: line, offset: start})
			i += 2
			line++
			start = i
			continue
		}
		i++
	}
	if start < len(src) {
		p.lines = append(p.lines, lineInfo{text: src[start:], line: line, offset: start})
	}
}

// isBlank reports whether a line is empty or whitespace-only.
func isBlank(text string) bool {
	return strings.TrimSpace(text) == ""
}
