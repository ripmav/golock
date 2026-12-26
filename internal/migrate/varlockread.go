package migrate

import (
	"errors"
	"fmt"
	"strings"

	"github.com/ripmav/golock/internal/envspec"
)

// parseVarlock parses src with the varlock file grammar (functional
// analysis §4.1) into the envspec AST — the dedicated fallback reader
// for input the golock grammar genuinely cannot express (permissive
// keys with `.`/`-`, multi-line single/double/backtick quoted values).
// It exists inside internal/migrate only (WP E13S1 design note) and
// never loosens internal/envspec; permissive keys are rejected by the
// convert pass because the golock output grammar is strict.
//
// Two deliberate deviations, both permissive supersets (a file using
// them is invalid varlock input anyway): indented comment lines are
// accepted (varlock rejects them), and CRLF is normalized like the
// golock parser.
func parseVarlock(src string) (*envspec.File, *envspec.ParseError) {
	p := newVarlockParser(src)
	return p.parse()
}

type vlLine struct {
	text   string // line content without the line terminator
	line   int    // 1-based
	offset int    // byte offset of the line start in the original src
}

type varlockParser struct {
	src   string
	lines []vlLine
	pos   int // index into lines, current line being parsed
}

func newVarlockParser(src string) *varlockParser {
	p := &varlockParser{src: src}
	p.splitLines()
	return p
}

func (p *varlockParser) errf(idx, col int, format string, args ...any) *envspec.ParseError {
	li := p.lines[idx]
	return &envspec.ParseError{
		Message: fmt.Sprintf(format, args...),
		Line:    li.line,
		Column:  col + 1,
		Offset:  li.offset + col,
	}
}

func (p *varlockParser) position(lineIdx, col int) envspec.Position {
	li := p.lines[lineIdx]
	return envspec.Position{Line: li.line, Column: col + 1, Offset: li.offset + col}
}

func (p *varlockParser) parse() (*envspec.File, *envspec.ParseError) {
	file := &envspec.File{}
	var pending []*envspec.Comment
	firstItemSeen := false

	record := func(n envspec.Node) {
		file.Nodes = append(file.Nodes, n)
		if !firstItemSeen {
			file.Header = append(file.Header, n)
		}
	}
	// flushPending mirrors the golock parser: a comment run becomes a
	// CommentBlock; while the header is open its decorator lines become
	// root decorators, otherwise they bind to the next item.
	flushPending := func() *envspec.ParseError {
		if len(pending) == 0 {
			return nil
		}
		block := &envspec.CommentBlock{Comments: pending, Position: pending[0].Position}
		record(block)
		if !firstItemSeen {
			decos, err := p.parseDecoratorComments(pending)
			if err != nil {
				return err
			}
			file.RootDecorators = append(file.RootDecorators, decos...)
		}
		pending = nil
		return nil
	}

	for p.pos < len(p.lines) {
		text := p.lines[p.pos].text
		trimmed := strings.TrimLeft(text, " \t")
		switch {
		case isBlankLine(text):
			if err := flushPending(); err != nil { // a blank line breaks comment binding
				return nil, err
			}
			record(&envspec.BlankLine{Position: p.position(p.pos, 0)})

		case strings.HasPrefix(trimmed, "#"):
			node := p.classifyComment(p.pos, trimmed[1:])
			if node.divider {
				if err := flushPending(); err != nil { // a divider breaks comment binding
					return nil, err
				}
				record(&envspec.Divider{Raw: node.raw, Position: p.position(p.pos, 0)})
			} else {
				pending = append(pending, node.comment)
			}

		default:
			item, err := p.parseItem(p.pos, len(text)-len(trimmed))
			if err != nil {
				return nil, err
			}
			if len(pending) > 0 {
				block := &envspec.CommentBlock{Comments: pending, Position: pending[0].Position}
				record(block)
				item.PreComments = block.Comments
				decos, err := p.parseDecoratorComments(pending)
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

type vlCommentNode struct {
	divider bool
	raw     string // divider raw (content behind the `#`, right-trimmed)
	comment *envspec.Comment
}

// classifyComment inspects a comment line's content (after `#`),
// mirroring the golock parser's classification.
func (p *varlockParser) classifyComment(lineIdx int, content string) vlCommentNode {
	trimmed := strings.TrimLeft(content, " \t")
	if strings.HasPrefix(trimmed, "---") || strings.HasPrefix(trimmed, "===") {
		return vlCommentNode{divider: true, raw: strings.TrimRight(content, " \t")}
	}
	c := &envspec.Comment{Position: p.position(lineIdx, 0)}
	c.Kind = envspec.CommentPlain
	c.Raw = strings.TrimRight(content, " \t")
	if strings.HasPrefix(trimmed, "@") {
		c.Kind = envspec.CommentDecorator
	}
	if isVLCommentedItem(c.Raw) {
		c.CommentedItem = true
	}
	return vlCommentNode{comment: c}
}

// parseDecoratorComments parses the CommentDecorator lines among
// comments into Decorator nodes (the exported envspec decorator
// grammar), in source order; plain comments are skipped.
func (p *varlockParser) parseDecoratorComments(comments []*envspec.Comment) ([]*envspec.Decorator, *envspec.ParseError) {
	var decos []*envspec.Decorator
	for _, c := range comments {
		if c.Kind != envspec.CommentDecorator {
			continue
		}
		d, err := envspec.ParseDecorator(c.Raw)
		if err != nil {
			// ParseDecorator positions its errors relative to the input
			// snippet; remap onto the source line — the line is what the
			// file:line report needs, the column stays approximate.
			pe, ok := errors.AsType[*envspec.ParseError](err)
			if !ok {
				pe = &envspec.ParseError{Message: err.Error()}
			}
			pe.Line = c.Position.Line
			pe.Column = c.Position.Column + 1
			pe.Offset = c.Position.Offset + 1
			return nil, pe
		}
		d.Position.Line = c.Position.Line
		d.Position.Column = c.Position.Column + 1
		d.Position.Offset = c.Position.Offset + 1
		decos = append(decos, d)
	}
	return decos, nil
}

// parseItem parses one ConfigItem line; indent is the 0-based
// indentation column, the `export ` prefix is added on top of it. The
// value forms mirror the golock parser (triple quotes, bracket/call
// literals, post comments) plus the multi-line quoted values the golock
// grammar rejects.
func (p *varlockParser) parseItem(lineIdx, indent int) (*envspec.ConfigItem, *envspec.ParseError) {
	li := p.lines[lineIdx]
	rest := li.text[indent:]
	col := indent
	rel := 0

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
	key, next := scanVLKey(rest)
	if key == "" {
		return nil, p.errf(lineIdx, keyStart, "expected KEY=value, found %q", firstWordVL(rest))
	}
	col += len(key)
	rel += len(key)
	if next == "" || next[0] != '=' {
		return nil, p.errf(lineIdx, col, "expected '=' after key %q", key)
	}

	valueStart := rel + 1 // index into rest (after '=')
	vraw := rest[valueStart:]
	lead := len(vraw) - len(strings.TrimLeft(vraw, " \t"))
	vtrim := vraw[lead:]

	var valueRaw, postComment string
	var postLine, postCol int // closing line of the post comment + 0-based column
	postHas := false
	switch {
	case strings.HasPrefix(vtrim, `"""`) || strings.HasPrefix(vtrim, "```"):
		tri := vtrim[:3]
		openIdx := keyStart + valueStart + lead
		content, endLine, endRel, err := p.scanTriple(lineIdx, openIdx, tri)
		if err != nil {
			return nil, err
		}
		valueRaw = tri + content + tri
		after := p.lines[endLine].text[endRel:]
		afterVal, afterCom, afterCol := vlSplitPostComment(after)
		if afterVal != "" {
			afterLead := len(after) - len(strings.TrimLeft(after, " \t"))
			return nil, p.errf(endLine, endRel+afterLead, "unexpected content after closing %s", tri)
		}
		postComment, postCol = afterCom, endRel+afterCol
		postLine = endLine
		postHas = postComment != ""
		p.pos = endLine // the main loop's p.pos++ advances past the closing line

	case opensVLLiteral(vtrim):
		openIdx := keyStart + valueStart + lead
		value, endLine, endRel, closedFirst, ok := p.scanLiteral(lineIdx, openIdx)
		switch {
		case !ok:
			// Document-killer guard (mirror of the golock parser): a
			// stripped `#` comment on the opening line but an unclosed
			// literal falls back to the single-line path.
			if _, com, _ := vlSplitPostComment(vraw); com != "" {
				valueRaw, postComment, postCol = vlSplitPostComment(vraw)
				postLine, postHas = lineIdx, postComment != ""
				postCol += keyStart + valueStart
			} else if endLine > lineIdx {
				return nil, p.errf(lineIdx, openIdx, "unterminated multi-line value")
			} else {
				return nil, p.errf(lineIdx, openIdx, "unterminated value")
			}
		case closedFirst:
			valueRaw, postComment, postCol = vlSplitPostComment(vraw)
			postLine, postHas = lineIdx, postComment != ""
			postCol += keyStart + valueStart
		default:
			valueRaw = value
			after := p.lines[endLine].text[endRel:]
			afterVal, afterCom, afterCol := vlSplitPostComment(after)
			if afterVal != "" {
				afterLead := len(after) - len(strings.TrimLeft(after, " \t"))
				return nil, p.errf(endLine, endRel+afterLead, "unexpected content after closing bracket")
			}
			postComment, postCol = afterCom, endRel+afterCol
			postLine = endLine
			postHas = postComment != ""
			p.pos = endLine
		}

	case vtrim != "" && isQuoteByte(vtrim[0]) && !vlQuotedTerminated(vtrim):
		// Multi-line quoted value: the closing quote sits on a later
		// line (§4.3 allows multi-line single/double/backtick quoted
		// values; the golock grammar does not — the convert pass
		// rewrites them or fails loudly).
		openIdx := keyStart + valueStart + lead
		quoted, endLine, endRel, err := p.scanVLQuoted(lineIdx, openIdx)
		if err != nil {
			return nil, err
		}
		valueRaw = quoted
		after := p.lines[endLine].text[endRel:]
		afterVal, afterCom, afterCol := vlSplitPostComment(after)
		if afterVal != "" {
			afterLead := len(after) - len(strings.TrimLeft(after, " \t"))
			return nil, p.errf(endLine, endRel+afterLead, "unexpected content after closing quote")
		}
		postComment, postCol = afterCom, endRel+afterCol
		postLine = endLine
		postHas = postComment != ""
		p.pos = endLine

	default:
		valueRaw, postComment, postCol = vlSplitPostComment(vraw)
		postLine, postHas = lineIdx, postComment != ""
		postCol += keyStart + valueStart
	}

	item := &envspec.ConfigItem{
		Key:      key,
		Value:    valueRaw,
		Position: p.position(lineIdx, keyStart),
	}
	if postHas {
		item.PostComment = &envspec.Comment{
			Kind:     envspec.CommentPlain,
			Raw:      strings.TrimRight(postComment[1:], " \t"),
			Position: p.position(postLine, postCol),
		}
	}
	return item, nil
}

// scanTriple scans the triple-quoted value opening at line openIdx
// (3-byte opener tri) for its closing triple, which may sit on a later
// line; it returns the raw content (lines joined with LF) plus the
// closing line and the index just behind the triple.
func (p *varlockParser) scanTriple(lineIdx, openIdx int, tri string) (content string, endLine, endRel int, err *envspec.ParseError) {
	first := p.lines[lineIdx].text[openIdx+len(tri):]
	if i := strings.Index(first, tri); i >= 0 {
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

// scanLiteral scans the bracket/call literal that opens at line
// lineIdx, absolute column openIdx, returning the raw value text
// through the matching closing bracket with `#` comments outside quotes
// stripped and continuation lines joined with LF (mirror of the golock
// parser's literal scanner). closedFirst reports that the literal
// closes on the opening line; ok is false when the opener never closes.
func (p *varlockParser) scanLiteral(lineIdx, openIdx int) (value string, endLine, endRel int, closedFirst, ok bool) {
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
				frag.WriteByte(c)
				frag.WriteByte(text[i+1])
				i++
			case c == '#' && depth > 0:
				comment = true
				i = len(text)
			case isQuoteByte(c):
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
			// Whitespace between the content and the stripped comment
			// is comment separator, not value content.
			fragStr = strings.TrimRight(fragStr, " \t")
		}
		b.WriteString(fragStr)
		b.WriteByte('\n')
	}
	return "", len(p.lines) - 1, 0, false, false // unterminated
}

// scanVLQuoted scans the quoted value opening at line lineIdx,
// absolute column openIdx (the opening quote) for its closing quote,
// which may sit on a later line; it returns the quoted text (both
// quotes included, continuation lines joined with LF) plus the closing
// line and the index just behind the closing quote. An unterminated
// value is a *ParseError at the opener.
func (p *varlockParser) scanVLQuoted(lineIdx, openIdx int) (quoted string, endLine, endRel int, err *envspec.ParseError) {
	q := p.lines[lineIdx].text[openIdx]
	var b strings.Builder
	b.WriteByte(q)
	if end, rel, found := p.scanVLQuoteLine(lineIdx, openIdx+1, q, &b); found {
		return b.String(), end, rel, nil
	}
	for li := lineIdx + 1; li < len(p.lines); li++ {
		b.WriteByte('\n')
		if end, rel, found := p.scanVLQuoteLine(li, 0, q, &b); found {
			return b.String(), end, rel, nil
		}
	}
	return "", 0, 0, p.errf(lineIdx, openIdx, "unterminated quoted value")
}

// scanVLQuoteLine scans one line from column from for the unescaped
// closing quote q, appending the line content to b; it returns the line
// index and the index just behind the quote when found.
func (p *varlockParser) scanVLQuoteLine(lineIdx, from int, q byte, b *strings.Builder) (int, int, bool) {
	text := p.lines[lineIdx].text
	for i := from; i < len(text); i++ {
		c := text[i]
		if c == '\\' && i+1 < len(text) {
			b.WriteByte(c)
			b.WriteByte(text[i+1])
			i++
			continue
		}
		b.WriteByte(c)
		if c == q {
			return lineIdx, i + 1, true
		}
	}
	return 0, 0, false
}

// opensVLLiteral reports whether vtrim starts a `{`/`[`/call literal
// (mirror of the golock parser's opener rule).
func opensVLLiteral(vtrim string) bool {
	if vtrim == "" {
		return false
	}
	if vtrim[0] == '{' || vtrim[0] == '[' {
		return true
	}
	_, _, ok := splitCallNameVL(vtrim)
	return ok
}

// splitCallNameVL reports whether s starts a call `name(` (identifier
// immediately followed by `(`, no space).
func splitCallNameVL(s string) (name string, parenIdx int, ok bool) {
	if s == "" || !isKeyStart(s[0]) {
		return "", 0, false
	}
	i := 1
	for i < len(s) && isKeyChar(s[i]) {
		i++
	}
	if i < len(s) && s[i] == '(' {
		return s[:i], i, true
	}
	return "", 0, false
}

// scanVLKey reads a permissive varlock key: [A-Za-z_] followed by
// [A-Za-z0-9_.-] — the varlock grammar allows `.` and `-` after the
// first character (§4.1/§4.11). The convert pass rejects such keys:
// the golock output grammar is strict.
func scanVLKey(s string) (key, rest string) {
	if s == "" || !isKeyStart(s[0]) {
		return "", s
	}
	i := 1
	for i < len(s) && (isKeyChar(s[i]) || s[i] == '.' || s[i] == '-') {
		i++
	}
	return s[:i], s[i:]
}

// vlQuotedTerminated reports whether s (starting with an opening quote)
// has its matching closing quote on the same line; `\<char>` escapes
// the next byte in all quote styles (§4.3).
func vlQuotedTerminated(s string) bool {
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

// vlSplitPostComment splits a raw value from a trailing `# comment`
// (the `#` counts only outside quoted regions); the returned value has
// no trailing whitespace, commentCol is the 0-based column of the `#`.
// A `\X` outside quotes escapes the next byte (mirror of the golock
// parser's comment rule).
func vlSplitPostComment(s string) (value, comment string, commentCol int) {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
		case c == '\\' && i+1 < len(s):
			i++
		case isQuoteByte(c):
			quote = c
		case c == '#':
			return strings.TrimRight(s[:i], " \t"), s[i:], i
		}
	}
	return strings.TrimRight(s, " \t"), "", -1
}

// isVLCommentedItem reports whether raw matches the commented-out-item
// pattern: a permissive key followed by optional whitespace and `=`.
func isVLCommentedItem(raw string) bool {
	key, rest := scanVLKey(strings.TrimLeft(raw, " \t"))
	if key == "" {
		return false
	}
	rest = strings.TrimLeft(rest, " \t")
	return strings.HasPrefix(rest, "=")
}

// firstWordVL returns up to 12 bytes of s for error messages.
func firstWordVL(s string) string {
	trimmed := strings.TrimLeft(s, " \t")
	if i := strings.IndexAny(trimmed, " \t"); i >= 0 {
		trimmed = trimmed[:i]
	}
	if len(trimmed) > 12 {
		trimmed = trimmed[:12]
	}
	return trimmed
}

func isSpaceByte(c byte) bool { return c == ' ' || c == '\t' }

func isBlankLine(text string) bool { return strings.TrimSpace(text) == "" }

// splitLines normalizes CRLF to LF and records line boundaries so
// positions can be remapped onto the original text.
func (p *varlockParser) splitLines() {
	src := p.src
	start := 0
	line := 1
	for i := 0; i < len(src); {
		c := src[i]
		if c == '\n' {
			p.lines = append(p.lines, vlLine{text: src[start:i], line: line, offset: start})
			i++
			line++
			start = i
			continue
		}
		if c == '\r' && i+1 < len(src) && src[i+1] == '\n' {
			p.lines = append(p.lines, vlLine{text: src[start:i], line: line, offset: start})
			i += 2
			line++
			start = i
			continue
		}
		i++
	}
	if start < len(src) {
		p.lines = append(p.lines, vlLine{text: src[start:], line: line, offset: start})
	}
}
