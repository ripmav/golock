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

	flushPending := func() {
		if len(pending) > 0 {
			record(&CommentBlock{Comments: pending, Position: pending[0].Position})
			pending = nil
		}
	}

	for p.pos < len(p.lines) {
		li := p.lines[p.pos]
		text := li.text
		trimmed := strings.TrimLeft(text, " \t")

		switch {
		case isBlank(text):
			flushPending() // a blank line breaks comment binding
			record(&BlankLine{Position: p.position(p.pos, 0)})

		case strings.HasPrefix(trimmed, "#"):
			content := trimmed[1:]
			comment := p.classifyComment(p.pos, 0, content)
			if comment.kind == nodeDivider {
				flushPending() // a divider breaks comment binding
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
				pending = nil
			}
			firstItemSeen = true
			record(item)
		}
		p.pos++
	}
	flushPending()
	return file, nil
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
	valueRaw, postComment, postCol := splitPostComment(rest[valueStart:])

	item := &ConfigItem{
		Key:      key,
		Value:    valueRaw,
		Position: p.position(lineIdx, keyStart),
	}
	if postComment != "" {
		item.PostComment = &Comment{
			Kind:     CommentPlain,
			Raw:      strings.TrimRight(postComment[1:], " \t"),
			Position: p.position(lineIdx, keyStart+valueStart+postCol),
		}
	}
	return item, nil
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
// scanned text.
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
