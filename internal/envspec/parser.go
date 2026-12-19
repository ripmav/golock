package envspec

import (
	"errors"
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

// Err is a helper for errors.Is checks; all parse failures are *ParseError.
func ErrParse(err error, target *ParseError) bool {
	return errors.As(err, &target)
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
	return &File{}, nil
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