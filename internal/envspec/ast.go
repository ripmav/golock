// Package envspec parses the golock env-spec file format into a typed AST.
//
// E1S1 scope: file structure only — ConfigItem, comment/decorator lines,
// dividers, blank lines, and the document header. Value interpretation and
// decorator interpretation are handled in later stories (E1S2/E1S3).
package envspec

// Position is a 1-based line/column position within a parsed document,
// mapped back onto the original source text (including CRLF inputs).
type Position struct {
	Line   int
	Column int
	Offset int
}

// File is a parsed env-spec document.
type File struct {
	// Header contains the comment blocks preceding the first ConfigItem.
	// Blank lines and dividers do not interrupt header collection.
	Header []Node
	// Nodes contains all nodes of the document in source order, including
	// the header nodes.
	Nodes []Node
	// RootDecorators holds the decorators parsed from the header comment
	// blocks (WP E1S3), in source order. Comment blocks bound to an item's
	// PreComments are item decorators, not root decorators; blocks behind
	// the first item are not root decorators either. Zero value: nil
	// (backwards compatible with E1S1).
	RootDecorators []*Decorator
}

// Node is one element of a parsed document.
type Node interface {
	nodeMarker()
	// Pos reports the position of the node's first line.
	Pos() Position
}

// ConfigItem is a single KEY=value entry.
//
// Value is the raw value text as captured from the source (raw capture);
// it is not interpreted in E1S1. Leading whitespace before the key and the
// optional `export ` prefix are already stripped from Key/Value.
type ConfigItem struct {
	Key   string
	Value string
	// PreComments holds the comment lines directly above the item
	// (binding is broken by a blank line or divider). The slice and the
	// *Comment pointers are shared with the CommentBlock in Nodes/Header;
	// treat them as read-only.
	PreComments []*Comment
	// PostComment is the trailing comment behind the value, if any.
	PostComment *Comment
	// Decorators holds one Decorator node per CommentDecorator line in
	// PreComments, in source order (WP E1S3); plain comments are skipped.
	// Grouping/accumulation per name is downstream (E2). The *Decorator
	// pointers are freshly parsed; treat them as read-only.
	// Zero value: nil (backwards compatible with E1S1).
	Decorators []*Decorator
	Position   Position
}

func (*ConfigItem) nodeMarker() {}

// Pos reports the position of the item's first line.
func (c *ConfigItem) Pos() Position { return c.Position }

// CommentKind distinguishes plain comments from decorator lines.
type CommentKind int

const (
	// CommentPlain is a normal comment line (`# ...`).
	CommentPlain CommentKind = iota
	// CommentDecorator is a comment line whose content starts with `@`.
	// Interpretation of decorators is E1S3, not E1S1.
	CommentDecorator
)

// Comment is a single comment line, recorded with its raw content.
type Comment struct {
	Kind CommentKind
	// Raw is the line content with the leading `#` and surrounding
	// indentation removed; the `#` itself is not part of Raw.
	Raw string
	// CommentedItem marks lines matching the commented-out-item pattern
	// (`# KEY=value`). Such lines are not item descriptions.
	CommentedItem bool
	Position      Position
}

func (*Comment) nodeMarker() {}

// Pos reports the position of the comment line.
func (c *Comment) Pos() Position { return c.Position }

// CommentBlock is a run of consecutive comment lines.
//
// A CommentBlock in the header is also a header element; dividers and blank
// lines break comment runs.
type CommentBlock struct {
	Comments []*Comment
	Position Position
}

func (*CommentBlock) nodeMarker() {}

// Pos reports the position of the block's first comment line.
func (b *CommentBlock) Pos() Position { return b.Position }

// Divider is a comment line whose content starts with `---` or `===`
// (the rest of the line is ignored).
type Divider struct {
	// Raw is the line content with the leading `#` removed, e.g. `--- foo`.
	Raw      string
	Position Position
}

func (*Divider) nodeMarker() {}

// Pos reports the position of the divider line.
func (d *Divider) Pos() Position { return d.Position }

// BlankLine is an empty or whitespace-only line.
type BlankLine struct {
	Position Position
}

func (*BlankLine) nodeMarker() {}

// Pos reports the position of the blank line.
func (b *BlankLine) Pos() Position { return b.Position }
