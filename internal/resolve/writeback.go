// Write-back of golock() placeholder values into their source files
// (WP E5S3): line-oriented, structure-preserving, atomic.
//
// The edit model replaces ONLY the value region of one item line
// (`KEY=<value>` → `KEY=<new value>`). Indentation, a tolerated
// `export ` prefix, pre-comments, decorators, dividers and trailing
// post-comments all stay untouched — the file keeps its structure
// (Updater-Semantik, epics E5S3). Post-comment detection mirrors the
// parser rule: a `#` outside quoted regions and bracket nesting starts
// the comment.
//
// Atomicity: the modified file is written via temp file in the same
// directory + fsync + chmod to the original mode + rename (same
// pattern as the key store, E5S2). A failure leaves the original file
// byte-identical and removes the temp file.
package resolve

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ValueEdit is one scheduled value replacement for a source file
// (WP E5S4: the export of the write-back edit model for the
// `encrypt --file` batch; same semantics as the internal pendingEdit).
type ValueEdit struct {
	// Key is the item key; OldValue is the item's raw value as loaded
	// (both locate the line); NewValue replaces the value region.
	Key      string
	OldValue string
	NewValue string
}

// ApplyValueEdits applies value replacements to a file: line-oriented,
// structure-preserving and atomic — the same edit model as the golock()
// write-back (see the package comment of writeback.go). Each edit must
// match one line (the LAST unused line carrying `KEY=OldValue`);
// an unmatched edit fails the whole application and nothing is
// written. Multi-line values never match a single line and must be
// filtered out by the caller.
func ApplyValueEdits(path string, edits []ValueEdit) error {
	pe := make([]pendingEdit, len(edits))
	for i, ed := range edits {
		pe[i] = pendingEdit{key: ed.Key, oldValue: ed.OldValue, newValue: ed.NewValue}
	}
	return applyEdits(path, pe)
}

// pendingEdit is one scheduled value replacement for a source file
// (collected on the Scope, committed after a successful batch).
type pendingEdit struct {
	// key is the item key; oldValue is the item's raw value as loaded
	// (both locate the line); newValue replaces the value region.
	key      string
	oldValue string
	newValue string
}

// applyEdits applies all edits of one file to path in a single atomic
// write. Every edit must match one line (the LAST unused line carrying
// `KEY=oldValue`, matching the parser's later-item-wins merge); an
// edit without a match is an error and nothing is written.
func applyEdits(path string, edits []pendingEdit) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read: %w", err)
	}
	lines := splitKeepEnd(string(data))
	used := make([]bool, len(lines))
	for _, ed := range edits {
		idx, err := findValueLine(lines, used, ed)
		if err != nil {
			return fmt.Errorf("item %q in %s: %w", ed.key, path, err)
		}
		lines[idx] = rebuildValue(lines[idx], ed.newValue)
		used[idx] = true
	}
	return writeFileAtomic(path, []byte(strings.Join(lines, "")))
}

// findValueLine returns the index of the last unused line that carries
// `KEY=<oldValue>` (value compared trimmed). No match → error (the
// file changed underneath the load).
func findValueLine(lines []string, used []bool, ed pendingEdit) (int, error) {
	found := -1
	for i, line := range lines {
		if used[i] {
			continue
		}
		s, ok := scanItemLine(line)
		if !ok || s.key != ed.key {
			continue
		}
		if strings.TrimSpace(s.value) == strings.TrimSpace(ed.oldValue) {
			found = i // later lines win (parser merge semantics)
		}
	}
	if found < 0 {
		return 0, errors.New("value not found in file (file changed since load?)")
	}
	return found, nil
}

// itemLine is the decomposition of one item line.
type itemLine struct {
	prefix string // indent + optional "export " + key + "="
	key    string
	value  string // raw value region (untrimmed, post-comment excluded)
	post   string // post-comment from its "#" to end of line ("" if none)
	eol    string // "\n", "\r\n" or "" (last line without newline)
}

// scanItemLine decomposes one line into its item parts. ok is false
// when the line is not a well-formed item line (comment, blank,
// malformed key or missing "=").
func scanItemLine(line string) (s itemLine, ok bool) {
	s.eol = lineEOL(line)
	body := strings.TrimSuffix(line, s.eol)

	i := 0
	for i < len(body) && (body[i] == ' ' || body[i] == '\t') {
		i++
	}
	// Tolerated `export ` prefix (parser rule).
	if strings.HasPrefix(body[i:], "export") && i+6 < len(body) &&
		(body[i+6] == ' ' || body[i+6] == '\t') {
		i += 6
		for i < len(body) && (body[i] == ' ' || body[i] == '\t') {
			i++
		}
	}
	start := i
	for i < len(body) && isKeyChar(body[i]) && (i > start || isKeyStart(body[i])) {
		i++
	}
	s.key = body[start:i]
	if s.key == "" || i >= len(body) || body[i] != '=' {
		return itemLine{}, false
	}
	i++ // consume '='
	valueStart := i
	s.prefix = body[:valueStart]

	// Value region: scan to a post-comment `#` (nesting depth 0,
	// outside quotes — parser rule) or end of line.
	depth := 0
	for i < len(body) {
		c := body[i]
		switch {
		case c == '\\' && i+1 < len(body):
			i += 2
			continue
		case c == '\'' || c == '"' || c == '`':
			q := c
			for i++; i < len(body) && body[i] != q; i++ {
			}
			if i < len(body) {
				i++ // closing quote
			}
			continue
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			depth--
		case c == '#' && depth == 0:
			s.value = body[valueStart:i]
			s.post = body[i:]
			return s, true
		}
		i++
	}
	s.value = body[valueStart:]
	return s, true
}

// rebuildValue replaces the value region of a scanned item line with
// newValue, keeping prefix, post-comment (single-space separated) and
// line ending.
func rebuildValue(line, newValue string) string {
	s, ok := scanItemLine(line)
	if !ok {
		return line // unreachable: callers only rebuild scanned lines
	}
	if s.post != "" {
		return s.prefix + newValue + " " + s.post + s.eol
	}
	return s.prefix + newValue + s.eol
}

// lineEOL reports the line ending of line ("\n", "\r\n" or "").
func lineEOL(line string) string {
	switch {
	case strings.HasSuffix(line, "\r\n"):
		return "\r\n"
	case strings.HasSuffix(line, "\n"):
		return "\n"
	default:
		return ""
	}
}

// splitKeepEnd splits text after every \n, keeping the line endings
// attached (a trailing line without \n stays as its own element).
func splitKeepEnd(text string) []string {
	if text == "" {
		return nil
	}
	var lines []string
	for len(text) > 0 {
		i := strings.IndexByte(text, '\n')
		if i < 0 {
			lines = append(lines, text)
			break
		}
		lines = append(lines, text[:i+1])
		text = text[i+1:]
	}
	return lines
}

func isKeyStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isKeyChar(c byte) bool {
	return isKeyStart(c) || (c >= '0' && c <= '9')
}

// writeFileAtomic writes data to path atomically: temp file in the
// target directory, fsync, chmod to the original file's mode, rename
// (atomic on POSIX). Any failure removes the temp file and leaves the
// original untouched (same hardening as the key store, E5S2).
func writeFileAtomic(path string, data []byte) (err error) {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat: %w", err)
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err = tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err = tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	// CreateTemp creates 0600; the file keeps its original mode
	// (explicit chmod — the umask would otherwise cut it, E5S2).
	if err = tmp.Chmod(info.Mode().Perm()); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if err = tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err = os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename temp file: %w", err)
	}
	return nil
}
