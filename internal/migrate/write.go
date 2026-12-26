package migrate

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ripmav/golock/internal/envspec"
)

// edit replaces one 1-based inclusive line range of the original file
// with text (which carries its own line terminators).
type edit struct {
	start int
	end   int
	text  string
}

// renderFile applies the line edits bottom-up to the original text;
// unchanged lines are copied byte-for-byte (structure preservation by
// construction — comments, dividers, blank lines and indentation never
// move).
func renderFile(original string, edits []edit) ([]byte, error) {
	lines := splitKeepEnd(original)
	sorted := slices.Clone(edits)
	slices.SortStableFunc(sorted, func(a, b edit) int { return b.start - a.start })
	for _, ed := range sorted {
		if ed.start < 1 || ed.end > len(lines) || ed.start > ed.end {
			return nil, fmt.Errorf("internal: edit range %d-%d out of bounds (%d lines)", ed.start, ed.end, len(lines))
		}
		newLines := splitKeepEnd(ed.text)
		lines = slices.Concat(lines[:ed.start-1], newLines, lines[ed.end:])
	}
	return []byte(strings.Join(lines, "")), nil
}

// itemLine is the 1-based inclusive line range of one item.
type itemLine struct {
	start int
	end   int
}

// itemRanges maps each ConfigItem to its line range: the item spans
// from its first line to the line before the next node (multi-line
// values included); the last node runs to EOF.
func itemRanges(f *envspec.File, lineCount int) map[*envspec.ConfigItem]itemLine {
	ranges := make(map[*envspec.ConfigItem]itemLine, len(f.Nodes))
	for i, n := range f.Nodes {
		ci, ok := n.(*envspec.ConfigItem)
		if !ok {
			continue
		}
		end := lineCount
		if i+1 < len(f.Nodes) {
			end = f.Nodes[i+1].Pos().Line - 1
		}
		if end < ci.Position.Line {
			end = ci.Position.Line
		}
		ranges[ci] = itemLine{start: ci.Position.Line, end: end}
	}
	return ranges
}

// scanItemPrefix returns the item-line prefix (indentation, tolerated
// `export ` prefix, key and `=`, mirroring the parser) and the line
// ending; prefix is empty when the line does not scan as an item.
func scanItemPrefix(line string) (prefix, eol string) {
	eol = lineEOL(line)
	body := strings.TrimSuffix(line, eol)
	i := 0
	for i < len(body) && (body[i] == ' ' || body[i] == '\t') {
		i++
	}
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
	if i == start || i >= len(body) || body[i] != '=' {
		return "", eol
	}
	return body[:i+1], eol
}

// commitFiles writes contents as temp files in dir — names invisible
// to file detection (`.golock-migrate-*`, no `.env` prefix) — then
// renames them over the originals: per-file atomic (house pattern, E5S4
// ApplyValueEdits), the multi-file commit is a sequence of atomic
// renames, not one transaction. Any failure removes every temp file;
// originals of files not yet renamed stay untouched.
func commitFiles(dir string, contents map[string][]byte, modes map[string]os.FileMode) error {
	names := slices.Sorted(maps.Keys(contents))
	tmps := make([]string, 0, len(names))
	cleanup := func() {
		for _, t := range tmps {
			_ = os.Remove(t)
		}
	}
	for _, name := range names {
		tmp, err := os.CreateTemp(dir, ".golock-migrate-*")
		if err != nil {
			cleanup()
			return fmt.Errorf("migrate: create temp file in %s: %w", dir, err)
		}
		tmpName := tmp.Name()
		if _, werr := tmp.Write(contents[name]); werr != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			cleanup()
			return fmt.Errorf("migrate: write %s: %w", name, werr)
		}
		if err := tmp.Sync(); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			cleanup()
			return fmt.Errorf("migrate: sync %s: %w", name, err)
		}
		// CreateTemp creates 0600; the file keeps the original mode
		// (explicit chmod — the umask would otherwise cut it, E5S2).
		if err := tmp.Chmod(modes[name]); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			cleanup()
			return fmt.Errorf("migrate: chmod %s: %w", name, err)
		}
		if err := tmp.Close(); err != nil {
			_ = os.Remove(tmpName)
			cleanup()
			return fmt.Errorf("migrate: close %s: %w", name, err)
		}
		tmps = append(tmps, tmpName)
	}
	for i, name := range names {
		if err := os.Rename(tmps[i], filepath.Join(dir, name)); err != nil {
			cleanup()
			return fmt.Errorf("migrate: commit %s: %w", name, err)
		}
	}
	return nil
}

// splitKeepEnd splits text after every \n, keeping the line endings
// attached (the write-back edit model's splitter, E5S3).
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
