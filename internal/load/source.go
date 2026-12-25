package load

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

// Kind distinguishes directory data sources from single-file data
// sources (WP E2S1 scope item 1, §5.1 inspiration).
type Kind uint8

const (
	// KindDir is a directory data source; it scans its `.env*` files.
	KindDir Kind = iota
	// KindFile is a single-file data source; it loads exactly one file.
	KindFile
)

// String returns the canonical kind name.
func (k Kind) String() string {
	switch k {
	case KindDir:
		return "dir"
	case KindFile:
		return "file"
	default:
		return "unknown"
	}
}

// Source is a resolved data-source path (WP E2S1 scope item 1): an
// existing directory becomes a KindDir data source, an existing file a
// KindFile data source; a missing path is an error at construction time.
type Source struct {
	Path string // the original path as given to NewSource
	Kind Kind
}

// NewSource resolves path to a data source with an existence check; only
// regular files count as KindFile (symlinks and other non-regular
// entries are errors).
func NewSource(path string) (*Source, error) {
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("load: data source %q: path does not exist", path)
		}
		return nil, fmt.Errorf("load: data source %q: %w", path, err)
	}
	switch {
	case info.IsDir():
		return &Source{Path: path, Kind: KindDir}, nil
	case info.Mode().IsRegular():
		return &Source{Path: path, Kind: KindFile}, nil
	default:
		return nil, fmt.Errorf("load: data source %q: not a regular file or directory", path)
	}
}

// Files lists the env-spec candidate files of the data source.
//
//   - KindDir: all entries matching the `.env[.<env>][.<suffix>]`
//     pattern (see ClassifyFile), sorted lexicographically for
//     determinism; hidden non-matching entries are skipped.
//   - KindFile: the single file path.
//
// Symlink rule: symlinks are followed, consistent with Load's file
// existence check (os.Stat); a candidate counts iff stat-ing its path
// yields a regular file.
func (s *Source) Files() ([]string, error) {
	if s.Kind == KindFile {
		return []string{s.Path}, nil
	}
	entries, err := os.ReadDir(s.Path)
	if err != nil {
		return nil, fmt.Errorf("load: data source %q: %w", s.Path, err)
	}
	var files []string
	for _, e := range entries {
		if _, _, ok := ClassifyFile(e.Name()); !ok {
			continue
		}
		p := filepath.Join(s.Path, e.Name())
		info, err := os.Stat(p) // follows symlinks, like Load's fileExists
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		files = append(files, p)
	}
	sort.Strings(files)
	return files, nil
}
