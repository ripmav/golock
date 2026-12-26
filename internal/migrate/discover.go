package migrate

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ripmav/golock/internal/load"
)

// fileMeta is one discovered project file before parsing.
type fileMeta struct {
	name    string
	path    string
	class   load.Class
	skipped bool
}

// discover lists the env files of the project directory with the same
// detection names golock uses (load.ClassifyFile): the schema plus the
// auto-loaded value/override files are in scope; example and defaults
// files are skipped with a report — varlock and golock do not
// auto-load them (functional analysis §5.2).
func discover(dir string) ([]fileMeta, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("migrate: read %s: %w", dir, err)
	}
	var metas []fileMeta
	for _, e := range entries {
		name := e.Name()
		class, _, ok := load.ClassifyFile(name)
		if !ok {
			continue
		}
		p := filepath.Join(dir, name)
		info, ierr := os.Stat(p) // follows symlinks, like load
		if ierr != nil || !info.Mode().IsRegular() {
			continue
		}
		m := fileMeta{name: name, path: p, class: class}
		switch class {
		case load.ClassExample, load.ClassDefaults:
			m.skipped = true
		}
		metas = append(metas, m)
	}
	slices.SortFunc(metas, func(a, b fileMeta) int { return strings.Compare(a.name, b.name) })
	return metas, nil
}
