package freeze

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// WriteFile writes the frozen payload atomically to path: the bytes go
// into a fresh temp file in the target's directory (created 0600), are
// synced, chmod-re-asserted to 0600 and then renamed over the target
// (atomic on POSIX; readers see either the old or the new file, never
// a half-written one). A failed write removes the temp file and leaves
// any existing target untouched.
//
// The 0600 mode matters because a plaintext frozen file (the
// --allow-plaintext route) contains secrets; even the encrypted route
// keeps the file owner-only.
func WriteFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("freeze: create temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("freeze: write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("freeze: sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("freeze: close temp file: %w", err)
	}
	// os.CreateTemp already creates 0600; re-assert explicitly so a
	// future umask/ACL surprise cannot widen the mode.
	if err := os.Chmod(tmpName, 0o600); err != nil {
		cleanup()
		return fmt.Errorf("freeze: chmod temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		cleanup()
		return fmt.Errorf("freeze: rename into place: %w", err)
	}
	return nil
}

// Marshal renders the document as JSON (compact, keys sorted by
// encoding/json — deterministic output) with a trailing newline.
func Marshal(doc *Document) ([]byte, error) {
	data, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("freeze: marshal document: %w", err)
	}
	return append(data, '\n'), nil
}
