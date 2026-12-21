package freeze

// Provenance/drift checking of the __GOLOCK_ENV blob transport
// (WP E6S4, §7.1 "Reuse-Logik mit Drift-Check via contentHash"): a
// nested golock run/load that carries an injected env blob REUSES the
// recorded values when the on-disk data source still matches the
// document's provenance, and RE-RESOLVES (falls back to the normal
// load+resolve pipeline) when it drifted.
//
// The check is a pure source-file comparison — it never parses or
// resolves anything:
//
//   - the data-source base directory must be the frozen base path
//     (a moved/other project is drift),
//   - every recorded source file must still exist with the recorded
//     sha256 content hash (changed/removed/missing hashes are drift;
//     an empty recorded hash degraded the freeze and always drifts),
//   - every absent source candidate must still be absent (a newly
//     appeared file is drift),
//   - for directory sources, no env-spec file may appear that was not
//     recorded at freeze time (new files are drift — conservative:
//     the check cannot know which env layer a load would pick without
//     parsing the schema, so any unexpected `.env*` file re-resolves;
//     `.env.sample`/`.env.example` are never loaded and ignored),
//   - an explicit --env fallback that differs from the recorded
//     current env is drift (the frozen graph was resolved for another
//     env).
//
// Drift is never an error by itself: the caller re-resolves. Errors
// inside the check surface through the normal load+resolve pipeline,
// which reports them the established way.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ripmav/golock/internal/load"
)

// CheckDrift compares the on-disk data source at srcPath ("" selects
// the working directory, like load/run) against the provenance
// recorded in doc. envFallback is the explicit --env value ("" when
// none). It returns whether the source drifted from the frozen graph
// and a human-readable reason (for the re-resolution warning; the
// reason never quotes file CONTENTS, only paths).
func CheckDrift(doc *Document, srcPath, envFallback string) (drifted bool, reason string) {
	if doc == nil {
		return true, "no frozen document"
	}
	if envFallback != "" && envFallback != doc.Settings.CurrentEnv {
		return true, fmt.Sprintf("--env %q differs from the frozen current env %q",
			envFallback, orNone(doc.Settings.CurrentEnv))
	}
	if srcPath == "" {
		srcPath = "."
	}
	info, err := os.Stat(srcPath)
	if err != nil {
		return true, fmt.Sprintf("data source %s does not exist", quote(srcPath))
	}
	baseDir := srcPath
	isDir := info.IsDir()
	if !isDir {
		baseDir = filepath.Dir(srcPath)
	}
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return true, fmt.Sprintf("data source %s: %v", quote(baseDir), err)
	}
	absDocBase, err := filepath.Abs(doc.BasePath)
	if err != nil {
		return true, fmt.Sprintf("frozen base path %s: %v", quote(doc.BasePath), err)
	}
	if !strings.EqualFold(filepath.Clean(absBase), filepath.Clean(absDocBase)) {
		return true, fmt.Sprintf("frozen at %s, source is now %s",
			quote(toSlash(absDocBase)), quote(toSlash(absBase)))
	}

	recorded := make(map[string]string, len(doc.Sources))
	for _, src := range doc.Sources {
		if src.ContentHash == "" {
			return true, fmt.Sprintf("source %s has no recorded content hash (degraded freeze)", quote(src.Path))
		}
		recorded[src.Path] = src.ContentHash
	}

	if !isDir {
		return checkFileDrift(doc, recorded, absBase, srcPath)
	}
	return checkDirDrift(doc, recorded, absBase)
}

// checkFileDrift checks a single-file data source: the frozen document
// must record exactly this file (a directory-frozen graph and a
// file-frozen graph have different merge semantics, so anything else
// is drift).
func checkFileDrift(doc *Document, recorded map[string]string, absBase, srcPath string) (bool, string) {
	rel := relativeSlash(absBase, srcPath)
	if len(doc.Sources) != 1 || doc.Sources[0].Path != rel {
		return true, fmt.Sprintf("single-file source %s does not match the frozen source set", quote(rel))
	}
	if len(doc.AbsentSourcePaths) != 0 {
		return true, "single-file source cannot match a directory-frozen graph"
	}
	if drifted, reason := hashMatches(recorded[rel], filepath.Join(absBase, filepath.FromSlash(rel))); drifted {
		return drifted, reason
	}
	return false, ""
}

// checkDirDrift checks a directory data source against the recorded
// source set (existence + content hashes + absence candidates + no
// unexpected new env-spec files).
func checkDirDrift(doc *Document, recorded map[string]string, absBase string) (bool, string) {
	for _, name := range doc.AbsentSourcePaths {
		p := filepath.Join(absBase, filepath.FromSlash(name))
		if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() {
			return true, fmt.Sprintf("file %s was absent at freeze time but exists now", quote(name))
		}
	}
	for rel, hash := range recorded {
		if drifted, reason := hashMatches(hash, filepath.Join(absBase, filepath.FromSlash(rel))); drifted {
			return drifted, reason
		}
	}
	entries, err := os.ReadDir(absBase)
	if err != nil {
		return true, fmt.Sprintf("cannot read data source directory: %v", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, ".env") {
			continue
		}
		class, _, ok := load.ClassifyFile(name)
		if !ok {
			continue // .envrc & friends: never loaded.
		}
		if class == load.ClassExample {
			continue // sample files are never loaded: not provenance.
		}
		if _, known := recorded[name]; !known {
			return true, fmt.Sprintf("file %s was not present at freeze time", quote(name))
		}
	}
	return false, ""
}

// hashMatches compares the recorded content hash against the current
// content of path. The reason never quotes file contents.
func hashMatches(recordedHash, path string) (drifted bool, reason string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return true, fmt.Sprintf("source %s is no longer readable: %v", quote(path), err)
	}
	sum := sha256.Sum256(data)
	if "sha256:"+hex.EncodeToString(sum[:]) != recordedHash {
		return true, fmt.Sprintf("source %s content changed", quote(path))
	}
	return false, ""
}

// relativeSlash renders path relative to base (slash-separated).
func relativeSlash(base, path string) string {
	rel, err := filepath.Rel(base, path)
	if err != nil {
		return toSlash(path)
	}
	return toSlash(rel)
}

// orNone renders an empty string as "(none)" for error messages.
func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}
