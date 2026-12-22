// Package freeze implements the frozen env artifact (WP E6S2, Epic E6,
// Milestone 2): the complete env graph is resolved ONCE at build/deploy
// time, validated (including the boot-key restrictions) and serialized
// as a JSON document so the runtime needs no CLI, no `.env` files and
// no resolver credentials (docs/varlock-functional-analysis.md §7.1).
//
// The freeze CLI command writes the document either as a file via
// [WriteFile] — atomic temp+rename, mode 0600 — or as a blob on stdout;
// encryption uses internal/blobcrypto (E6S1, key env var
// `_GOLOCK_ENV_KEY`) and is applied by the command layer.
//
// JSON format (clean-room per ADR 0002; golock naming per D9):
//
//	{
//	  "blobFormatVersion": 1,
//	  "golockVersion": "...",
//	  "basePath": "...",
//	  "sources": [{"path": "...", "contentHash": "sha256:<hex>"}],
//	  "absentSourcePaths": ["..."],
//	  "settings": {"currentEnv": "..."},
//	  "config": {"KEY": {"value": "...", "isSensitive": true,
//	                     "isDynamic": false, "source": "...",
//	                     "type": "...", "boot": {...} | omitted}},
//	  "frozen": true
//	}
//
// Boot keys (`@dynamic=boot`) are recorded with their
// `boot={type,typeArgs,required}` metadata; the §7.1 restriction checks
// (nothing may reference boot keys, builtin/non-composite type, no
// `@internal`, currentEnv must not be a boot key) fail as schema errors
// (internal/errs) BEFORE any value is resolved, so a broken boot setup
// never triggers prompts or write-backs.
package freeze

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ripmav/golock/internal/errs"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/resolve"
	"github.com/ripmav/golock/internal/sensitivity"
)

// BlobFormatVersion is the version of the frozen document format; it
// bumps together with incompatible format changes (E6S3 validates it
// fail-closed on load).
const BlobFormatVersion = 1

// DefaultFileName is the default output file name (D9 naming:
// golock-flavored analogue of varlock's `.varlock-frozen-env`).
const DefaultFileName = ".golock-frozen-env"

// Size limits of the __GOLOCK_ENV blob transport (WP E6S4, §7.1
// "Size-Limits 128 KB/4 KB" — clean-room interpretation, flagged in
// the E6S4 scope note): MaxBlobBytes caps the ENCRYPTED envelope on
// the `--out -` transport (serverless env vars carry the blob; a
// blob that exceeds the cap cannot travel through the platform), and
// MaxValueBytes caps a single recorded value in the same transport
// (defense against accidental multi-KB dumps in one env var). Both
// limits apply to the blob transport only; the file artifact has no
// size cap (the filesystem is the transport there).
const (
	// MaxBlobBytes is the maximum size of the encrypted blob envelope.
	MaxBlobBytes = 128 * 1024
	// MaxValueBytes is the maximum size of one config value.
	MaxValueBytes = 4 * 1024
)

// ReservedKeyPrefixes are the golock-reserved key prefixes (§4.9
// inspiration, D9 naming): items whose key starts with one of these
// prefixes belong to the golock control plane (`_GOLOCK_*` config and
// `__GOLOCK_*` internal variables) and are EXCLUDED from the frozen
// document (with a warning), so a schema can never shadow a control
// variable through the blob. Bare `GOLOCK_*` keys are NOT reserved:
// golock has no computed builtins, and `GOLOCK_ENV` is the user-facing
// env selector (clean-room decision, E6S4).
var ReservedKeyPrefixes = []string{"__GOLOCK_", "_GOLOCK_"}

// IsReservedKey reports whether key uses a reserved golock prefix.
func IsReservedKey(key string) bool {
	for _, prefix := range ReservedKeyPrefixes {
		if strings.HasPrefix(key, prefix) {
			return true
		}
	}
	return false
}

// Document is the serialized frozen env graph (JSON; the field tags pin
// the wire format, §7.1).
type Document struct {
	// BlobFormatVersion is the frozen document format version.
	BlobFormatVersion int `json:"blobFormatVersion"`
	// GolockVersion is the golock version that produced the document
	// (cli.Version at freeze time).
	GolockVersion string `json:"golockVersion"`
	// BasePath is the project directory (the data-source directory, or
	// the directory of the file for a single-file source) that Sources
	// and AbsentSourcePaths are relative to (slash-separated).
	BasePath string `json:"basePath"`
	// Sources lists the loaded files in merge order with their content
	// hashes (drift checking, E6S4).
	Sources []SourceRecord `json:"sources"`
	// AbsentSourcePaths lists the candidate source files that were
	// considered but did NOT exist at freeze time (relative paths);
	// their later appearance is drift for the frozen runtime.
	AbsentSourcePaths []string `json:"absentSourcePaths,omitempty"`
	// Settings carries load-time settings (the selected current env).
	Settings Settings `json:"settings"`
	// Config maps item keys to their frozen entries.
	Config map[string]*ConfigEntry `json:"config"`
	// Frozen is the frozen marker (always true).
	Frozen bool `json:"frozen"`
}

// SourceRecord is one loaded source file.
type SourceRecord struct {
	// Path is the file path relative to Document.BasePath
	// (slash-separated; cleaned absolute when the file is not below
	// basePath).
	Path string `json:"path"`
	// ContentHash is "sha256:" + the hex digest of the file content at
	// freeze time (E6S4 drift check); "" when the file could not be
	// re-read at freeze time (a warning is emitted then — see
	// sourceRecords' caller).
	ContentHash string `json:"contentHash"`
}

// Settings are the load-time settings recorded in the document.
type Settings struct {
	// CurrentEnv is the selected current environment ("" when none).
	CurrentEnv string `json:"currentEnv,omitempty"`
}

// ConfigEntry is one frozen item.
type ConfigEntry struct {
	// Value is the resolved value at freeze time (boot keys keep their
	// schema default; the runtime overrides boot values, E6S3).
	Value string `json:"value"`
	// IsSensitive is the sensitivity model's determination (E4S1).
	IsSensitive bool `json:"isSensitive"`
	// IsDynamic marks items with any `@dynamic` decorator; boot keys
	// are dynamic too (the Boot field carries the specifics).
	IsDynamic bool `json:"isDynamic"`
	// Source is the winning file's path relative to BasePath.
	Source string `json:"source,omitempty"`
	// Type is the raw `@type` spec ("" when absent).
	Type string `json:"type,omitempty"`
	// Boot is set for `@dynamic=boot` items (§7.1 boot keys).
	Boot *BootSpec `json:"boot,omitempty"`
}

// BootSpec is the boot metadata of a `@dynamic=boot` key. At runtime
// (E6S3) the process.env value (set, even when empty) overrides the
// recorded default and is validated against Type/Required.
type BootSpec struct {
	// Type is the type name from `@type` (default "string").
	Type string `json:"type"`
	// TypeArgs are the positional `@type` arguments.
	TypeArgs []string `json:"typeArgs,omitempty"`
	// Required is set by the `@required` decorator (bare or =true);
	// the runtime then requires a boot value.
	Required bool `json:"required"`
}

// Options carries the freeze pipeline inputs.
type Options struct {
	// Path is the data-source path (directory or file); "" selects the
	// working directory.
	Path string
	// Env is the `--env` fallback for @currentEnv (load.LoadOptions).
	Env string
	// Version is recorded as Document.GolockVersion.
	Version string
	// ResolveOpts customizes the resolve engine (the CLI wires the
	// golock() resolver like load/run).
	ResolveOpts []resolve.Option
}

// Result is the outcome of [Run].
type Result struct {
	// Doc is the built frozen document (values resolved).
	Doc *Document
	// Warnings collects non-fatal findings (load warnings and freeze
	// notes such as source files that could not be re-hashed).
	Warnings []string
}

// Run executes the full freeze pipeline (WP E6S2 core):
//
//  1. load.Load resolves and merges the env graph,
//  2. the boot-key inspection runs and its restriction violations are
//     returned as joined schema errors — BEFORE any resolution, so a
//     broken boot setup never triggers prompts or write-backs,
//  3. resolve.Engine resolves all values (topological order,
//     process.env layer, golock() resolver via ResolveOpts),
//  4. the sensitivity model marks items (E4S1), and
//  5. the Document is assembled (sources with content hashes, absent
//     source paths, settings, config entries).
//
// The input Config is treated read-only apart from the resolver's own
// write-backs (golock() prompt resolution commits to source files,
// E5S3).
func Run(opts Options) (*Result, error) {
	path := opts.Path
	if path == "" {
		path = "."
	}
	src, err := load.NewSource(path)
	if err != nil {
		return nil, err
	}
	cfg, err := load.Load(src.Path, load.LoadOptions{Env: opts.Env})
	if err != nil {
		return nil, err
	}

	// Boot inspection + §7.1 restriction checks fail before any
	// resolution (fail-fast: no prompts, no write-backs).
	insp, err := inspect(cfg)
	if err != nil {
		return nil, err
	}
	insp.version = opts.Version

	values, err := resolve.NewEngine(opts.ResolveOpts...).Resolve(cfg)
	if err != nil {
		// Resolve errors can quote raw values (§6.2 error scrubbing):
		// redactable secrets are removed from the message (same route
		// as the load command's scrubbedError, raw values included).
		return nil, scrubSecrets(cfg, err)
	}

	report := sensitivity.Analyze(cfg, sensitivity.Model{})
	// basePath is the project directory the sources are relative to:
	// the data-source directory, or the directory OF the file for a
	// single-file source (the file itself is then a relative source).
	basePath, isDir := src.Path, src.Kind == load.KindDir
	if !isDir {
		basePath = filepath.Dir(src.Path)
	}
	res := &Result{Warnings: cfg.Warnings}
	res.Doc = buildDocument(basePath, isDir, cfg, values, insp, report, &res.Warnings)
	return res, nil
}

// buildDocument assembles the frozen document from the loaded config,
// the resolved values, the boot inspection and the sensitivity report;
// warnings (e.g. unhashable sources) are appended to warnings.
func buildDocument(basePath string, isDir bool, cfg *load.Config, values resolve.Result, insp *inspection, report sensitivity.Report, warnings *[]string) *Document {
	doc := &Document{
		BlobFormatVersion: BlobFormatVersion,
		GolockVersion:     insp.version,
		BasePath:          toSlash(basePath),
		Sources:           sourceRecords(basePath, cfg.Files, warnings),
		AbsentSourcePaths: absentSourcePaths(basePath, isDir, cfg),
		Settings:          Settings{CurrentEnv: cfg.CurrentEnv},
		Config:            make(map[string]*ConfigEntry, len(cfg.Items)),
		Frozen:            true,
	}
	for key, item := range cfg.Items {
		// WP E6S4: strip interned/filtered keys from the document. Two
		// exclusion classes (§4.9 inspiration, clean-room):
		//   - `@internal` items (E4S1 sensitivity model): excluded from
		//     the blob and the ambient env by contract;
		//   - reserved golock-prefixed keys: control-plane namespace,
		//     a schema item may not shadow it through the blob.
		// (--filter exclusions are not a separate class yet: the filter
		// feature is an E3S5 follow-up; items removed by imports never
		// reach cfg.Items.)
		if report.Results[key].Internal {
			*warnings = append(*warnings, fmt.Sprintf(
				"item %s: @internal: excluded from the frozen env", quote(key)))
			continue
		}
		if IsReservedKey(key) {
			*warnings = append(*warnings, fmt.Sprintf(
				"item %s: reserved golock prefix: excluded from the frozen env", quote(key)))
			continue
		}
		doc.Config[key] = &ConfigEntry{
			Value:       values[key],
			IsSensitive: report.Results[key].Sensitive,
			IsDynamic:   insp.dynamic[key],
			Source:      relativeTo(basePath, item.Source),
			Type:        insp.typeSpecs[key],
			Boot:        insp.boots[key],
		}
	}
	return doc
}

// sourceRecords hashes every loaded file (merge order) for the drift
// check. A file that cannot be re-read at freeze time yields an empty
// content hash plus a warning (the content was loaded successfully a
// moment ago; the freeze keeps going, the drift check degrades).
func sourceRecords(basePath string, files []string, warnings *[]string) []SourceRecord {
	out := make([]SourceRecord, 0, len(files))
	for _, f := range files {
		rec := SourceRecord{Path: relativeTo(basePath, f)}
		data, err := os.ReadFile(f)
		if err != nil {
			*warnings = append(*warnings, "source "+relativeTo(basePath, f)+": "+err.Error())
		} else {
			sum := sha256.Sum256(data)
			rec.ContentHash = "sha256:" + hex.EncodeToString(sum[:])
		}
		out = append(out, rec)
	}
	return out
}

// absentSourcePaths lists the candidate source files that the load
// considered but that did not exist at freeze time: the base auto-load
// files (`.env.schema`, `.env`, `.env.local`) plus the current-env
// files (`.env.<env>`, `.env.<env>.local`) when an env is selected.
// Only directory data sources have a candidate set (a single-file
// source loads exactly that file); imported files always existed (a
// missing import is a load warning, not a candidate). Their later
// appearance is drift for E6S3/E6S4.
func absentSourcePaths(basePath string, isDir bool, cfg *load.Config) []string {
	if !isDir || cfg == nil || len(cfg.Files) == 0 {
		return nil
	}
	names := []string{".env.schema", ".env", ".env.local"}
	if env := cfg.CurrentEnv; env != "" {
		names = append(names, ".env."+env, ".env."+env+".local")
	}
	loaded := make(map[string]bool, len(cfg.Files))
	for _, f := range cfg.Files {
		loaded[filepath.Clean(f)] = true
	}
	var out []string
	for _, name := range names {
		p := filepath.Join(basePath, name)
		if loaded[p] {
			continue
		}
		if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() {
			// Exists but was not loaded (e.g. a file of another env):
			// not a candidate that is "absent".
			continue
		}
		out = append(out, toSlash(name))
	}
	return out
}

// relativeTo renders path relative to basePath (slash-separated); when
// the path is not below basePath (imports with `..`), the cleaned path
// is kept as-is.
func relativeTo(basePath, path string) string {
	if path == "" {
		return ""
	}
	rel, err := filepath.Rel(basePath, path)
	if err != nil {
		return toSlash(path)
	}
	return toSlash(rel)
}

// toSlash normalizes a path to slash separators (the wire format is
// platform-independent) and cleans it.
func toSlash(p string) string {
	return filepath.ToSlash(filepath.Clean(p))
}

// scrubSecrets removes the raw values of redactable sensitive items
// from err's message (the *** placeholder route, mirroring the load
// command's scrubbedError with res=nil: resolution failed, so only the
// raw values remain as scrubbing material).
func scrubSecrets(cfg *load.Config, err error) error {
	if err == nil || cfg == nil {
		return err
	}
	report := sensitivity.Analyze(cfg, sensitivity.Model{})
	var secrets []string
	for key, item := range cfg.Items {
		if item == nil || !report.Results[key].Redacts() || item.RawValue == "" {
			continue
		}
		secrets = append(secrets, item.RawValue)
	}
	return errs.NewScrubber(secrets...).ScrubErr(err)
}
