// Package freeze implements the frozen env artifact (WP E6S2): the env
// graph is resolved ONCE at build/deploy time, validated and serialized
// as a JSON document (clean-room per ADR 0002; golock naming per D9) so
// the runtime needs no CLI, no `.env` files and no resolver credentials
// (§7.1, docs/varlock-functional-analysis.md).
//
// The freeze CLI writes the document as a file via [WriteFile] (atomic
// temp+rename, mode 0600) or as a blob on stdout; encryption uses
// internal/blobcrypto (E6S1, key env var `_GOLOCK_ENV_KEY`) and is
// applied by the command layer.
//
// Boot keys (`@dynamic=boot`) carry their `boot={type,typeArgs,required}`
// metadata; the §7.1 restriction checks fail as schema errors BEFORE any
// value is resolved, so a broken boot setup never triggers prompts or
// write-backs.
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

// BlobFormatVersion is the frozen document format version; it bumps
// with incompatible changes (E6S3 validates it fail-closed on load).
const BlobFormatVersion = 1

// DefaultFileName is the default output file name (D9: golock analogue
// of varlock's `.varlock-frozen-env`).
const DefaultFileName = ".golock-frozen-env"

// Size limits of the __GOLOCK_ENV blob transport (WP E6S4, §7.1
// "Size-Limits 128 KB/4 KB"; clean-room interpretation flagged in the
// E6S4 scope note). Both apply to the blob transport only — the file
// artifact has no size cap. MaxBlobBytes caps the encrypted envelope on
// `--out -` (serverless env vars carry the blob; a blob over the cap
// cannot travel through the platform), MaxValueBytes caps one recorded
// value (defense against accidental multi-KB dumps in one env var).
const (
	MaxBlobBytes  = 128 * 1024
	MaxValueBytes = 4 * 1024
)

// ReservedKeyPrefixes are the golock control-plane key prefixes (§4.9
// inspiration, D9): matching items are excluded from the frozen
// document (with a warning), so a schema can never shadow a control
// variable through the blob. Bare `GOLOCK_*` keys are NOT reserved:
// `GOLOCK_ENV` is the user-facing env selector (clean-room decision,
// E6S4). E12S3 note: GOLOCK_* are opt-in builtin REFERENCES now (WP
// E12S3) — a schema item named GOLOCK_* still shadows the builtin and
// stays unreserved; the reserved-namespace warning for `_GOLOCK_*`
// schema items lives in internal/load (E12S3).
var ReservedKeyPrefixes = []string{"__GOLOCK_", "_GOLOCK_"}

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
	BlobFormatVersion int    `json:"blobFormatVersion"`
	GolockVersion     string `json:"golockVersion"` // cli.Version at freeze time
	// BasePath is the project directory that Sources and
	// AbsentSourcePaths are relative to.
	BasePath string `json:"basePath"`
	// Sources lists the loaded files in merge order with their content
	// hashes (drift checking, E6S4).
	Sources []SourceRecord `json:"sources"`
	// AbsentSourcePaths lists candidate source files considered but NOT
	// present at freeze time; their later appearance is drift.
	AbsentSourcePaths []string                `json:"absentSourcePaths,omitempty"`
	Settings          Settings                `json:"settings"`
	Config            map[string]*ConfigEntry `json:"config"`
	Frozen            bool                    `json:"frozen"` // always true
}

// SourceRecord is one loaded source file.
type SourceRecord struct {
	// Path is relative to Document.BasePath; cleaned and absolute when
	// the file is not below basePath.
	Path string `json:"path"`
	// ContentHash is "sha256:" + the hex digest of the file content at
	// freeze time (E6S4 drift check); "" when the file could not be
	// re-read (a warning is emitted then).
	ContentHash string `json:"contentHash"`
}

// Settings are the load-time settings recorded in the document.
type Settings struct {
	CurrentEnv string `json:"currentEnv,omitempty"`
}

// ConfigEntry is one frozen item.
type ConfigEntry struct {
	// Value is the resolved value at freeze time; boot keys keep their
	// schema default (the runtime overrides boot values, E6S3).
	Value       string `json:"value"`
	IsSensitive bool   `json:"isSensitive"`
	// IsDynamic marks items with any `@dynamic` decorator; boot keys are
	// dynamic too (Boot carries the specifics).
	IsDynamic bool      `json:"isDynamic"`
	Source    string    `json:"source,omitempty"` // winning file, relative to BasePath
	Type      string    `json:"type,omitempty"`   // raw `@type` spec
	Boot      *BootSpec `json:"boot,omitempty"`
}

// BootSpec is the boot metadata of a `@dynamic=boot` key. At runtime
// (E6S3) the process.env value (set, even when empty) overrides the
// recorded default and is validated against Type/Required.
type BootSpec struct {
	Type     string   `json:"type"` // `@type` name; default "string"
	TypeArgs []string `json:"typeArgs,omitempty"`
	// Required is set by `@required` (bare or =true); the runtime then
	// requires a boot value.
	Required bool `json:"required"`
}

// Options carries the freeze pipeline inputs.
type Options struct {
	// Path is the data-source path (directory or file); "" selects the
	// working directory.
	Path string
	// Env is the `--env` fallback for @currentEnv.
	Env string
	// Version is recorded as Document.GolockVersion.
	Version string
	// ResolveOpts customizes the resolve engine (the CLI wires the
	// golock() resolver like load/run).
	ResolveOpts []resolve.Option
}

// Result is the outcome of [Run].
type Result struct {
	Doc *Document
	// Warnings collects non-fatal findings (load warnings and freeze
	// notes such as unhashable sources).
	Warnings []string
}

// Run executes the full freeze pipeline (WP E6S2): load, boot-key
// inspection (restriction violations fail as joined schema errors
// BEFORE any resolution, so a broken boot setup never triggers prompts
// or write-backs), resolution, sensitivity marking and document
// assembly. The input Config is read-only apart from the resolver's own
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

	insp, err := inspect(cfg)
	if err != nil {
		return nil, err
	}
	insp.version = opts.Version

	values, err := resolve.NewEngine(opts.ResolveOpts...).Resolve(cfg)
	// §6.2: resolve errors can quote raw values — scrub redactable
	// secrets from the message.
	if err != nil {
		return nil, scrubSecrets(cfg, err)
	}

	report := sensitivity.Analyze(cfg, sensitivity.Model{})
	// Single-file source: the file's directory is the base, the file
	// itself becomes a relative source.
	basePath, isDir := src.Path, src.Kind == load.KindDir
	if !isDir {
		basePath = filepath.Dir(src.Path)
	}
	res := &Result{Warnings: cfg.Warnings}
	res.Doc = buildDocument(basePath, isDir, cfg, values, insp, report, &res.Warnings)
	return res, nil
}

// buildDocument assembles the frozen document; warnings are appended to
// the slice pointed to by warnings.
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
		// WP E6S4: exclude @internal items and reserved golock-prefixed
		// keys from the document (§4.9 inspiration, clean-room).
		// (--filter exclusions are not a separate class yet: E3S5
		// follow-up; items removed by imports never reach cfg.Items.)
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
// check; an unhashable file yields an empty hash plus a warning — the
// freeze keeps going, the drift check degrades.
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

// absentSourcePaths lists candidate source files that were considered
// but did not exist at freeze time: the base auto-load files plus the
// current-env files when an env is selected. Only directory data sources
// have a candidate set; imported files always existed. Their later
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
			// Exists but was not loaded (e.g. another env's file): not
			// "absent".
			continue
		}
		out = append(out, toSlash(name))
	}
	return out
}

// relativeTo renders path relative to basePath; paths not below basePath
// (imports with `..`) are kept cleaned and absolute.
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

// toSlash cleans a path and normalizes it to slashes (the wire format is
// platform-independent).
func toSlash(p string) string {
	return filepath.ToSlash(filepath.Clean(p))
}

// scrubSecrets removes the raw values of redactable sensitive items from
// err's message (*** placeholder route, mirroring the load command's
// scrubbedError with res=nil: resolution failed, so only the raw values
// remain as scrubbing material).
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
