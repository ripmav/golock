// Package migrate converts a varlock project directory into the golock
// format (WP E13S1): a one-time, in-place conversion with dry-run,
// mediated re-encryption of varlock("local:…") values (or re-entry
// marks) and a verification pass that mirrors `golock load` before the
// converted files are committed.
//
// The varlock side is read-only and behavioral-inspiration only (ADR
// 0002 clean-room): no varlock code is copied, no varlock support leaks
// into internal/envspec or internal/load. The golock grammar is never
// loosened — input the golock parser cannot express is either converted
// by the dedicated varlock reader (varlockread.go) or a hard error
// listing file:line; syntax golock cannot express fails loudly, never
// silently drops.
package migrate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/ripmav/golock/internal/encryption"
	"github.com/ripmav/golock/internal/envspec"
)

// Options configures one migration run.
type Options struct {
	// Dir is the varlock project directory; empty selects ".".
	Dir string
	// DryRun reports every planned change without writing anything.
	DryRun bool
	// Decryptor mediates varlock("local:…") decryption; nil selects the
	// varlock CLI decryptor (CLIDecryptor) for the project directory.
	Decryptor Decryptor
	// Store is the golock key store for re-encryption; nil selects
	// encryption.NewStore(). A store without the default key makes
	// every encrypted value a re-entry mark (criterion 2).
	Store *encryption.Store
}

// Action classifies one planned or applied change.
type Action string

const (
	// ActionReEncrypt replaced a varlock("local:…") value with a
	// golock("local:…") value re-encrypted for the golock key store.
	ActionReEncrypt Action = "re-encrypt"
	// ActionMark emptied a varlock("local:…") value and inserted the
	// `# TODO(golock-migrate): re-encrypt` comment.
	ActionMark Action = "mark"
	// ActionPlaceholder renamed a varlock(prompt) placeholder to
	// golock(prompt), preserving the prompt bytes.
	ActionPlaceholder Action = "placeholder"
	// ActionRenameRefs rewrote VARLOCK_*/_VARLOCK_* builtin references
	// to GOLOCK_*/_GOLOCK_* (D9 naming).
	ActionRenameRefs Action = "rename"
	// ActionTripleQuote rewrote a multi-line quoted value into the
	// golock triple-quoted form (semantics preserved).
	ActionTripleQuote Action = "triple-quote"
)

// Change is one planned or applied change of a migration run.
type Change struct {
	// File is the file name relative to the project directory.
	File string
	// Key is the item key; empty for file-level changes.
	Key string
	// Line is the 1-based source line of the item (0 when unknown).
	Line int
	// Action classifies the change.
	Action Action
	// Detail is the human-readable description (stdout report line).
	Detail string
}

// MarkedItem is an encrypted value that could not be re-encrypted and
// was marked for re-entry (criterion 2): the value is empty and carries
// the `# TODO(golock-migrate): re-encrypt` comment.
type MarkedItem struct {
	// File is the file name relative to the project directory.
	File string
	// Key is the item key named by the TODO comment.
	Key string
	// Line is the 1-based source line of the item.
	Line int
	// Required reports whether the item carries an explicit
	// @required decorator (the follow-up report distinguishes them).
	Required bool
	// Reason explains why the value could not be re-encrypted.
	Reason string
}

// Result is the outcome of one migration run.
type Result struct {
	// Dir is the migrated project directory (as resolved).
	Dir string
	// DryRun echoes Options.DryRun.
	DryRun bool
	// Files lists the converted file names (sorted); empty when no
	// file needed a change.
	Files []string
	// Changes lists every planned (dry-run) or applied change, ordered
	// by file then source line.
	Changes []Change
	// Marked lists the items marked for re-entry.
	Marked []MarkedItem
	// Warnings carries the non-fatal findings (marks, placeholders,
	// skipped files, missing key/CLI) for the stderr report.
	Warnings []string
	// Written reports whether files were written (false in dry-run).
	Written bool
}

// sourceFile is one in-scope project file through the pipeline.
type sourceFile struct {
	name string
	path string
	data []byte
	ast  *envspec.File
	conv *fileConversion
}

// Run converts the varlock project at opts.Dir in place (WP E13S1):
// read-only parse → convert in memory → verify (mirrors `golock load`,
// with the recorded criterion-3 interpretation: errors on marked or
// placeholder items are tolerated and reported) → temp files → rename.
// A conversion or verification failure leaves every original file
// untouched; a dry-run writes nothing at all.
func Run(ctx context.Context, opts Options) (*Result, error) {
	dir := opts.Dir
	if dir == "" {
		dir = "."
	}
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("migrate: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("migrate: %s: not a directory", dir)
	}
	if opts.Decryptor == nil {
		opts.Decryptor = &CLIDecryptor{Dir: dir}
	}

	res := &Result{Dir: dir, DryRun: opts.DryRun}
	store := opts.Store
	if store == nil {
		store, err = encryption.NewStore()
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf(
				"key store unavailable (%v): encrypted values will be marked for re-entry", err))
			store = nil
		}
	}
	// Re-encryption needs the default key pair; without it every
	// encrypted value becomes a re-entry mark (criterion 2).
	var keyPair *encryption.KeyPair
	noKeyReason := fmt.Sprintf("no key %q in the key store (run 'golock generate-key')", encryption.DefaultKeyID)
	if store != nil {
		kp, kerr := store.Load(encryption.DefaultKeyID)
		switch {
		case kerr == nil:
			keyPair = kp
		case errors.Is(kerr, encryption.ErrKeyNotFound):
			// Summarized once after the convert pass.
		default:
			res.Warnings = append(res.Warnings, fmt.Sprintf(
				"key store: %v: encrypted values will be marked for re-entry", kerr))
		}
	}

	metas, err := discover(dir)
	if err != nil {
		return nil, err
	}
	var parsed []*sourceFile
	for _, m := range metas {
		if m.skipped {
			res.Warnings = append(res.Warnings, fmt.Sprintf("%s: skipped (%s class — not auto-loaded)",
				m.name, m.class))
			continue
		}
		data, rerr := os.ReadFile(m.path)
		if rerr != nil {
			return nil, fmt.Errorf("migrate: %w", rerr)
		}
		ast, perr := parseProjectFile(m.name, data)
		if perr != nil {
			return nil, perr
		}
		parsed = append(parsed, &sourceFile{name: m.name, path: m.path, data: data, ast: ast})
	}

	// Varlock CLI mediation resolves by key; a key encrypted in more
	// than one file cannot be mediated unambiguously and is marked for
	// per-file re-entry instead.
	encFileCount := map[string]map[string]bool{}
	for _, sf := range parsed {
		for _, it := range items(sf.ast) {
			if isEncryptedVarlockValue(it.Value) {
				if encFileCount[it.Key] == nil {
					encFileCount[it.Key] = map[string]bool{}
				}
				encFileCount[it.Key][sf.name] = true
			}
		}
	}

	cv := &converter{
		decryptor:    opts.Decryptor,
		keyPair:      keyPair,
		noKeyReason:  noKeyReason,
		encFileCount: encFileCount,
	}
	for _, sf := range parsed {
		fc, cerr := convertFile(ctx, sf, cv)
		if cerr != nil {
			return nil, cerr
		}
		sf.conv = fc
		res.Changes = append(res.Changes, fc.changes...)
		res.Marked = append(res.Marked, fc.marks...)
		if fc.changed {
			res.Files = append(res.Files, sf.name)
		}
	}
	slices.SortFunc(res.Changes, func(a, b Change) int {
		if c := strings.Compare(a.File, b.File); c != 0 {
			return c
		}
		return a.Line - b.Line
	})
	slices.SortFunc(res.Marked, func(a, b MarkedItem) int {
		if c := strings.Compare(a.File, b.File); c != 0 {
			return c
		}
		return a.Line - b.Line
	})

	// Re-entry marks and placeholders are reported prominently — the
	// recorded criterion-3 interpretation tolerates their load errors.
	noKeyMarks, cliMarks := 0, 0
	for _, m := range res.Marked {
		if m.Required {
			res.Warnings = append(res.Warnings, fmt.Sprintf(
				"@required item %s (%s) is marked for re-entry — follow-up: run 'golock encrypt' (stdin or prompt), then replace the empty value with the printed golock(\"local:<base64>\") text",
				m.Key, m.File))
		} else {
			res.Warnings = append(res.Warnings, fmt.Sprintf("%s (%s): marked for re-entry (%s)", m.Key, m.File, m.Reason))
		}
		switch m.Reason {
		case noKeyReason:
			noKeyMarks++
		case reasonCLIMissing:
			cliMarks++
		}
	}
	if noKeyMarks > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf(
			"no key %q in the key store — run 'golock generate-key' before the next migration; the %d marked value(s) need manual re-entry (docs/migration-from-varlock.md)",
			encryption.DefaultKeyID, noKeyMarks))
	}
	if cliMarks > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf(
			"varlock CLI not found on PATH — %d value(s) marked for re-entry (mediation unavailable)", cliMarks))
	}
	for _, sf := range parsed {
		for _, key := range sf.conv.placeholders {
			res.Warnings = append(res.Warnings, fmt.Sprintf(
				"%s (%s): golock(prompt) placeholder — 'golock load' prompts for the value (then encrypts and writes it back)",
				key, sf.name))
		}
	}

	// Verification: the converted content must pass the same load +
	// resolve pipeline as `golock load` (criterion 3), in memory — the
	// same code path serves dry-run and real run, and nothing is
	// written before it passes.
	//
	// Tolerance is gated on the merge winner: a key is tolerated only
	// when the item winning the merge for it (load precedence: later
	// files win; within a file, the later item wins) is itself a
	// converted mark or placeholder — a hard error on a same-key item
	// from any other position must surface (E13S1 bug review 1).
	order := mergeOrder(parsed)
	byName := make(map[string]*sourceFile, len(parsed))
	for _, sf := range parsed {
		byName[sf.name] = sf
	}
	tolerated := map[string]bool{}
	for _, name := range order {
		sf := byName[name]
		for _, it := range items(sf.ast) {
			if sf.conv.convertedItems[it] {
				tolerated[it.Key] = true
			} else {
				delete(tolerated, it.Key)
			}
		}
	}
	verifyContents := map[string][]byte{}
	commitContents := map[string][]byte{}
	modes := map[string]os.FileMode{}
	for _, sf := range parsed {
		if sf.conv.changed {
			verifyContents[sf.name] = sf.conv.converted
			commitContents[sf.name] = sf.conv.converted
			fi, serr := os.Stat(sf.path)
			if serr != nil {
				return nil, fmt.Errorf("migrate: %w", serr)
			}
			modes[sf.name] = fi.Mode().Perm()
		} else {
			verifyContents[sf.name] = sf.data
		}
	}
	if err := verify(dir, verifyContents, order, store, tolerated); err != nil {
		return nil, err
	}

	if opts.DryRun {
		return res, nil
	}
	if err := commitFiles(dir, commitContents, modes); err != nil {
		return nil, err
	}
	res.Written = true
	return res, nil
}

// mergeOrder returns file names in load-precedence order: the base
// auto-load files first (mirroring load's base order), then every
// remaining file sorted by name — the merge order of the in-memory
// verification config.
func mergeOrder(files []*sourceFile) []string {
	base := []string{".env.schema", ".env", ".env.local"}
	byName := make(map[string]bool, len(files))
	for _, sf := range files {
		byName[sf.name] = true
	}
	order := make([]string, 0, len(files))
	for _, name := range base {
		if byName[name] {
			order = append(order, name)
		}
	}
	var rest []string
	for _, sf := range files {
		if !slices.Contains(base, sf.name) {
			rest = append(rest, sf.name)
		}
	}
	slices.Sort(rest)
	return append(order, rest...)
}
