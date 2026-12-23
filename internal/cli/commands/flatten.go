package commands

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/load"
)

// The flatten command (WP E8S1, Funktionsanalyse §3.4 command table)
// flattens the `@import` graph STRUCTURALLY into one output directory:
// the schema and every imported file are copied into --out-dir with
// their @import paths rewritten so the graph still resolves within the
// out dir (build contexts, e.g. Docker, get one self-contained
// directory). There is NO value resolution and NO plugin execution —
// golock() placeholders, expansions and decorators ride through
// verbatim. (golock has no plugin system at all — decision D4, ADR
// 0003 — so the original's `--vendor-plugins` / "plugin pinning" is
// N/A here; the flag is deliberately omitted, not faked.)
//
// The graph walk reuses the load package's building blocks (the
// envspec parser via envspec.Parse and the data-source resolution via
// load.NewSource) and mirrors the load semantics (§5.7): @import is a
// ROOT decorator, paths resolve against the importing file (`~`,
// absolute, relative; a trailing `/` marks a directory target), and a
// directory target contributes its base files (flattenBaseFileOrder).
// It deliberately does NOT run load.Load itself, for two reasons:
//
//   - flatten is lenient where load is strict: a missing imported file
//     is a WARNING here (the import is left unchanged), while load
//     fails the whole load without allowMissing (E2S2);
//   - load.Load always loads `.env.local` and runs the currentEnv
//     early-resolve step (flag values); a structural flatten must skip
//     `.local` files (unless --include-local) and must not interpret
//     any value at all.
//
// Layout: files inside the project root keep their path relative to
// the root under the out dir; files OUTSIDE the project root are
// mirrored under `.env-imports/` inside the out dir, at the path
// relative to the common ancestor directory of root and file (this
// rule is deterministic and never yields `..`; a collision would take
// pathological root-privileged sibling files, see
// docs/tasks/E8S1.log.md). Base-file slots and directory targets are
// mapped by their GIVEN path (a symlinked `.env` keeps its `.env`
// slot); only dedup and cycle detection key off the canonical path.
// The run ends with a gitignoring hint for the artifact (flattened env
// files can contain secrets) — flatten never edits .gitignore itself.

// defaultFlattenOutDir is the default --out-dir, resolved against the
// data-source directory (the freeze command's artifact-default
// precedent: the artifact lands next to the source it came from).
const defaultFlattenOutDir = ".env-flat"

// flattenImportsDirName is the mirror directory (inside the out dir)
// for graph files that live outside the project root.
const flattenImportsDirName = ".env-imports"

// flattenBaseFileOrder mirrors load.baseFileOrder (unexported there):
// the base auto-load order of a directory data source, lowest
// precedence first. The directory-import walk uses the same order for
// deterministic discovery.
var flattenBaseFileOrder = []string{".env.schema", ".env", ".env.local"}

// importCallPrefix is the literal that starts a root import decorator
// call in the source text (`@import(`).
const importCallPrefix = "@import("

// FlattenArgs are the flags of the flatten command (WP E8S1).
type FlattenArgs struct {
	// Path is the data-source path: a directory (base auto-load) or a
	// single file. Empty selects the working directory.
	Path string `arg:"" optional:"" placeholder:"PATH" help:"Data source (directory or file). Defaults to the current directory."`
	// OutDir is the output directory of the flattened graph. Empty
	// selects <source-dir>/.env-flat.
	OutDir string `name:"out-dir" placeholder:"DIR" help:"Output directory for the flattened graph. Defaults to <source>/.env-flat."`
	// IncludeLocal includes `.local` files (e.g. `.env.local`) in the
	// flattened graph; without it they are skipped.
	IncludeLocal bool `name:"include-local" help:"Include .local files (e.g. .env.local) in the flattened graph."`
}

// NewFlattenCommand returns the flatten command (WP E8S1): it copies
// the @import graph structurally into --out-dir, rewriting the import
// paths so the graph resolves within the out dir. No value resolution,
// no plugin execution.
func NewFlattenCommand(stdout, stderr io.Writer) *cli.Command {
	return &cli.Command{
		Name: "flatten",
		Help: "Flatten the @import graph into one directory (structural; no value resolution).",
		Args: &FlattenArgs{},
		Run: func(args any) error {
			return runFlatten(args.(*FlattenArgs), stdout, stderr)
		},
	}
}

// runFlatten is the flatten command implementation.
func runFlatten(fa *FlattenArgs, stdout, stderr io.Writer) error {
	srcPath := fa.Path
	if srcPath == "" {
		srcPath = "."
	}
	src, err := load.NewSource(srcPath)
	if err != nil {
		return fmt.Errorf("flatten: %w", err)
	}
	rootBase := src.Path
	if src.Kind == load.KindFile {
		rootBase = filepath.Dir(src.Path)
	}
	root := flattenCanonicalPath(rootBase)

	outDir := fa.OutDir
	if outDir == "" {
		outDir = filepath.Join(rootBase, defaultFlattenOutDir)
	}
	outAbs, err := filepath.Abs(outDir)
	if err != nil {
		return fmt.Errorf("flatten: %s: %w", outDir, err)
	}
	if err := checkFlattenOutDir(outAbs, root, fa.OutDir); err != nil {
		return err
	}

	g := &flattenGraph{
		root:         root,
		includeLocal: fa.IncludeLocal,
		filesByCanon: make(map[string]*flattenFile),
		dirsByCanon:  make(map[string]*flattenDir),
	}
	w := &flattenWalker{g: g}
	if err := w.run(src); err != nil {
		return err
	}
	writer := &flattenWriter{g: g, outDir: outAbs, fileOut: map[string]string{}, dirOut: map[string]string{}}
	if err := writer.write(); err != nil {
		return err
	}

	for _, warning := range g.warnings {
		_, _ = fmt.Fprintf(stderr, "warning: %s\n", warning)
	}
	_, _ = fmt.Fprintf(stderr, "flatten: %d file(s), %d import(s) rewritten -> %s\n",
		len(g.files), writer.rewritten, flattenDisplayPath(outAbs))
	// Gitignoring hint (advisory; flatten never edits .gitignore): the
	// artifact can contain secrets, so it must not be committed.
	_, _ = fmt.Fprintf(stderr, "hint: add %q to .gitignore (the flattened directory can contain secrets)\n",
		flattenDisplayPath(outAbs)+"/")
	return nil
}

// checkFlattenOutDir validates the output directory before anything is
// written: it must not BE the project root (flatten would overwrite the
// source graph), and an existing non-empty directory is refused —
// stale artifacts would silently merge into a reload of the out dir,
// and flatten never deletes files it did not create.
func checkFlattenOutDir(outAbs, root, display string) error {
	// Canonicalize before comparing: an --out-dir that reaches the
	// root through a symlink must be refused as the root, not slip
	// past into the non-empty-directory check below.
	if flattenCanonicalPath(outAbs) == root {
		return fmt.Errorf("flatten: refusing to flatten into the project root (--out-dir %s)", display)
	}
	info, err := os.Stat(outAbs)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("flatten: %s: %w", display, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("flatten: --out-dir %s exists and is not a directory", display)
	}
	entries, err := os.ReadDir(outAbs)
	if err != nil {
		return fmt.Errorf("flatten: %s: %w", display, err)
	}
	if len(entries) > 0 {
		return fmt.Errorf("flatten: --out-dir %s already exists and is not empty; remove it or choose another directory", display)
	}
	return nil
}

// flattenFile is one file of the graph: the verbatim source content
// plus the import edges that start in it.
type flattenFile struct {
	// path is the absolute path as resolved (symlinks as given).
	path string
	// canon is the canonical (absolute, symlink-resolved) dedup key.
	canon string
	// slot is the absolute path of the BASE-FILE SLOT the file fills
	// (a run root or an imported directory's base file); it is empty
	// for explicit-import targets. The out-dir location derives from
	// the slot, not the canon, so a symlinked base file keeps its slot
	// name in the artifact (a reload discovers base files BY NAME).
	slot string
	// data is the verbatim source content (bytes; never interpreted).
	data []byte
	// mode is the source file's permission bits (preserved on copy).
	mode fs.FileMode
	// edges are the file's root @import call decorators, in source order.
	edges []*flattenEdge
}

// flattenDir is one directory import target of the graph (it
// contributes its base files and is mirrored/rewritten as a unit).
type flattenDir struct {
	canon string
	// slot is the absolute directory path as given (see
	// flattenFile.slot): the mirror location derives from it so the
	// mirrored directory and its base-file slots stay consistent when
	// the directory target is a symlink.
	slot string
}

// flattenEdge is one `@import(...)` edge of the graph: the decorator
// location plus the resolved target. Missing targets are warned and
// left unchanged; cycle edges are still rewritten (the artifact mirrors
// the source structure) but not followed.
type flattenEdge struct {
	// line is the 1-based source line of the decorator comment.
	line int
	// rawPath is the path argument as written (unquoted, trimmed).
	rawPath string
	// rawCall is the verbatim argument text of the `@import(...)` call
	// (envspec.DecoratorCall.Raw); it identifies the call in the source
	// line during rewriting.
	rawCall string
	// target is the resolved absolute target path (file or directory).
	target string
	// isDir marks a directory target (the rewritten path keeps the
	// trailing `/`).
	isDir bool
	// missing marks an import whose target does not exist (warned,
	// left unchanged in the artifact).
	missing bool
	// pathStart/pathEnd are the byte span of the path argument within
	// rawCall, and pathQuote its surrounding quote byte (' or ") — the
	// rewrite splices exactly this span.
	pathStart int
	pathEnd   int
	pathQuote byte
}

// flattenGraph is the structural @import graph of one flatten run.
type flattenGraph struct {
	// root is the canonical project root directory (the data-source
	// directory; for a file source, its parent).
	root string
	// includeLocal toggles the `.local` skip.
	includeLocal bool
	// files are the graph files in discovery order (roots first, then
	// imports depth-first in decorator order); dirs likewise.
	files []*flattenFile
	dirs  []*flattenDir
	// filesByCanon/dirsByCanon dedup by canonical path (diamonds and
	// shared subtrees are copied once).
	filesByCanon map[string]*flattenFile
	dirsByCanon  map[string]*flattenDir
	// warnings collects the non-fatal run warnings (missing imports,
	// cycles, skipped .local imports), in walk order.
	warnings []string
}

// warnf appends a formatted warning to the graph.
func (g *flattenGraph) warnf(format string, args ...any) {
	g.warnings = append(g.warnings, fmt.Sprintf(format, args...))
}

// flattenWalker walks the graph: it reads and parses each file,
// resolves its root @import edges and recurses into the targets. The
// stack holds the canonical paths of the files currently being walked
// (cycle detection).
type flattenWalker struct {
	g     *flattenGraph
	stack []string
}

// run walks the graph starting at the data source: a file source
// contributes just that file; a directory source contributes its base
// files in flattenBaseFileOrder (missing ones skipped).
func (w *flattenWalker) run(src *load.Source) error {
	var roots []string
	switch src.Kind {
	case load.KindFile:
		roots = []string{src.Path}
	case load.KindDir:
		for _, name := range flattenBaseFileOrder {
			p := filepath.Join(src.Path, name)
			if !flattenFileExists(p) {
				continue
			}
			if !w.g.includeLocal && flattenIsLocalBase(p) {
				// The skip keys off the CANONICAL name: a `.env`
				// symlink resolving to `.env.local` is still a `.local`
				// file. The skip stays silent for a literal `.local` base
				// name (by design), but a resolved `.local` behind a
				// non-`.local` name would vanish without a trace and
				// deserves a warning.
				if !strings.HasSuffix(name, ".local") {
					w.g.warnf("flatten: %s: .local file skipped (use --include-local)", flattenDisplayPath(p))
				}
				continue
			}
			roots = append(roots, p)
		}
	}
	for _, p := range roots {
		if err := w.visitFile(p, p); err != nil {
			return err
		}
	}
	return nil
}

// visitFile reads, parses and records one file, then processes its root
// @import edges (recursing into file targets). The caller has already
// checked the dedup/cycle conditions for import targets; roots are
// fresh by construction. slot names the base-file slot the file fills
// (the given path); it is empty for explicit-import targets.
func (w *flattenWalker) visitFile(path, slot string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("flatten: %s: %w", path, err)
	}
	canon := flattenCanonicalPath(abs)
	data, err := os.ReadFile(abs)
	if err != nil {
		return fmt.Errorf("flatten: %s: %w", abs, err)
	}
	file, err := envspec.Parse(string(data))
	if err != nil {
		return fmt.Errorf("flatten: %s: %w", abs, err)
	}
	ff := &flattenFile{path: abs, canon: canon, data: data, mode: 0o644}
	if slot != "" {
		if absSlot, slotErr := filepath.Abs(slot); slotErr == nil {
			ff.slot = absSlot
		}
	}
	if info, statErr := os.Stat(abs); statErr == nil {
		ff.mode = info.Mode().Perm()
	}
	w.g.filesByCanon[canon] = ff
	w.g.files = append(w.g.files, ff)

	w.stack = append(w.stack, canon)
	defer func() { w.stack = w.stack[:len(w.stack)-1] }()
	for _, d := range file.RootDecorators {
		// Only the call form of the root decorator is an import (the
		// load pipeline rejects other forms; flatten simply ignores
		// them — it does not validate).
		if d.Name != "import" || d.Kind != envspec.DecoratorCall {
			continue
		}
		if err := w.visitEdge(ff, d); err != nil {
			return err
		}
	}
	return nil
}

// visitEdge processes one root @import decorator of ff: parse the call,
// resolve the target, warn on the lenient cases and recurse into file
// targets. Every warning leaves the import line unchanged.
func (w *flattenWalker) visitEdge(ff *flattenFile, d *envspec.Decorator) error {
	call, err := parseFlattenImportCall(d.Raw)
	if err != nil {
		w.g.warnf("flatten: %s:%d: @import: %v; import left unchanged", ff.display(), d.Position.Line, err)
		return nil
	}
	if call.disabled {
		// enabled=false (literal): the load pipeline skips the import
		// structurally too; a key-reference enabled= cannot be judged
		// without value resolution and stays included (documented).
		return nil
	}
	target, dirHint, err := flattenResolveImportPath(ff.path, call.path)
	if err != nil {
		w.g.warnf("flatten: %s:%d: @import %q: %v; import left unchanged", ff.display(), d.Position.Line, call.path, err)
		return nil
	}
	info, statErr := os.Stat(target)
	switch {
	case statErr != nil:
		if os.IsNotExist(statErr) {
			// Missing imported file: a WARNING, not a hard error (the
			// acceptance criterion); the import is left unchanged, so
			// the artifact behaves like the source (still missing).
			w.g.warnf("flatten: %s:%d: @import %q: imported file is missing; import left unchanged",
				ff.display(), d.Position.Line, call.path)
			ff.edges = append(ff.edges, &flattenEdge{line: d.Position.Line, rawPath: call.path, rawCall: d.Raw, target: target, missing: true})
			return nil
		}
		w.g.warnf("flatten: %s:%d: @import %q: %v; import left unchanged", ff.display(), d.Position.Line, call.path, statErr)
		return nil
	case info.IsDir():
		return w.visitDirEdge(ff, d, call, target)
	case dirHint:
		// load fails on a trailing `/` that is not a directory; flatten
		// is lenient and treats the path as the file it is.
		w.g.warnf("flatten: %s:%d: @import %q: trailing '/' but path is not a directory; treated as file",
			ff.display(), d.Position.Line, call.path)
	}
	if !info.Mode().IsRegular() {
		w.g.warnf("flatten: %s:%d: @import %q: not a regular file or directory; import left unchanged",
			ff.display(), d.Position.Line, call.path)
		return nil
	}
	return w.visitFileEdge(ff, d, call, target)
}

// visitFileEdge records a file-target edge, applies the `.local` skip
// and the dedup/cycle checks and recurses into fresh targets.
func (w *flattenWalker) visitFileEdge(ff *flattenFile, d *envspec.Decorator, call *flattenImportCall, target string) error {
	tcanon := flattenCanonicalPath(target)
	edge := &flattenEdge{
		line:      d.Position.Line,
		rawPath:   call.path,
		rawCall:   d.Raw,
		target:    target,
		pathStart: call.pathStart,
		pathEnd:   call.pathEnd,
		pathQuote: call.pathQuote,
	}
	if !w.g.includeLocal && flattenIsLocalBase(target) {
		// `.local` files stay out of the artifact unless requested.
		// The gate keys off the CANONICAL name too: an alias symlink
		// resolving to `secrets.local` is still a `.local` file.
		// The base-file auto-load skip (e.g. `.env.local`) is silent by
		// design; an EXPLICIT import that vanishes deserves a trace.
		w.g.warnf("flatten: %s:%d: @import %q: .local file skipped (use --include-local); import left unchanged",
			ff.display(), d.Position.Line, call.path)
		return nil
	}
	if slices.Contains(w.stack, tcanon) {
		// Cycle: warn, but still record the edge for rewriting — the
		// artifact mirrors the source structure (reloading it fails on
		// the cycle exactly like the source does).
		w.g.warnf("flatten: %s:%d: @import %q: import cycle; import rewritten but not followed",
			ff.display(), d.Position.Line, call.path)
		ff.edges = append(ff.edges, edge)
		return nil
	}
	if _, seen := w.g.filesByCanon[tcanon]; seen {
		// Diamond: the file is already in the graph; the edge is still
		// rewritten so the duplicate resolves within the out dir.
		ff.edges = append(ff.edges, edge)
		return nil
	}
	ff.edges = append(ff.edges, edge)
	return w.visitFile(target, "")
}

// visitDirEdge records a directory-target edge and recurses into the
// directory's base files (flattenBaseFileOrder; `.local` files subject
// to the skip). The directory itself is mirrored/rewritten as a unit,
// even when it contributes no files (an empty mirror still resolves on
// reload).
func (w *flattenWalker) visitDirEdge(ff *flattenFile, d *envspec.Decorator, call *flattenImportCall, target string) error {
	tcanon := flattenCanonicalPath(target)
	if _, ok := w.g.dirsByCanon[tcanon]; !ok {
		nd := &flattenDir{canon: tcanon, slot: target}
		w.g.dirsByCanon[tcanon] = nd
		w.g.dirs = append(w.g.dirs, nd)
	}
	edge := &flattenEdge{
		line:      d.Position.Line,
		rawPath:   call.path,
		rawCall:   d.Raw,
		target:    target,
		isDir:     true,
		pathStart: call.pathStart,
		pathEnd:   call.pathEnd,
		pathQuote: call.pathQuote,
	}
	ff.edges = append(ff.edges, edge)
	w.stack = append(w.stack, tcanon)
	defer func() { w.stack = w.stack[:len(w.stack)-1] }()
	for _, name := range flattenBaseFileOrder {
		p := filepath.Join(target, name)
		if !flattenFileExists(p) {
			continue
		}
		pcanon := flattenCanonicalPath(p)
		if !w.g.includeLocal && flattenIsLocalBase(p) {
			// Canonical-name gate (like the run-root skip): a literal
			// `.local` base name stays skipped silently, a symlink
			// resolving to one gets a trace.
			if !strings.HasSuffix(name, ".local") {
				w.g.warnf("flatten: %s: .local file skipped (use --include-local)", flattenDisplayPath(p))
			}
			continue
		}
		if _, seen := w.g.filesByCanon[pcanon]; seen {
			continue
		}
		if slices.Contains(w.stack, pcanon) {
			continue // a cycle through the directory; the file edges carry the rewrite
		}
		if err := w.visitFile(p, p); err != nil {
			return err
		}
	}
	return nil
}

// display renders the file path for messages (project-root relative
// when inside the root).
func (f *flattenFile) display() string {
	return flattenDisplayPath(f.path)
}

// flattenImportCall is the parsed simple form of one root
// `@import(...)` call, as far as the structural flatten needs it (the
// load pipeline's full option semantics — pick/omit selectors, enabled
// expressions — are key-level, not structural, and stay ignored here).
type flattenImportCall struct {
	// path is the raw (unquoted) import path argument.
	path string
	// pathStart/pathEnd are the byte span of the path argument within
	// the call's raw arguments; pathQuote its surrounding quote byte
	// (' or ") or 0 when bare. The rewrite splices exactly this span.
	pathStart int
	pathEnd   int
	pathQuote byte
	// disabled is set when `enabled=false` (literal) skips the import.
	disabled bool
}

// parseFlattenImportCall parses the arguments of an `@import(...)` call
// (raw = envspec.DecoratorCall.Raw) far enough to find the path
// argument and its literal enabled= gate. It mirrors the load
// pipeline's argument grammar (a path is the first bare argument that
// is not a known bare option; bare key tokens behind pick=/omit=
// continue those lists).
func parseFlattenImportCall(raw string) (*flattenImportCall, error) {
	chunks, err := splitTopLevelSpans(raw, ',')
	if err != nil {
		return nil, err
	}
	call := &flattenImportCall{}
	var listContinuation bool
	seenPath := false
	for _, chunk := range chunks {
		chunkText := raw[chunk.start:chunk.end]
		text := strings.TrimSpace(chunkText)
		if text == "" {
			continue
		}
		// The span of the trimmed text within raw (leading spaces/tabs
		// are excluded so the rewrite splices exactly the argument).
		lead := len(chunkText) - len(strings.TrimLeft(chunkText, " \t"))
		start := chunk.start + lead
		end := start + len(text)
		key, val, hasVal := splitTopLevelKV(raw[start:end])
		if hasVal {
			listContinuation = false
			switch strings.ToLower(strings.TrimSpace(key)) {
			case "pick", "omit":
				// Bare key tokens behind pick=/omit= continue the
				// list (simple key-list form).
				listContinuation = true
			case "enabled":
				if isLiteralFalseValue(val) {
					call.disabled = true
				}
			}
			continue
		}
		name := unquoteFlatten(text)
		switch strings.ToLower(name) {
		case "allowmissing", "enabled":
			listContinuation = false
			continue
		}
		if listContinuation && isFlattenKeyToken(name) {
			continue
		}
		if seenPath {
			return nil, fmt.Errorf("unexpected argument %q", text)
		}
		call.path = name
		call.pathStart, call.pathEnd = start, end
		if q := flattenQuoteByte(text); q != 0 {
			call.pathQuote = q
		}
		seenPath = true
		listContinuation = false
	}
	if !seenPath || call.path == "" {
		return nil, errors.New("missing import path argument")
	}
	return call, nil
}

// textSpan is a byte span within a larger text.
type textSpan struct{ start, end int }

// splitTopLevelSpans splits s at separators that are not inside quotes
// or nested (), [] or {} and returns the spans of the chunks (the
// separators themselves are dropped). It mirrors the load pipeline's
// argument splitting, but keeps spans so a caller can rewrite one
// chunk in place.
func splitTopLevelSpans(s string, sep byte) ([]textSpan, error) {
	var (
		spans []textSpan
		depth int
		quote byte
		start int
	)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			depth--
			if depth < 0 {
				return nil, fmt.Errorf("unbalanced %q in arguments", c)
			}
		case c == sep && depth == 0:
			spans = append(spans, textSpan{start: start, end: i})
			start = i + 1
		}
	}
	if quote != 0 {
		return nil, errors.New("unterminated quote in arguments")
	}
	if depth != 0 {
		return nil, errors.New("unbalanced bracket in arguments")
	}
	return append(spans, textSpan{start: start, end: len(s)}), nil
}

// splitTopLevelKV splits `key=value` at the first `=` outside quotes
// and returns the raw key and value parts.
func splitTopLevelKV(s string) (key, val string, ok bool) {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '=':
			return s[:i], s[i+1:], true
		}
	}
	return "", "", false
}

// unquoteFlatten strips one layer of matching surrounding single/double
// quotes.
func unquoteFlatten(s string) string {
	if q := flattenQuoteByte(s); q != 0 {
		return s[1 : len(s)-1]
	}
	return s
}

// flattenQuoteByte returns the quote byte when s is wrapped in one
// layer of matching single/double quotes, else 0.
func flattenQuoteByte(s string) byte {
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[0] == s[len(s)-1] {
		return s[0]
	}
	return 0
}

// isFlattenKeyToken reports whether s is a bare key-like token
// (letters, digits, underscore; non-empty).
func isFlattenKeyToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
		default:
			return false
		}
	}
	return true
}

// isLiteralFalseValue reports whether a raw enabled= value is the
// literal `false` (quotes and case insensitive).
func isLiteralFalseValue(val string) bool {
	return strings.ToLower(strings.TrimSpace(unquoteFlatten(strings.TrimSpace(val)))) == "false"
}

// flattenResolveImportPath resolves an @import path argument, mirroring
// the load pipeline (§5.7): `~`/`~/...` expand to the user's home
// directory, absolute paths are used as-is, relative paths resolve
// against the directory of the importing file. The second result
// reports whether the argument carried a trailing `/` (directory hint).
func flattenResolveImportPath(importerFile, raw string) (string, bool, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", false, errors.New("empty import path")
	}
	dirHint := strings.HasSuffix(p, "/") || strings.HasSuffix(p, string(os.PathSeparator))
	switch {
	case p == "~" || strings.HasPrefix(p, "~/"):
		home, err := os.UserHomeDir()
		if err != nil {
			return "", false, fmt.Errorf("cannot expand '~': %w", err)
		}
		if p == "~" {
			return home, true, nil
		}
		return filepath.Join(home, p[2:]), dirHint, nil
	case filepath.IsAbs(p):
		return filepath.Clean(p), dirHint, nil
	default:
		return filepath.Join(filepath.Dir(importerFile), p), dirHint, nil
	}
}

// flattenCanonicalPath returns the absolute, symlink-resolved path used
// for dedup and cycle detection (consistent with the load pipeline's
// canonicalPath; unresolvable inputs fall back to the cleaned path).
func flattenCanonicalPath(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = filepath.Clean(path)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved
	}
	return abs
}

// flattenIsLocalBase reports whether path — with symlinks resolved —
// names a `.local` file: the `.local` skip keys off the canonical name
// so a symlink cannot smuggle a local file into the artifact.
func flattenIsLocalBase(path string) bool {
	return strings.HasSuffix(filepath.Base(flattenCanonicalPath(path)), ".local")
}

// flattenFileExists reports whether path names an existing regular
// file (symlinks are followed, like the load pipeline).
func flattenFileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// flattenDisplayPath renders an absolute path for messages: relative to
// the working directory when inside it, absolute otherwise.
func flattenDisplayPath(path string) string {
	cwd, err := os.Getwd()
	if err == nil && flattenIsUnder(cwd, path) {
		if rel, err := filepath.Rel(cwd, path); err == nil {
			return filepath.ToSlash(rel)
		}
	}
	return filepath.ToSlash(path)
}

// flattenIsUnder reports whether target is base itself or lives inside
// it (both paths must be of the same shape, e.g. absolute).
func flattenIsUnder(base, target string) bool {
	rel, err := filepath.Rel(base, target)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

// flattenWriter copies the graph into the out dir and rewrites the
// @import paths.
type flattenWriter struct {
	g      *flattenGraph
	outDir string // absolute
	// fileOut/dirOut map canonical paths to their out-dir locations.
	fileOut map[string]string
	dirOut  map[string]string
	// rewritten counts the import edges actually spliced.
	rewritten int
}

// write copies every graph file (and creates every mirrored directory)
// into the out dir, rewriting the import paths on the way.
func (w *flattenWriter) write() error {
	if err := os.MkdirAll(w.outDir, 0o755); err != nil {
		return fmt.Errorf("flatten: create %s: %w", flattenDisplayPath(w.outDir), err)
	}
	for _, f := range w.g.files {
		w.fileOut[f.canon] = w.outPathForSlot(f.slot, f.canon)
	}
	for _, d := range w.g.dirs {
		w.dirOut[d.canon] = w.outPathForSlot(d.slot, d.canon)
	}
	// Directories first: an empty mirror must exist even when the
	// directory contributes no files (a rewritten directory import
	// still resolves on reload).
	for _, d := range w.g.dirs {
		if err := os.MkdirAll(w.dirOut[d.canon], 0o755); err != nil {
			return fmt.Errorf("flatten: create %s: %w", flattenDisplayPath(w.dirOut[d.canon]), err)
		}
	}
	for _, f := range w.g.files {
		out := w.fileOut[f.canon]
		data := f.data
		if len(f.edges) > 0 {
			rewritten, err := w.rewriteFile(f)
			if err != nil {
				return err
			}
			data = rewritten
		}
		if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
			return fmt.Errorf("flatten: create %s: %w", filepath.Dir(out), err)
		}
		if err := os.WriteFile(out, data, f.mode); err != nil {
			return fmt.Errorf("flatten: write %s: %w", flattenDisplayPath(out), err)
		}
	}
	return nil
}

// outPathForSlot maps a graph element (file or directory) to its
// out-dir location: the SLOT path (the element as given, when it is a
// base-file slot / directory target and lives inside the project root)
// decides the location, so a symlinked base file keeps its slot name
// in the artifact; the canonical path is the dedup/identity key and
// the fallback for slots outside the root.
func (w *flattenWriter) outPathForSlot(slot, canon string) string {
	if slot != "" && flattenIsUnder(w.g.root, slot) {
		if rel, err := filepath.Rel(w.g.root, slot); err == nil {
			return filepath.Join(w.outDir, rel)
		}
	}
	return w.outPathFor(canon)
}

// outPathFor maps a canonical path to its location under the out dir:
// inside the project root the path relative to the root is kept (the
// relative structure is what makes the rewritten imports resolve);
// outside the root the file is mirrored under `.env-imports/` at its
// path relative to the common ancestor of root and path.
func (w *flattenWriter) outPathFor(canon string) string {
	if flattenIsUnder(w.g.root, canon) {
		rel, err := filepath.Rel(w.g.root, canon)
		if err == nil {
			return filepath.Join(w.outDir, rel)
		}
	}
	ancestor := flattenCommonAncestor(w.g.root, canon)
	rel, err := filepath.Rel(ancestor, canon)
	if err != nil {
		// Defensive: the common ancestor is a component-wise prefix of
		// canon, so Rel cannot fail for absolute paths; the fallback
		// keeps the mapping total anyway.
		return filepath.Join(w.outDir, flattenImportsDirName, strings.TrimPrefix(canon, "/"))
	}
	return filepath.Join(w.outDir, flattenImportsDirName, rel)
}

// flattenCommonAncestor returns the deepest directory that contains
// both a and b (both must be absolute, cleaned paths).
func flattenCommonAncestor(a, b string) string {
	as := strings.Split(a, string(os.PathSeparator))
	bs := strings.Split(b, string(os.PathSeparator))
	n := min(len(as), len(bs))
	i := 0
	for i < n && as[i] == bs[i] {
		i++
	}
	if i <= 1 {
		// The only shared component (if any) is the empty leading
		// element of an absolute path: the deepest shared directory is
		// the filesystem root. (Normalizing i==1 to "/" keeps the
		// result a usable directory — Rel("") would fail.)
		return string(os.PathSeparator)
	}
	return strings.Join(as[:i], string(os.PathSeparator))
}

// rewriteFile splices the rewritten import paths into the file's source
// text and returns the result. Everything except the path arguments of
// the recorded edges is preserved byte-for-byte (comments, values,
// decorators, line endings — flatten resolves nothing and reformats
// nothing).
func (w *flattenWriter) rewriteFile(f *flattenFile) ([]byte, error) {
	lines := strings.Split(string(f.data), "\n")
	byLine := make(map[int][]*flattenEdge)
	for _, e := range f.edges {
		byLine[e.line] = append(byLine[e.line], e)
	}
	lineNos := make([]int, 0, len(byLine))
	for n := range byLine {
		lineNos = append(lineNos, n)
	}
	slices.Sort(lineNos)
	for _, lineNo := range lineNos {
		idx := lineNo - 1
		if idx < 0 || idx >= len(lines) {
			w.g.warnf("flatten: %s:%d: @import: source line not found; import left unchanged", f.display(), lineNo)
			continue
		}
		line := lines[idx]
		search := 0
		for _, e := range byLine[lineNo] {
			if e.missing {
				continue // left unchanged by design (warning at walk time)
			}
			rawStart, ok := locateFlattenImportCall(line, search, e.rawCall)
			if !ok {
				w.g.warnf("flatten: %s:%d: @import %q: could not locate the call in the source line; import left unchanged",
					f.display(), lineNo, e.rawPath)
				continue
			}
			newPath, err := w.rewrittenImportPath(f, e)
			if err != nil {
				return nil, err
			}
			repl := formatFlattenImportPath(newPath, e.pathQuote)
			start := rawStart + e.pathStart
			end := rawStart + e.pathEnd
			line = line[:start] + repl + line[end:]
			lines[idx] = line
			search = start + len(repl)
			w.rewritten++
		}
	}
	return []byte(strings.Join(lines, "\n")), nil
}

// locateFlattenImportCall finds the next `@import(` occurrence at or
// after from whose call arguments match rawCall (the verbatim text the
// walker parsed). It returns the byte offset just behind the `(`. The
// call extent mirrors the decorator parser: the arguments run to the
// LAST `)` of the line.
func locateFlattenImportCall(line string, from int, rawCall string) (rawStart int, ok bool) {
	last := strings.LastIndexByte(line, ')')
	for i := from; i >= 0; {
		rel := strings.Index(line[i:], importCallPrefix)
		if rel < 0 {
			return 0, false
		}
		at := i + rel
		rawStart = at + len(importCallPrefix)
		if last >= rawStart && line[rawStart:last] == rawCall {
			return rawStart, true
		}
		i = at + 1
	}
	return 0, false
}

// rewrittenImportPath computes the new (importer-relative) import path
// for edge e: the path from the importing file's out-dir location to
// the target's out-dir location, `./`-prefixed when it does not climb
// out, with the trailing `/` kept for directory targets.
func (w *flattenWriter) rewrittenImportPath(f *flattenFile, e *flattenEdge) (string, error) {
	fromDir := filepath.Dir(w.fileOut[f.canon])
	tcanon := flattenCanonicalPath(e.target)
	var to string
	if e.isDir {
		to = w.dirOut[tcanon]
	} else {
		to = w.fileOut[tcanon]
	}
	rel, err := filepath.Rel(fromDir, to)
	if err != nil {
		return "", fmt.Errorf("flatten: %s: import path %q: %w", f.display(), e.rawPath, err)
	}
	s := filepath.ToSlash(rel)
	// `./`-prefix everything that does not climb out (a plain name is
	// a relative import per §5.7; dotted names like `.env-imports/...`
	// are NOT relative climbs and still get the prefix).
	if s != "." && s != ".." && !strings.HasPrefix(s, "../") {
		s = "./" + s
	}
	if e.isDir {
		s += "/"
	}
	return s, nil
}

// formatFlattenImportPath renders a rewritten path for the source text:
// a quoted argument stays quoted (same quote byte), a bare argument is
// quoted as soon as the new path is no longer safely bare (spaces,
// commas, `=`, parentheses, quotes, non-ASCII names — a bare `=` would
// turn the argument into a key=value option on reload).
func formatFlattenImportPath(path string, quote byte) string {
	if quote != 0 {
		return string(quote) + path + string(quote)
	}
	for i := 0; i < len(path); i++ {
		c := path[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '_', c == '.', c == '-', c == '/':
		default:
			return `"` + path + `"`
		}
	}
	return path
}
