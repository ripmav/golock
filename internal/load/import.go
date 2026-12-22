package load

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ripmav/golock/internal/envspec"
)

// WP E2S2: @import root-decorator resolution.
//
// @import is a ROOT decorator (docs/varlock-functional-analysis.md §4.7
// "Schema-Komposition" table; see Task-Log E2S2 step 0): it lives in a
// file's header, i.e. envspec.File.RootDecorators, and is exposed via
// Config.RootDecorators. Import paths resolve relative to the importing
// FILE. Item-level `@import` (ConfigItem.Decorators) is not supported and
// silently ignored.
//
// Scope (docs/tasks/E2S2.md): path resolution (file or directory with
// trailing `/`, `~` home expansion), allowMissing (+ warning), simple
// pick/omit key lists, simple enabled= (literal / truthy key reference —
// shortcut: full expression evaluation is E2S4), precedence (imported <
// importing file; later import > earlier import), cycle detection with
// the import chain in the error, and diamond dedup on canonical
// (absolute, symlink-resolved) source paths.
//
// shortcut: pick/omit use the simple key-list form (comma-separated
// keys, optionally quoted as one string). The full selector language
// (shared with --filter/codegen) is a follow-up thread.

// importDecorator is the parsed simple form of one `@import(...)` call.
type importDecorator struct {
	// path is the raw (unquoted) import path argument.
	path string
	// allowMissing skips the import with a warning when the path is
	// missing, instead of failing the load.
	allowMissing bool
	// pick keeps only these keys of the imported content; omit drops
	// these keys. They cannot be combined (§5.7 inspiration).
	pick    []string
	hasPick bool
	omit    []string
	hasOmit bool
	// enabled gates the import (simple form, see enabledSpec).
	enabled enabledSpec
}

// enabledSpec is the simple `enabled=` form (WP E2S2 scope item 4).
//
// shortcut: only `true`/`false` literals and a truthy check against a
// referenced key (`$KEY` or bare `KEY`) are supported; full boolean
// expression evaluation is E2S4 (resolution engine).
type enabledSpec struct {
	// set is false when no enabled= option was given (import enabled).
	set bool
	// literal is the boolean value when key is empty.
	literal bool
	// key, when non-empty, names a config key whose value is checked
	// for truthiness against the items merged so far. A missing key
	// counts as falsy (import skipped).
	key string
}

// resolveAllImports is the body of the processImports hook (WP E2S2
// scope item 8): every loaded file's @import decorators are processed,
// oldest file first (merge order); each file's imported content is
// merged UNDER that file's own items.
func resolveAllImports(cfg *Config) error {
	r := &importResolver{
		cfg:       cfg,
		loaded:    make(map[string]*loadedSource),
		seenFiles: make(map[string]bool),
	}
	for _, f := range cfg.Files {
		r.seenFiles[f] = true
	}
	for _, path := range cfg.Files {
		decs := cfg.RootDecorators[path]
		hasImport := false
		for _, d := range decs {
			if d.Name == "import" {
				hasImport = true
				break
			}
		}
		if !hasImport {
			continue
		}
		if err := r.processFileImports(path, decs); err != nil {
			return err
		}
	}
	return nil
}

// importResolver carries the state of one resolveAllImports run.
type importResolver struct {
	cfg *Config
	// loaded maps a canonical import-target path to its UNFILTERED
	// parsed content (own items + root decorators; file targets) or to
	// its existing base-file list (directory targets). It implements
	// diamond dedup: each source is parsed exactly once (§5.3 dedup
	// covers the load). Edge pick/omit filters are applied fresh on
	// every edge and never stored, so sibling edges cannot inherit each
	// other's filter — filter intersection is only along one import
	// chain, never between sibling edges of a diamond.
	loaded map[string]*loadedSource
	// stack holds the canonical paths of the files whose imports are
	// currently being resolved (outermost importing file first); it
	// implements cycle detection.
	stack []string
	// seenFiles tracks paths already recorded in cfg.Files (dedup of
	// the merge-order file list).
	seenFiles map[string]bool
}

// importResult is the resolved content of one import edge: the target's
// own items (filtered by the edge's filter) plus the (recursively
// resolved) items of its imports.
type importResult struct {
	// items are in merge order; a later item wins per key.
	items []*Item
	// files lists all parsed files of the subgraph, unique, in
	// resolution order (dedup observability).
	files []string
}

// loadedSource is the UNFILTERED parsed content of one import target
// (file or directory), cached per canonical path in importResolver.
// loaded. The edge pick/omit filter is applied fresh per edge on top of
// it and never stored in it (diamond dedup with differing picks must
// not lose keys across sibling edges).
type loadedSource struct {
	// dir is true for directory targets; items/decs are nil then.
	dir bool
	// path is the target path as first seen: for a file target it is
	// the source path of the cached items and of the result's files
	// list; for a directory target the directory path itself.
	path string
	// files lists the existing base files of a directory target in
	// baseFileOrder (lowest precedence first); nil for file targets.
	files []string
	// items are the file target's own items in source order, WITHOUT
	// any filter applied; nil for directory targets.
	items []*Item
	// decs are the file target's root decorators (its own imports),
	// resolved per edge with the inherited filter; nil for directory
	// targets.
	decs []*envspec.Decorator
}

// processFileImports resolves the @import decorators of one top-level
// (already merged) file and merges the result under the file's items.
func (r *importResolver) processFileImports(path string, decs []*envspec.Decorator) error {
	// Push the importing file so a cycle back to it is detected with
	// the file itself as chain start.
	r.stack = append(r.stack, canonicalPath(path))
	defer func() { r.stack = r.stack[:len(r.stack)-1] }()

	scratch, err := r.resolveImportsOf(decs, importFilter{})
	if err != nil {
		return err
	}
	if len(scratch.items) == 0 && len(scratch.files) == 0 {
		return nil
	}
	r.mergeUnder(scratch)
	return nil
}

// resolveImportsOf processes a list of root decorators (of the file
// identified by the top of the resolver stack) and returns their merged
// result. `inherited` is the filter imposed by the edge through which
// this file was imported; each import edge's own filter intersects with
// it (filter intersection along import chains, WP E2S2 scope item 3).
func (r *importResolver) resolveImportsOf(decs []*envspec.Decorator, inherited importFilter) (*importResult, error) {
	scratch := &importResult{}
	for _, d := range decs {
		if d.Name != "import" {
			continue
		}
		opts, err := parseImportDecorator(d)
		if err != nil {
			return nil, fmt.Errorf("load: %s:%d: @import: %w", r.stack[len(r.stack)-1], d.Position.Line, err)
		}
		if !r.importEnabled(opts.enabled) {
			continue
		}
		target, dirHint, err := resolveImportPath(r.stack[len(r.stack)-1], opts.path)
		if err != nil {
			return nil, fmt.Errorf("load: %s:%d: @import: %w", r.stack[len(r.stack)-1], d.Position.Line, err)
		}
		isDir, missing, err := checkImportTarget(target, dirHint)
		if err != nil {
			return nil, fmt.Errorf("load: %s:%d: @import: %w", r.stack[len(r.stack)-1], d.Position.Line, err)
		}
		if missing {
			if opts.allowMissing {
				r.cfg.warnf("%s:%d: @import %q: skipping missing import (allowMissing)",
					r.stack[len(r.stack)-1], d.Position.Line, opts.path)
				continue
			}
			return nil, fmt.Errorf("load: %s:%d: import %q: path does not exist",
				r.stack[len(r.stack)-1], d.Position.Line, opts.path)
		}
		edge := importFilter{}
		if opts.hasPick {
			edge.pick = opts.pick
		}
		if opts.hasOmit {
			edge.omit = opts.omit
		}
		filter := intersectFilters(inherited, edge)
		var res *importResult
		if isDir {
			res, err = r.resolveDir(target, filter)
		} else {
			res, err = r.resolveFile(target, filter)
		}
		if err != nil {
			return nil, err
		}
		// Later imports overwrite earlier ones within the file
		// (§5.3: "späterer Import überschreibt früheren").
		scratch = mergeImportResults(scratch, res)
	}
	return scratch, nil
}

// checkImportTarget stats the import target and reports whether it is
// a directory (a trailing `/` forces the directory expectation) and
// whether it is missing. A trailing `/` on a non-directory or a target
// that is neither regular file nor directory is an error.
func checkImportTarget(target string, dirHint bool) (isDir, missing bool, err error) {
	info, err := os.Stat(target)
	if err != nil {
		if os.IsNotExist(err) {
			return false, true, nil
		}
		return false, false, fmt.Errorf("import %q: %w", target, err)
	}
	switch {
	case dirHint && !info.IsDir():
		return false, false, fmt.Errorf("import %q: trailing '/' but path is not a directory", target)
	case info.IsDir():
		return true, false, nil
	case info.Mode().IsRegular():
		return false, false, nil
	default:
		return false, false, fmt.Errorf("import %q: not a regular file or directory", target)
	}
}

// resolveFile resolves one import-target file (dedup + cycle checked)
// for THIS edge: the edge filter is applied freshly to the file's own
// items and inherited into the file's own imports (filter intersection
// along the chain). The parse result itself is cached UNFILTERED per
// canonical path (parse exactly once = §5.3 dedup), so a sibling edge
// with a different filter starts from the full content. The file's own
// items win over its imports.
func (r *importResolver) resolveFile(path string, filter importFilter) (*importResult, error) {
	canon := canonicalPath(path)
	if i := stringIndex(r.stack, canon); i >= 0 {
		return nil, cycleError(append(append([]string{}, r.stack[i:]...), canon))
	}
	src, ok := r.loaded[canon]
	if !ok {
		var err error
		if src, err = r.parseFile(path); err != nil {
			return nil, err
		}
		r.loaded[canon] = src
	}

	// The edge filter applies fresh to the own items; the cached parse
	// result stays unfiltered for other edges.
	own := &importResult{files: []string{src.path}}
	for _, it := range src.items {
		if filter.allows(it.Key) {
			own.items = append(own.items, it)
		}
	}

	r.stack = append(r.stack, canon)
	defer func() { r.stack = r.stack[:len(r.stack)-1] }()

	sub, err := r.resolveImportsOf(src.decs, filter)
	if err != nil {
		return nil, err
	}
	// The importing file wins over its own imports.
	return mergeImportResults(sub, own), nil
}

// parseFile reads and parses one import-target file for the first time
// (per canonical path) and returns its unfiltered content. Later edges
// reuse the cached result; the edge filter is never baked into it.
func (r *importResolver) parseFile(path string) (*loadedSource, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("load: %s: %w", path, err)
	}
	file, err := envspec.Parse(string(data))
	if err != nil {
		return nil, fmt.Errorf("load: %s: %w", path, err)
	}
	r.cfg.recordRootDecorators(path, file.RootDecorators)

	src := &loadedSource{path: path, decs: file.RootDecorators}
	for _, node := range file.Nodes {
		ci, isItem := node.(*envspec.ConfigItem)
		if !isItem {
			continue
		}
		src.items = append(src.items, &Item{
			Key:        ci.Key,
			RawValue:   ci.Value,
			Decorators: ci.Decorators,
			Source:     path,
			Imported:   true,
		})
	}
	return src, nil
}

// resolveDir resolves a directory import target for THIS edge: the
// base files of the directory (baseFileOrder, lowest precedence first)
// are loaded like file imports (including their own imports); the edge
// filter applies freshly to all of them. The directory's base-file list
// is cached per canonical path (dedup), the filtered result is not.
func (r *importResolver) resolveDir(path string, filter importFilter) (*importResult, error) {
	canon := canonicalPath(path)
	if i := stringIndex(r.stack, canon); i >= 0 {
		return nil, cycleError(append(append([]string{}, r.stack[i:]...), canon))
	}
	src, ok := r.loaded[canon]
	if !ok {
		src = &loadedSource{dir: true, path: path}
		for _, name := range baseFileOrder {
			p := filepath.Join(path, name)
			if fileExists(p) {
				src.files = append(src.files, p)
			}
		}
		r.loaded[canon] = src
	}
	r.stack = append(r.stack, canon)
	defer func() { r.stack = r.stack[:len(r.stack)-1] }()

	res := &importResult{}
	for _, p := range src.files {
		sub, err := r.resolveFile(p, filter)
		if err != nil {
			return nil, err
		}
		res = mergeImportResults(res, sub)
	}
	return res, nil
}

// mergeUnder merges an import result under the already-merged config:
// own (non-imported) items always win; among imported items the later
// merge wins. The result's files are appended to cfg.Files (dedup).
func (r *importResolver) mergeUnder(res *importResult) {
	for _, f := range res.files {
		if !r.seenFiles[f] {
			r.seenFiles[f] = true
			r.cfg.recordFile(f)
		}
	}
	for _, it := range res.items {
		existing := r.cfg.Get(it.Key)
		if existing != nil && !existing.Imported {
			// The importing file (or any own file) keeps its value.
			continue
		}
		r.cfg.Set(it)
	}
}

// importEnabled evaluates the simple enabled= form (WP E2S2 scope
// item 4). shortcut: a key reference is a truthy check against the
// items merged so far (missing key → falsy); full expression
// evaluation is E2S4.
func (r *importResolver) importEnabled(spec enabledSpec) bool {
	if !spec.set {
		return true
	}
	if spec.key == "" {
		return spec.literal
	}
	item := r.cfg.Get(spec.key)
	if item == nil {
		return false
	}
	v := strings.ToLower(strings.TrimSpace(item.RawValue))
	return v != "" && v != "false" && v != "0"
}

// cycleError builds the import-cycle error with the import chain
// (WP E2S2 scope item 6), e.g. `load: import cycle: /a -> /b -> /a`.
func cycleError(chain []string) error {
	return fmt.Errorf("load: import cycle: %s", strings.Join(chain, " -> "))
}

// mergeImportResults merges two results per key with `over` winning
// (later wins); files are unioned in order.
func mergeImportResults(base, over *importResult) *importResult {
	out := &importResult{}
	index := make(map[string]int)
	for _, it := range base.items {
		index[it.Key] = len(out.items)
		out.items = append(out.items, it)
	}
	for _, it := range over.items {
		if i, ok := index[it.Key]; ok {
			out.items[i] = it
			continue
		}
		index[it.Key] = len(out.items)
		out.items = append(out.items, it)
	}
out:
	for _, files := range [][]string{base.files, over.files} {
		for _, f := range files {
			for _, have := range out.files {
				if have == f {
					continue out
				}
			}
			out.files = append(out.files, f)
		}
	}
	return out
}

// importFilter is the simple pick/omit key filter of one import edge
// (WP E2S2 scope item 3).
//
// shortcut: pick/omit are plain key lists here; the full selector
// language (shared with --filter/codegen) is a follow-up thread.
type importFilter struct {
	// pick, when non-nil, keeps only these keys.
	pick []string
	// omit drops these keys.
	omit []string
}

func (f importFilter) allows(key string) bool {
	if f.pick != nil && !containsKey(f.pick, key) {
		return false
	}
	return !containsKey(f.omit, key)
}

// intersectFilters combines the inherited filter with the edge filter:
// picks intersect (a missing pick means "all"), omits union
// (§5.7: filters along import chains are cut together).
func intersectFilters(a, b importFilter) importFilter {
	out := importFilter{}
	switch {
	case a.pick != nil && b.pick != nil:
		out.pick = intersectKeys(a.pick, b.pick)
	case a.pick != nil:
		out.pick = a.pick
	case b.pick != nil:
		out.pick = b.pick
	}
	out.omit = append(append([]string{}, a.omit...), b.omit...)
	return out
}

func containsKey(keys []string, key string) bool {
	return slices.Contains(keys, key)
}

// intersectKeys returns the keys of a that are also in b. Both inputs
// are assumed non-nil (see intersectFilters); an empty result is
// returned as a non-nil empty slice so callers can distinguish
// "empty intersection" (filters everything out) from "no pick" (nil =
// all keys).
func intersectKeys(a, b []string) []string {
	out := []string{}
	for _, k := range a {
		if containsKey(b, k) {
			out = append(out, k)
		}
	}
	return out
}

func stringIndex(list []string, s string) int {
	for i, v := range list {
		if v == s {
			return i
		}
	}
	return -1
}

// canonicalPath returns the absolute, symlink-resolved path used for
// dedup and cycle detection (WP E2S2 design notes; symlink-consistent
// with E2S1, which follows symlinks via os.Stat).
func canonicalPath(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = filepath.Clean(path)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved
	}
	return abs
}

// resolveImportPath resolves an @import path argument (WP E2S2 scope
// item 1): `~`/`~/...` expand to the user's home directory, absolute
// paths are used as-is, relative paths resolve against the directory
// of the importing file. The second return value reports whether the
// argument carried a trailing `/` (directory import hint).
func resolveImportPath(importerFile, raw string) (string, bool, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", false, fmt.Errorf("empty import path")
	}
	dirHint := strings.HasSuffix(p, "/") || strings.HasSuffix(p, string(os.PathSeparator))
	switch {
	case p == "~" || strings.HasPrefix(p, "~/"):
		home, err := os.UserHomeDir()
		if err != nil {
			return "", false, fmt.Errorf("import %q: cannot expand '~': %w", raw, err)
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

// parseImportDecorator parses the simple form of an `@import(...)`
// call (WP E2S2 scope items 1–4).
func parseImportDecorator(d *envspec.Decorator) (*importDecorator, error) {
	if d.Kind != envspec.DecoratorCall {
		return nil, fmt.Errorf("requires call form @import(path, ...)")
	}
	opts := &importDecorator{}
	chunks, err := splitTopLevel(d.Raw, ',')
	if err != nil {
		return nil, err
	}
	var lastList *[]string // continuation target for `pick=K1,K2` bare-key chunks
	seenPath := false
	for _, chunk := range chunks {
		chunk = strings.TrimSpace(chunk)
		if chunk == "" {
			continue
		}
		key, val, hasVal := splitDecoratorKV(chunk)
		if !hasVal {
			name := unquote(chunk)
			switch strings.ToLower(name) {
			case "allowmissing":
				opts.allowMissing = true
				lastList = nil
				continue
			case "enabled":
				opts.enabled = enabledSpec{set: true, literal: true}
				lastList = nil
				continue
			}
			// Bare key chunk directly behind pick=/omit= continues
			// that list (simple form: `pick=K1,K2`).
			if lastList != nil && isKeyToken(name) {
				*lastList = append(*lastList, name)
				continue
			}
			if seenPath {
				return nil, fmt.Errorf("unexpected argument %q", chunk)
			}
			opts.path = name
			seenPath = true
			lastList = nil
			continue
		}
		lastList = nil
		switch strings.ToLower(key) {
		case "allowmissing":
			b, err := parseLiteralBool(val)
			if err != nil {
				return nil, fmt.Errorf("allowMissing: %w", err)
			}
			opts.allowMissing = b
		case "enabled":
			spec, err := parseEnabledSpec(val)
			if err != nil {
				return nil, err
			}
			opts.enabled = spec
		case "pick":
			if opts.hasOmit {
				return nil, fmt.Errorf("pick and omit cannot be combined")
			}
			opts.pick = appendKeys(opts.pick, val)
			opts.hasPick = true
			lastList = &opts.pick
		case "omit":
			if opts.hasPick {
				return nil, fmt.Errorf("pick and omit cannot be combined")
			}
			opts.omit = appendKeys(opts.omit, val)
			opts.hasOmit = true
			lastList = &opts.omit
		default:
			return nil, fmt.Errorf("unknown option %q", key)
		}
	}
	if !seenPath || opts.path == "" {
		return nil, fmt.Errorf("missing import path argument")
	}
	return opts, nil
}

// splitTopLevel splits s at separators that are not inside quotes or
// nested (), [] or {}.
func splitTopLevel(s string, sep byte) ([]string, error) {
	var (
		chunks []string
		depth  int
		quote  byte
		start  int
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
			chunks = append(chunks, s[start:i])
			start = i + 1
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("unterminated quote in arguments")
	}
	if depth != 0 {
		return nil, fmt.Errorf("unbalanced bracket in arguments")
	}
	return append(chunks, s[start:]), nil
}

// splitDecoratorKV splits `key=value` at the first `=` outside quotes.
func splitDecoratorKV(chunk string) (key, val string, ok bool) {
	var quote byte
	for i := 0; i < len(chunk); i++ {
		c := chunk[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '=':
			return strings.TrimSpace(chunk[:i]), chunk[i+1:], true
		}
	}
	return "", "", false
}

// unquote strips one layer of matching surrounding single/double
// quotes.
func unquote(s string) string {
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[0] == s[len(s)-1] {
		return s[1 : len(s)-1]
	}
	return s
}

// appendKeys parses a pick/omit value (plain `K1,K2` or quoted
// `"K1,K2"`) and appends the keys to keys.
func appendKeys(keys []string, val string) []string {
	val = strings.TrimSpace(unquote(strings.TrimSpace(val)))
	if val == "" {
		return keys
	}
	for k := range strings.SplitSeq(val, ",") {
		if k = strings.TrimSpace(k); k != "" {
			keys = append(keys, k)
		}
	}
	return keys
}

func parseLiteralBool(val string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(unquote(strings.TrimSpace(val)))) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("invalid boolean %q (want true/false)", val)
	}
}

// parseEnabledSpec parses the simple enabled= value: `true`/`false`
// literals or a key reference (`$KEY` or bare `KEY`).
func parseEnabledSpec(val string) (enabledSpec, error) {
	v := strings.TrimSpace(unquote(strings.TrimSpace(val)))
	switch strings.ToLower(v) {
	case "":
		return enabledSpec{}, fmt.Errorf("enabled: empty value")
	case "true":
		return enabledSpec{set: true, literal: true}, nil
	case "false":
		return enabledSpec{set: true, literal: false}, nil
	}
	name := strings.TrimPrefix(v, "$")
	if name == "" || !isKeyToken(name) {
		return enabledSpec{}, fmt.Errorf("enabled: %q: want true/false or a key reference ($KEY)", val)
	}
	return enabledSpec{set: true, key: name}, nil
}

// isKeyToken reports whether s is a bare key-like token (letters,
// digits, underscore; non-empty).
func isKeyToken(s string) bool {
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
