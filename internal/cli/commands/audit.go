package commands

import (
	"bufio"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/load"
)

// The audit command (WP E7S3, functional analysis §7.4 audit) scans the
// project source files for env-var references (a regex set per language
// ecosystem) and diffs them against the schema keys, so code and schema
// cannot drift apart unnoticed: "Missing in schema" (referenced in code,
// absent from the schema) and "Unused in schema" (defined in the schema,
// never referenced); exit 0 = sync, exit 1 = drift (CI gate).
//
// The known-key set is the load pipeline's merged Config — every item
// key of .env.schema/.env/.env.local/currentEnv files/imports, not the
// sensitive subset the scan command picks. The resolve stage is
// deliberately NOT run: audit diffs keys, not values, resolve adds no
// keys (its Result is keyed by exactly the Config items) and would fail
// the audit on projects with unresolved golock() placeholders
// (docs/tasks/E7S3.log.md documents this interpretation decision).
//
// Refinement: the audit decorators @auditIgnorePaths/@auditIgnoreKeys/
// @auditExtraPatterns (root decorators, §4.7) and @auditIgnore (item
// decorator, §4.6), plus the repeatable --ignore flag (the CLI twin:
// key globs and path globs in one list). Execution plumbing (PATH, HOME,
// npm_* — the exact list is documented below) never counts as missing.
//
// File selection: a fixed walk of the project tree — the recognized
// source extensions (§7.4) only, the fixed skip directories always
// skipped, files >1 MB skipped. audit is read-only on disk.

// AuditArgs are the flags of the audit command (WP E7S3).
type AuditArgs struct {
	// Ignore excludes keys and file paths from the drift report; the
	// flag is repeatable. One pattern list serves both directions (the
	// CLI twin of @auditIgnoreKeys + @auditIgnorePaths): patterns are
	// matched against the file paths while scanning (a matching
	// directory is skipped whole, a matching file is not read) and
	// against the keys while diffing (a matching key leaves both
	// reports). Globs: * within a path segment, ** across segments, ?
	// one character.
	Ignore []string `name:"ignore" help:"Ignore a key or a file path (glob: * within a segment, ** across segments, ? one char) from the drift report; repeatable."`
}

// NewAuditCommand returns the audit command (WP E7S3): it scans the
// project source files for env-var references and diffs them against
// the schema keys (exit 0 = sync, 1 = drift).
func NewAuditCommand(stdout, stderr io.Writer) *cli.Command {
	return &cli.Command{
		Name: "audit",
		Help: "Check code-vs-schema drift: env-var references in the source code vs the schema keys.",
		Args: &AuditArgs{},
		Run: func(args any) error {
			return runAudit(args.(*AuditArgs), stdout, stderr)
		},
	}
}

// Tuning constants of the audit scan.
const (
	// auditMaxFileSize is the per-file cap: files larger than 1 MB are
	// skipped (§7.4: ">1 MB skipped" — minified assets, vendored
	// bundles and generated code are not hand-written source).
	auditMaxFileSize = 1 << 20
	// auditKeyIdent is the env-key grammar of the ecosystem regexes: a
	// shell-style identifier.
	auditKeyIdent = `[A-Za-z_][A-Za-z0-9_]*`
)

// auditJSExtensions are the JS/TS-ecosystem extensions: the process.env
// regexes apply to all of them, markup-flavoured formats included.
var auditJSExtensions = []string{
	".js", ".mjs", ".cjs", ".jsx",
	".ts", ".mts", ".cts", ".tsx",
	".vue", ".svelte", ".astro", ".mdx",
}

// auditExtensions is the fixed extension list of the audit scan: the
// recognized default extensions of §7.4.
var auditExtensions = slices.Concat(auditJSExtensions, []string{
	".py", ".go", ".rb", ".php", ".rs", ".java", ".cs",
})

// auditExtensionSet is the lookup set of auditExtensions (lowercase).
var auditExtensionSet = func() map[string]bool {
	set := make(map[string]bool, len(auditExtensions))
	for _, ext := range auditExtensions {
		set[ext] = true
	}
	return set
}()

// auditSkipDirs are the directory names the walk always skips: the
// "…" of §7.4's ".git/node_modules/… always skipped". The exact list is
// this implementation's (documented in docs/tasks/E7S3.log.md): VCS
// metadata, JS tooling output, Python virtualenvs and caches, JVM/Rust
// build directories, .NET bin/obj, Go vendor.
var auditSkipDirs = map[string]bool{
	scanSkipDirName:    true, // .git (the E7S1 constant)
	".hg":              true,
	".svn":             true,
	"node_modules":     true,
	"bower_components": true,
	".yarn":            true,
	".next":            true,
	".nuxt":            true,
	".output":          true,
	".svelte-kit":      true,
	".vercel":          true,
	".cache":           true,
	".turbo":           true,
	".parcel-cache":    true,
	"coverage":         true,
	".nyc_output":      true,
	"dist":             true,
	"build":            true,
	"out":              true,
	"target":           true,
	".gradle":          true,
	"bin":              true,
	"obj":              true,
	"vendor":           true,
	".venv":            true,
	"venv":             true,
	"__pycache__":      true,
	".tox":             true,
	".mypy_cache":      true,
	".pytest_cache":    true,
	".ruff_cache":      true,
}

// auditPlumbingExact are the exact names of the execution-plumbing env
// vars (§7.4: "execution plumbing (PATH, HOME, npm_*) exempt"). The
// list is this implementation's: runtime, shell and toolchain variables
// that code references without them being application configuration.
// NODE_ENV is deliberately NOT exempt — it is application configuration
// in most projects.
var auditPlumbingExact = map[string]bool{
	"PATH":             true,
	"HOME":             true,
	"PWD":              true,
	"OLDPWD":           true,
	"SHELL":            true,
	"TERM":             true,
	"USER":             true,
	"LOGNAME":          true,
	"HOSTNAME":         true,
	"TMPDIR":           true,
	"TMP":              true,
	"TEMP":             true,
	"LANG":             true,
	"LC_ALL":           true,
	"LC_CTYPE":         true,
	"NODE_OPTIONS":     true,
	"NODE_DEBUG":       true,
	"PYTHONPATH":       true,
	"PYTHONHOME":       true,
	"PYTHONUNBUFFERED": true,
	"VIRTUAL_ENV":      true,
}

// auditPlumbingPrefixes are the prefixes of the execution-plumbing env
// vars: npm_* (the npm lifecycle/config variables, lowercase as npm
// sets them) and NPM_CONFIG_* (the uppercase npm v7+ config variables).
var auditPlumbingPrefixes = []string{"npm_", "NPM_CONFIG_"}

// isAuditPlumbing reports whether key is an execution-plumbing variable
// (exempt from the "missing in schema" report: the execution environment
// owns it, not the project schema). The exemption applies to the missing
// direction only — a plumbing key that the schema defines anyway is a
// schema decision and stays subject to the unused report.
func isAuditPlumbing(key string) bool {
	if auditPlumbingExact[key] {
		return true
	}
	return slices.ContainsFunc(auditPlumbingPrefixes, func(prefix string) bool {
		return strings.HasPrefix(key, prefix)
	})
}

// auditEcosystemPatterns maps a lowercase file extension to the env-var
// reference regexes of its language ecosystem. Every regex captures the
// env key in its first (and only) capture group. The pattern set is a
// documented heuristic — the exact set and its known gaps live in
// docs/tasks/E7S3.log.md.
var auditEcosystemPatterns = buildAuditEcosystemPatterns()

// buildAuditEcosystemPatterns builds the per-extension regex table.
// The patterns are compile-time constants: a broken one is a programming
// error and panics at package init (caught by the first test run).
func buildAuditEcosystemPatterns() map[string][]*regexp.Regexp {
	k := auditKeyIdent
	byExt := make(map[string][]*regexp.Regexp, len(auditExtensions))
	// JS/TS: process.env with dot access (optional chaining allowed)
	// and bracket access with either quote style.
	js := compileAuditRegexps(
		`\bprocess(?:\?)?\.env(?:\?)?\.(`+k+`)`,
		`\bprocess\.env\[\s*["'](`+k+`)["']\s*\]`,
	)
	for _, ext := range auditJSExtensions {
		byExt[ext] = js
	}
	// Python: os.getenv / os.environ[...] / os.environ.get(...).
	byExt[".py"] = compileAuditRegexps(
		`\bos\.getenv\(\s*["'](`+k+`)["']`,
		`\bos\.environ\[\s*["'](`+k+`)["']\s*\]`,
		`\bos\.environ\.get\(\s*["'](`+k+`)["']`,
	)
	// Go: os.Getenv / os.LookupEnv (double-quoted string literals).
	byExt[".go"] = compileAuditRegexps(
		`\bos\.Getenv\(\s*"(`+k+`)"\s*\)`,
		`\bos\.LookupEnv\(\s*"(`+k+`)"\s*\)`,
	)
	// Ruby: ENV["X"] / ENV[:X] (symbol form) / ENV.fetch("X").
	byExt[".rb"] = compileAuditRegexps(
		`\bENV\[\s*["'](`+k+`)["']\s*\]`,
		`\bENV\[\s*:(`+k+`)\s*\]`,
		`\bENV\.fetch\(\s*["'](`+k+`)["']`,
	)
	// PHP: getenv(...) / $_ENV[...]. $_SERVER is deliberately not
	// covered: it mixes env vars with server/HTTP params (too noisy).
	byExt[".php"] = compileAuditRegexps(
		`\bgetenv\(\s*["'](`+k+`)["']`,
		`\$_ENV\[\s*["'](`+k+`)["']\s*\]`,
	)
	// Rust: env::var / env::var_os (std::env::… matches via the word
	// boundary) and the compile-time env! macro.
	byExt[".rs"] = compileAuditRegexps(
		`\benv::var(?:_os)?\(\s*"(`+k+`)"\s*\)`,
		`\benv!\(\s*"(`+k+`)"\s*\)`,
	)
	// Java: System.getenv("X") (the no-arg form carries no key).
	byExt[".java"] = compileAuditRegexps(
		`\bSystem\.getenv\(\s*"(` + k + `)"\s*\)`,
	)
	// C#: Environment.GetEnvironmentVariable("X"). The closing-paren
	// tail is open because the two-argument overload
	// (EnvironmentVariableTarget) follows the key.
	byExt[".cs"] = compileAuditRegexps(
		`\bEnvironment\.GetEnvironmentVariable\(\s*"(` + k + `)"`,
	)
	return byExt
}

// compileAuditRegexps compiles the patterns (MustCompile: the patterns
// are constants, see buildAuditEcosystemPatterns).
func compileAuditRegexps(patterns ...string) []*regexp.Regexp {
	res := make([]*regexp.Regexp, len(patterns))
	for i, pattern := range patterns {
		res[i] = regexp.MustCompile(pattern)
	}
	return res
}

// auditGlob is one compiled ignore pattern: `*` matches within a path
// segment, `**` across segments (`**/` stands for zero or more complete
// segments), a trailing `/**` covers the directory itself plus everything
// below it (`generated/**` matches `generated` and `generated/x`), `?`
// matches one character; everything else is literal.
type auditGlob struct {
	re *regexp.Regexp
}

// compileAuditGlob compiles one glob pattern into an anchored matcher.
// A trailing "/**" is handled separately so the directory itself
// matches too — otherwise the walk would descend into an ignored
// directory tree before the files below it could match.
func compileAuditGlob(pattern string) (auditGlob, error) {
	trailingAll := strings.HasSuffix(pattern, "/**")
	body := strings.TrimSuffix(pattern, "/**")
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(body); {
		switch body[i] {
		case '*':
			if i+1 < len(body) && body[i+1] == '*' {
				if i+2 < len(body) && body[i+2] == '/' {
					// "**/" — zero or more complete path segments.
					b.WriteString("(?:[^/]*/)*")
					i += 3
					continue
				}
				b.WriteString(".*")
				i += 2
				continue
			}
			b.WriteString("[^/]*")
			i++
		case '?':
			b.WriteString("[^/]")
			i++
		default:
			j := i
			for j < len(body) && body[j] != '*' && body[j] != '?' {
				j++
			}
			b.WriteString(regexp.QuoteMeta(body[i:j]))
			i = j
		}
	}
	if trailingAll {
		b.WriteString("(/.*)?")
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		// Unreachable for the grammar above (QuoteMeta escapes every
		// literal); kept as a hard contract, not an assumption.
		return auditGlob{}, fmt.Errorf("bad ignore pattern %q: %w", pattern, err)
	}
	return auditGlob{re: re}, nil
}

// match reports whether the slash-separated path matches the glob.
func (g auditGlob) match(path string) bool { return g.re.MatchString(path) }

// auditMatchPath reports whether any glob matches the path (matched
// slash-separated, like the glob grammar).
func auditMatchPath(globs []auditGlob, path string) bool {
	slash := filepath.ToSlash(path)
	return slices.ContainsFunc(globs, func(g auditGlob) bool { return g.match(slash) })
}

// auditMatchKey reports whether any glob matches the key.
func auditMatchKey(globs []auditGlob, key string) bool {
	return slices.ContainsFunc(globs, func(g auditGlob) bool { return g.match(key) })
}

// auditExtraPattern is one custom scan pattern of @auditExtraPatterns
// (§4.7): keyRe matches the env key in its FIRST capture group;
// fileTypes lists the extensions the pattern applies to (empty: every
// recognized extension).
type auditExtraPattern struct {
	keyRe     *regexp.Regexp
	fileTypes []string
}

// auditRefinement is the audit refinement state of one run: the
// decorators collected from the root decorators of all loaded files
// (§4.7: @auditIgnorePaths, @auditIgnoreKeys, @auditExtraPatterns).
// The --ignore patterns join ignorePaths/ignoreKeys in runAudit (one
// pattern list, dual semantics).
type auditRefinement struct {
	// ignorePaths are the path globs: matching directories are skipped
	// whole during the walk, matching files are not read.
	ignorePaths []auditGlob
	// ignoreKeys are the key globs: matching keys leave both drift
	// reports.
	ignoreKeys []auditGlob
	// extra are the custom scan patterns.
	extra []*auditExtraPattern
}

// customPatternsFor returns the compiled patterns of the custom scan
// patterns that apply to the given (lowercase) extension: every pattern
// whose fileTypes list names it explicitly, plus every pattern without a
// fileTypes list (those apply to the recognized extensions only).
func (r auditRefinement) customPatternsFor(ext string) []*regexp.Regexp {
	recognized := auditExtensionSet[ext]
	var out []*regexp.Regexp
	for _, p := range r.extra {
		switch {
		case len(p.fileTypes) > 0:
			if slices.Contains(p.fileTypes, ext) {
				out = append(out, p.keyRe)
			}
		case recognized:
			out = append(out, p.keyRe)
		}
	}
	return out
}

// collectAuditRefinement gathers the audit decorators of the loaded
// config: the three audit decorators are ROOT decorators (§4.7), read
// from the header of every loaded file; @auditIgnore is an item
// decorator (§4.6) and is checked per item at diff time.
func collectAuditRefinement(cfg *load.Config) (auditRefinement, error) {
	var ref auditRefinement
	for _, file := range slices.Sorted(maps.Keys(cfg.RootDecorators)) {
		for _, d := range cfg.RootDecorators[file] {
			var err error
			switch d.Name {
			case "auditIgnorePaths":
				var globs []auditGlob
				globs, err = compileAuditDecoratorGlobs(d, splitDecoratorArgs(d.Raw))
				if err == nil {
					ref.ignorePaths = append(ref.ignorePaths, globs...)
				}
			case "auditIgnoreKeys":
				var globs []auditGlob
				globs, err = compileAuditDecoratorGlobs(d, splitDecoratorArgs(d.Raw))
				if err == nil {
					ref.ignoreKeys = append(ref.ignoreKeys, globs...)
				}
			case "auditExtraPatterns":
				var pats []*auditExtraPattern
				pats, err = parseAuditExtraPattern(d)
				if err == nil {
					ref.extra = append(ref.extra, pats...)
				}
			}
			if err != nil {
				return auditRefinement{}, err
			}
		}
	}
	return ref, nil
}

// compileAuditDecoratorGlobs compiles the argument list of an audit
// ignore decorator. The call form is required: a bare @auditIgnorePaths
// without patterns would silently do nothing, and silent no-ops in a
// drift gate read as "clean".
func compileAuditDecoratorGlobs(d *envspec.Decorator, patterns []string) ([]auditGlob, error) {
	if d.Kind != envspec.DecoratorCall {
		return nil, fmt.Errorf("audit: @%s: expected the call form @%s(...)", d.Name, d.Name)
	}
	if len(patterns) == 0 {
		return nil, fmt.Errorf("audit: @%s: no patterns given", d.Name)
	}
	globs := make([]auditGlob, 0, len(patterns))
	for _, pattern := range patterns {
		g, err := compileAuditGlob(pattern)
		if err != nil {
			return nil, fmt.Errorf("audit: @%s: %w", d.Name, err)
		}
		globs = append(globs, g)
	}
	return globs, nil
}

// parseAuditExtraPattern parses one @auditExtraPatterns decorator into
// its patterns: every regex(...) call in the arguments becomes one
// pattern (sharing the fileTypes option), the first capture group of
// each pattern is the env key (§4.7).
func parseAuditExtraPattern(d *envspec.Decorator) ([]*auditExtraPattern, error) {
	if d.Kind != envspec.DecoratorCall {
		return nil, fmt.Errorf("audit: @%s: expected the call form @%s(regex(...))", d.Name, d.Name)
	}
	patterns, leftover, err := extractAuditRegexps(d.Raw)
	if err != nil {
		return nil, fmt.Errorf("audit: @%s: %w", d.Name, err)
	}
	fileTypes, err := parseAuditFileTypes(leftover)
	if err != nil {
		return nil, fmt.Errorf("audit: @%s: %w", d.Name, err)
	}
	if len(patterns) == 0 {
		return nil, fmt.Errorf("audit: @%s: no regex(...) pattern found", d.Name)
	}
	res := make([]*auditExtraPattern, 0, len(patterns))
	for _, pattern := range patterns {
		re, err := regexp.Compile(pattern)
		if err != nil {
			return nil, fmt.Errorf("audit: @%s: regex(%q) does not compile: %w", d.Name, pattern, err)
		}
		if re.NumSubexp() < 1 {
			// The first capture group names the env key (§4.7); a
			// group-less pattern has no m[1] at scan time (the submatch
			// slice has NumSubexp()+1 elements), so reject it here as a
			// hard error.
			return nil, fmt.Errorf("audit: @%s: regex(%q) must capture the env key in its first capture group", d.Name, pattern)
		}
		res = append(res, &auditExtraPattern{keyRe: re, fileTypes: fileTypes})
	}
	return res, nil
}

// extractAuditRegexps pulls every regex(...) call out of a decorator's
// raw arguments and returns the pattern strings (unquoted when quoted)
// plus the leftover arguments. Quote- and nesting-aware: a pattern may
// contain parens and quotes of its own.
func extractAuditRegexps(raw string) (patterns []string, leftover string, err error) {
	const kw = "regex"
	rest := raw
	for {
		i := strings.Index(rest, kw)
		if i < 0 {
			break
		}
		if i > 0 && isAuditIdentChar(rest[i-1]) {
			// Part of a longer word (e.g. a file type named
			// "regex_helper"): not the keyword.
			rest = rest[i+len(kw):]
			continue
		}
		j := i + len(kw)
		for j < len(rest) && (rest[j] == ' ' || rest[j] == '\t') {
			j++
		}
		if j >= len(rest) || rest[j] != '(' {
			// "regex" not followed by a call: keep looking.
			rest = rest[i+len(kw):]
			continue
		}
		end, content, ok := auditBalancedGroup(rest, j)
		if !ok {
			return nil, "", fmt.Errorf("expected a closing ')' for regex(...)")
		}
		patterns = append(patterns, unquoteAuditString(strings.TrimSpace(content)))
		rest = rest[:i] + rest[end+1:]
	}
	return patterns, rest, nil
}

// parseAuditFileTypes extracts the optional fileTypes option of
// @auditExtraPatterns from the leftover arguments: a bracketed or
// parenthesized list ([".yaml", ".yml"] / (".yaml")), a single quoted
// string or a bare token. The result is normalized to lowercase
// extensions with a leading dot; no option yields nil (= every
// recognized extension).
func parseAuditFileTypes(leftover string) ([]string, error) {
	const kw = "fileTypes"
	_, after, ok := strings.Cut(leftover, kw)
	if !ok {
		return nil, nil
	}
	rest := strings.TrimLeft(after, " \t")
	if len(rest) > 0 && (rest[0] == '=' || rest[0] == ':') {
		rest = strings.TrimLeft(rest[1:], " \t")
	}
	if rest == "" {
		return nil, fmt.Errorf("fileTypes: missing value")
	}
	var content string
	switch rest[0] {
	case '[', '(':
		_, inner, ok := auditBalancedGroup(rest, 0)
		if !ok {
			return nil, fmt.Errorf("fileTypes: unbalanced list")
		}
		content = inner
	case '"', '\'':
		q := rest[0]
		j := strings.IndexByte(rest[1:], q)
		if j < 0 {
			return nil, fmt.Errorf("fileTypes: unterminated string")
		}
		content = rest[1 : 1+j]
	default:
		// A bare token up to the next comma or the end.
		j := strings.IndexByte(rest, ',')
		if j < 0 {
			j = len(rest)
		}
		content = rest[:j]
	}
	var types []string
	for _, arg := range splitDecoratorArgs(content) {
		arg = strings.ToLower(strings.TrimSpace(arg))
		if arg == "" {
			continue
		}
		if !strings.HasPrefix(arg, ".") {
			arg = "." + arg
		}
		types = append(types, arg)
	}
	return types, nil
}

// splitDecoratorArgs splits a decorator argument list on commas outside
// quotes and unquotes each argument; empty arguments are dropped. A
// quoted region opens with ' or " and closes only on the SAME quote
// char, so an apostrophe inside a "..." argument survives (mirroring
// auditBalancedGroup and load.splitTopLevel).
func splitDecoratorArgs(raw string) []string {
	var args []string
	var cur strings.Builder
	quote := rune(0) // the opening quote of the current region; 0 outside quotes
	flush := func() {
		s := strings.TrimSpace(cur.String())
		if s != "" {
			args = append(args, s)
		}
		cur.Reset()
	}
	for _, r := range raw {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote = r
		case r == ',':
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return args
}

// unquoteAuditString strips one layer of matching surrounding quotes.
func unquoteAuditString(s string) string {
	if len(s) >= 2 {
		if q := s[0]; (q == '"' || q == '\'') && s[len(s)-1] == q {
			return s[1 : len(s)-1]
		}
	}
	return s
}

// auditBalancedGroup finds the group that starts at s[open] (a '(' or
// '[' opener) and returns the offset just past its closing bracket plus
// the content between the brackets. Quotes (' and ") and backslash
// escapes inside the group are respected, so a regex pattern with its
// own parens and quotes survives. A single depth counter serves both
// bracket kinds (mixed nesting like "[...(...]..." is not a real-world
// decorator form).
func auditBalancedGroup(s string, open int) (end int, content string, ok bool) {
	depth := 0
	quote := byte(0)
	escaped := false
	for i := open; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		switch {
		case c == '\\':
			escaped = true
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '(' || c == '[':
			depth++
		case c == ')' || c == ']':
			depth--
			if depth == 0 {
				return i, s[open+1 : i], true
			}
		}
	}
	return 0, "", false
}

// isAuditIdentChar reports whether c is a Go-identifier character (the
// keyword guards of the decorator argument parser).
func isAuditIdentChar(c byte) bool {
	return c == '_' ||
		(c >= 'a' && c <= 'z') ||
		(c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9')
}

// auditRef is one env-var reference found in code: the captured key and
// its first-seen site (the walk is lexical and the lines are read in
// order, so "first" is deterministic).
type auditRef struct {
	key  string
	file string
	line int
}

// auditStats counts what the walk did.
type auditStats struct {
	scanned  int
	tooLarge int
}

// runAudit is the audit command implementation.
func runAudit(aa *AuditArgs, stdout, stderr io.Writer) error {
	cfg, err := load.Load(".", load.LoadOptions{})
	if err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	for _, warning := range cfg.Warnings {
		_, _ = fmt.Fprintf(stderr, "warning: %s\n", warning)
	}
	ref, err := collectAuditRefinement(cfg)
	if err != nil {
		return err
	}
	// --ignore is the CLI twin of the audit ignore decorators: one
	// pattern list with a dual semantics — matched against the file
	// paths while scanning and against the keys while diffing (keys
	// never contain '/', so the two directions cannot collide in
	// practice).
	for _, pattern := range aa.Ignore {
		g, err := compileAuditGlob(pattern)
		if err != nil {
			return err
		}
		ref.ignorePaths = append(ref.ignorePaths, g)
		ref.ignoreKeys = append(ref.ignoreKeys, g)
	}
	if len(cfg.Items) == 0 {
		_, _ = fmt.Fprintln(stderr, "warning: no schema keys defined; every non-plumbing code reference counts as missing in schema")
	}

	first := make(map[string]auditRef)
	var stats auditStats
	if err := auditWalk(".", ref, first, &stats, stderr); err != nil {
		return fmt.Errorf("audit: %w", err)
	}

	missing, unused := auditDiff(cfg, ref, first)
	for _, r := range missing {
		_, _ = fmt.Fprintf(stdout, "Missing in schema: %s (%s:%d)\n", r.key, r.file, r.line)
	}
	for _, key := range unused {
		source := cfg.Items[key].Source
		if source == "" {
			source = "schema"
		}
		_, _ = fmt.Fprintf(stdout, "Unused in schema: %s (%s)\n", key, source)
	}

	suffix := ""
	if stats.tooLarge > 0 {
		suffix = fmt.Sprintf(", %d too-large file(s) skipped", stats.tooLarge)
	}
	if len(missing) > 0 || len(unused) > 0 {
		_, _ = fmt.Fprintf(stderr, "audit: %d missing, %d unused, %d file(s) scanned, %d key(s) defined%s\n",
			len(missing), len(unused), stats.scanned, len(cfg.Items), suffix)
		// Drift is a RESULT, not a golock failure (cli.ExitError keeps
		// the report on stdout and the summary on stderr without a
		// usage hint) — exit 1 per §7.4.
		return &cli.ExitError{Code: 1}
	}
	_, _ = fmt.Fprintf(stderr, "audit: in sync (%d file(s) scanned, %d key(s) defined%s)\n",
		stats.scanned, len(cfg.Items), suffix)
	return nil
}

// auditWalk walks the project tree and collects the env-var references
// into first (the first reference site per key wins). Unreadable files
// are a warning, not an abort — the gate reports what it could check
// (the E7S1 scan precedent). The walk never follows symlinks
// (filepath.WalkDir lstats its entries), so a tree full of links cannot
// turn into a loop.
func auditWalk(root string, ref auditRefinement, first map[string]auditRef, stats *auditStats, stderr io.Writer) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p == root {
				return nil
			}
			if auditSkipDirs[d.Name()] || auditMatchPath(ref.ignorePaths, p) {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(p))
		patterns := auditEcosystemPatterns[ext]
		custom := ref.customPatternsFor(ext)
		if len(patterns) == 0 && len(custom) == 0 {
			return nil // not a scan target (extension filter)
		}
		if info, infoErr := d.Info(); infoErr == nil && info.Size() > auditMaxFileSize {
			stats.tooLarge++
			return nil
		}
		if auditMatchPath(ref.ignorePaths, p) {
			return nil // ignored file: not read (the file-side twin of the directory skip above)
		}
		refs, scanErr := auditScanFile(p, slices.Concat(patterns, custom))
		if scanErr != nil {
			_, _ = fmt.Fprintf(stderr, "warning: audit: could not read %s: %v\n", p, scanErr)
			return nil
		}
		stats.scanned++
		for _, r := range refs {
			if _, ok := first[r.key]; !ok {
				first[r.key] = r
			}
		}
		return nil
	})
}

// auditScanFile reads one source file and returns its env-var references
// in line order (the line reader is the E7S1 eachScanLine: bounded line
// accumulation, correct line numbers).
func auditScanFile(path string, patterns []*regexp.Regexp) ([]auditRef, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	r := bufio.NewReaderSize(f, scanReadBuffer)
	var refs []auditRef
	scanErr := eachScanLine(r, func(lineNo int, line []byte) {
		text := string(line)
		for _, re := range patterns {
			for _, m := range re.FindAllStringSubmatch(text, -1) {
				// len(m) > 1 is defense in depth: parseAuditExtraPattern
				// rejects group-less custom patterns and the ecosystem
				// patterns all capture the key in group 1.
				if len(m) > 1 && m[1] != "" {
					refs = append(refs, auditRef{key: m[1], file: path, line: lineNo})
				}
			}
		}
	})
	if scanErr != nil {
		return nil, scanErr
	}
	return refs, nil
}

// auditDiff splits the references and the schema keys into the two
// drift reports: missing (referenced in code, absent from the schema;
// execution plumbing and ignored keys excluded) and unused (defined in
// the schema, never referenced; @auditIgnore items and ignored keys
// excluded). Both lists come out sorted by key (deterministic report).
func auditDiff(cfg *load.Config, ref auditRefinement, first map[string]auditRef) (missing []auditRef, unused []string) {
	for key := range first {
		if cfg.Items[key] != nil || isAuditPlumbing(key) || auditMatchKey(ref.ignoreKeys, key) {
			continue
		}
		missing = append(missing, first[key])
	}
	slices.SortFunc(missing, func(a, b auditRef) int { return strings.Compare(a.key, b.key) })
	for _, key := range sortedItemKeys(cfg.Items) {
		if _, ok := first[key]; ok {
			continue
		}
		if auditMatchKey(ref.ignoreKeys, key) || hasAuditIgnore(cfg.Items[key]) {
			continue
		}
		unused = append(unused, key)
	}
	return missing, unused
}

// hasAuditIgnore reports whether the item carries the @auditIgnore item
// decorator (§4.6: suppresses "unused in schema" for this item). Any
// syntax form counts (the bare form is the documented one).
func hasAuditIgnore(item *load.Item) bool {
	if item == nil {
		return false
	}
	return slices.ContainsFunc(item.Decorators, func(d *envspec.Decorator) bool {
		return d != nil && d.Name == "auditIgnore"
	})
}
