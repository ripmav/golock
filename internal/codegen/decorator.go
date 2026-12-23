package codegen

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/filter"
	"github.com/ripmav/golock/internal/load"
)

// DecoratorNamePrefix is the name family of the codegen decorators
// (functional analysis §4.7: @generateTsTypes, @generateGoEnv,
// @generatePythonEnv, …). A root decorator whose name starts with this
// prefix is a codegen decorator.
const DecoratorNamePrefix = "generate"

// Options are the common codegen decorator options (functional
// analysis §4.7: "common args path, auto (default true),
// executeWhenImported, filter").
type Options struct {
	// Path is the raw output path argument: the single output file of
	// this decorator ("all repeatable, one output file each"). It is
	// resolved relative to the decorator's schema file directory
	// (like @import paths); an absolute path is used as is. Required:
	// the analysis documents no default.
	Path string
	// Auto is the auto option (default true).
	//
	// Semantics (E8S2 interpretation, docs/tasks/E8S2.log.md): auto
	// governs AUTOMATIC regeneration (varlock runs it when the
	// schema is loaded by a runtime integration). golock has no such
	// integration yet (out of scope per the epics: "Go projects use
	// the codegen emitter directly"), so the option is parsed and
	// validated but does not change behaviour yet; the explicit
	// `golock codegen` command runs every decorator regardless.
	Auto bool
	// ExecuteWhenImported is the executeWhenImported option
	// (default false).
	//
	// Semantics (E8S2 interpretation, docs/tasks/E8S2.log.md): it
	// gates whether a codegen decorator of an IMPORTED schema
	// fragment executes when that fragment is pulled in via @import.
	// Automatic execution is deferred (see Auto); until it exists,
	// decorators of imported files are treated like any other and the
	// option is parsed and validated only.
	ExecuteWhenImported bool
	// Filter is the parsed filter= selector expression (nil when the
	// option is absent). The selector language is the E3S5 one:
	// keys, globs, @decorator and #tag selectors with !-negation —
	// tag-based filtering rides on the @tag decorators (functional
	// analysis §4.6: "@tag feeds codegen filter=").
	Filter *filter.Filter
	// HasFilter reports whether filter= was given at all (a filter
	// that selects nothing must be distinguishable from no filter).
	HasFilter bool
}

// Invocation is one parsed @generate* decorator call found on a
// schema file header.
type Invocation struct {
	// Name is the decorator name without the leading '@'
	// (e.g. "generateGoEnv").
	Name string
	// File is the schema file whose header carried the decorator.
	File string
	// Line is the 1-based line of the decorator within File.
	Line int
	// Options holds the common codegen options.
	Options Options
	// Args holds the named arguments BEYOND the common options
	// (emitter-specific, e.g. package for the Go emitter), with one
	// quote layer stripped. Zero value: nil.
	Args map[string]string
	// Positional holds the bare (non key=value) argument tokens, in
	// source order. Zero value: nil.
	Positional []string
}

// OutputPath resolves the invocation's output path: absolute paths
// are used as is, relative paths resolve against the directory of the
// decorator's schema file (the same rule as @import, functional
// analysis §4.7). The result is cleaned.
func (inv *Invocation) OutputPath() string {
	if filepath.IsAbs(inv.Options.Path) {
		return filepath.Clean(inv.Options.Path)
	}
	return filepath.Clean(filepath.Join(filepath.Dir(inv.File), inv.Options.Path))
}

// Discover parses the codegen decorators of cfg (root decorators of
// all loaded files, including @import-ed ones) into Invocations in a
// deterministic order: config file processing order first, source
// order within a file.
//
// Only root decorators are codegen decorators (functional analysis
// §4.7 lists the codegen decorators under "Root decorators (in the
// header)"); item-level @generate* decorators are ignored by codegen
// — the command reports them via ItemDecoratorNames.
func Discover(cfg *load.Config) ([]*Invocation, error) {
	if cfg == nil {
		return nil, nil
	}
	var out []*Invocation
	seen := make(map[string]bool, len(cfg.Files))
	for _, file := range cfg.Files {
		if seen[file] {
			continue
		}
		seen[file] = true
		for _, dec := range cfg.RootDecorators[file] {
			if !strings.HasPrefix(dec.Name, DecoratorNamePrefix) {
				continue // not a codegen decorator
			}
			inv, err := parseInvocation(file, dec)
			if err != nil {
				return nil, fmt.Errorf("codegen: %s:%d: %w", file, dec.Position.Line, err)
			}
			out = append(out, inv)
		}
	}
	return out, nil
}

// parseInvocation parses one root codegen decorator into an
// Invocation. The caller (Discover) has already filtered by name
// prefix.
func parseInvocation(file string, dec *envspec.Decorator) (*Invocation, error) {
	inv := &Invocation{
		Name: dec.Name,
		File: file,
		Line: dec.Position.Line,
		Options: Options{
			Auto: true, // documented default (functional analysis §4.7)
		},
	}
	raw := ""
	switch dec.Kind {
	case envspec.DecoratorCall:
		raw = dec.Raw
	case envspec.DecoratorBare:
		// Bare form: equivalent to an empty call (@generateGoEnv).
	default:
		return nil, fmt.Errorf("@%s: use the call form @%s(...) or the bare form @%s",
			dec.Name, dec.Name, dec.Name)
	}
	chunks, err := splitTopLevel(raw, ',')
	if err != nil {
		return nil, fmt.Errorf("@%s: %w", dec.Name, err)
	}
	for _, chunk := range chunks {
		chunk = strings.TrimSpace(chunk)
		if chunk == "" {
			continue
		}
		key, val, hasVal := splitNamedArg(chunk)
		if !hasVal {
			// Bare token: known flags default to true, anything
			// else stays positional.
			switch strings.ToLower(unquoteArg(chunk)) {
			case "auto":
				inv.Options.Auto = true
				continue
			case "executewhenimported":
				inv.Options.ExecuteWhenImported = true
				continue
			}
			inv.Positional = append(inv.Positional, unquoteArg(chunk))
			continue
		}
		name := strings.ToLower(key)
		value := unquoteArg(strings.TrimSpace(val))
		switch name {
		case "path":
			if inv.Options.Path != "" {
				return nil, fmt.Errorf("@%s: duplicate path argument", dec.Name)
			}
			inv.Options.Path = value
		case "auto":
			b, err := parseBoolArg(name, value)
			if err != nil {
				return nil, fmt.Errorf("@%s: %w", dec.Name, err)
			}
			inv.Options.Auto = b
		case "executewhenimported":
			b, err := parseBoolArg(name, value)
			if err != nil {
				return nil, fmt.Errorf("@%s: %w", dec.Name, err)
			}
			inv.Options.ExecuteWhenImported = b
		case "filter":
			if inv.Options.HasFilter {
				return nil, fmt.Errorf("@%s: duplicate filter argument", dec.Name)
			}
			f, err := filter.ParseList([]string{value})
			if err != nil {
				return nil, fmt.Errorf("@%s: filter: %w", dec.Name, err)
			}
			inv.Options.Filter = f
			inv.Options.HasFilter = true
		default:
			// Emitter-specific option: carried through; the emitter
			// validates it.
			if inv.Args == nil {
				inv.Args = make(map[string]string)
			}
			if _, dup := inv.Args[key]; dup {
				return nil, fmt.Errorf("@%s: duplicate argument %q", dec.Name, key)
			}
			inv.Args[key] = value
		}
	}
	if inv.Options.Path == "" {
		return nil, fmt.Errorf("@%s: missing required path argument (path=\"<output file>\")", dec.Name)
	}
	return inv, nil
}

// ItemDecoratorNames returns the names of @generate* decorators found
// on schema ITEMS (sorted, deduplicated). Codegen decorators belong in
// the file header (root decorators); the command reports item-level
// occurrences as ignored.
func ItemDecoratorNames(cfg *load.Config) []string {
	if cfg == nil {
		return nil
	}
	seen := make(map[string]bool)
	var names []string
	for _, key := range sortedItemKeys(cfg.Items) {
		for _, dec := range cfg.Items[key].Decorators {
			if dec == nil || !strings.HasPrefix(dec.Name, DecoratorNamePrefix) {
				continue
			}
			if !seen[dec.Name] {
				seen[dec.Name] = true
				names = append(names, dec.Name)
			}
		}
	}
	return names
}

// sortedItemKeys returns the config item keys in sorted order.
func sortedItemKeys(items map[string]*load.Item) []string {
	keys := make([]string, 0, len(items))
	for key := range items {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

// splitNamedArg splits one argument chunk at the first '=' that is not
// inside quotes; the second result reports whether the chunk is a
// key=value form at all. The key keeps its original spelling (the
// common options are matched case-insensitively by the caller).
func splitNamedArg(chunk string) (key, val string, ok bool) {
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
			return chunk[:i], chunk[i+1:], true
		}
	}
	return "", "", false
}

// unquoteArg strips one layer of matching surrounding single/double
// quotes (backticks are not argument quotes in the decorator grammar)
// and trims the result.
func unquoteArg(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[0] == s[len(s)-1] {
		s = s[1 : len(s)-1]
	}
	return strings.TrimSpace(s)
}

// parseBoolArg parses a true/false option value.
func parseBoolArg(name, val string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("%s: invalid boolean %q (want true/false)", name, val)
	}
}

// splitTopLevel splits s at separators that are not inside quotes or
// nested (), [] or {} (quote- and nesting-aware, like the argument
// split of the @import decorator).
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
	if depth > 0 {
		return nil, fmt.Errorf("unbalanced parentheses in arguments")
	}
	return append(chunks, s[start:]), nil
}
