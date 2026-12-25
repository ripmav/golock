// Package filter implements the selector language for --filter
// (WP E3S5).
//
// A filter expression is a comma-separated list of selectors. Each
// selector is one of:
//
//	KEY          exact key name (e.g. STRIPE_KEY)
//	GLOB         key glob with `*` (any run) and `?` (one char)
//	@name        decorator selector — matches items carrying a
//	             decorator of that name
//	#tag         tag selector — matches items whose @tag(...)
//	             decorator lists tag
//
// A selector may be negated with a leading `!`.
//
// Matching semantics (union minus negation): an item matches when it
// matches at least one positive selector AND matches no negative
// selector. Formally: matched = (∪ positive) \ (∪ negative).
//
// The language lives in its own package so future commands (--filter on
// run/printenv/explain) and E2S2 pick/omit integration can reuse it;
// load only needs to Apply it to a *load.Config.
package filter

import (
	"fmt"
	"sort"
	"strings"

	"github.com/ripmav/golock/internal/load"
)

// SelectorKind distinguishes the selector forms.
type SelectorKind uint8

const (
	// SelectorKey is an exact key name.
	SelectorKey SelectorKind = iota
	// SelectorGlob is a key glob (`*` and `?` wildcards).
	SelectorGlob
	// SelectorDecorator is `@name`; matches items carrying a
	// decorator with that name (any syntax form: bare, value or
	// call — the value is not inspected).
	SelectorDecorator
	// SelectorTag is `#tag`; matches items whose @tag(...) call
	// decorator lists the tag.
	SelectorTag
)

// Selector is one parsed selector.
type Selector struct {
	Kind SelectorKind
	// Text is the key name, glob pattern, decorator name (without `@`)
	// or tag name (without `#`), verbatim.
	Text   string
	Negate bool // `!`-prefixed selector
}

// String renders the selector back to its source form.
func (s Selector) String() string {
	var b strings.Builder
	if s.Negate {
		b.WriteByte('!')
	}
	switch s.Kind {
	case SelectorDecorator:
		b.WriteByte('@')
		b.WriteString(s.Text)
	case SelectorTag:
		b.WriteByte('#')
		b.WriteString(s.Text)
	default:
		b.WriteString(s.Text)
	}
	return b.String()
}

// Filter is a parsed filter expression: a list of (possibly negated)
// selectors with union-minus-negation semantics.
type Filter struct {
	selectors []Selector
}

// ParseList parses one or more filter expressions (e.g. repeated
// --filter flags) into a Filter; within one expression, selectors are
// comma-separated and empty segments are ignored, so `A,B,` works. The
// selector order follows the expression order; malformed selectors are
// errors.
func ParseList(expressions []string) (*Filter, error) {
	var f Filter
	count := 0
	for _, expr := range expressions {
		for seg := range strings.SplitSeq(expr, ",") {
			seg = strings.TrimSpace(seg)
			if seg == "" {
				continue
			}
			s, err := parseSelector(seg)
			if err != nil {
				return nil, err
			}
			f.selectors = append(f.selectors, s)
			count++
		}
	}
	if count == 0 {
		return nil, fmt.Errorf("filter: empty selector list")
	}
	return &f, nil
}

func parseSelector(s string) (Selector, error) {
	negate := false
	if strings.HasPrefix(s, "!") {
		negate = true
		s = strings.TrimSpace(s[1:])
	}
	switch {
	case strings.HasPrefix(s, "@"):
		name := s[1:]
		if name == "" {
			return Selector{}, fmt.Errorf("filter: empty decorator selector %q", s)
		}
		if strings.ContainsAny(name, " \t!@#") {
			return Selector{}, fmt.Errorf("filter: invalid decorator selector %q", s)
		}
		return Selector{Kind: SelectorDecorator, Text: name, Negate: negate}, nil
	case strings.HasPrefix(s, "#"):
		tag := s[1:]
		if tag == "" {
			return Selector{}, fmt.Errorf("filter: empty tag selector %q", s)
		}
		if strings.ContainsAny(tag, " \t!@#") {
			return Selector{}, fmt.Errorf("filter: invalid tag selector %q", s)
		}
		return Selector{Kind: SelectorTag, Text: tag, Negate: negate}, nil
	case s == "":
		return Selector{}, fmt.Errorf("filter: empty selector")
	}
	kind := SelectorKey
	if strings.ContainsAny(s, "*?") {
		kind = SelectorGlob
	}
	return Selector{Kind: kind, Text: s, Negate: negate}, nil
}

// Selectors returns a copy of the parsed selectors.
func (f *Filter) Selectors() []Selector {
	out := make([]Selector, len(f.selectors))
	copy(out, f.selectors)
	return out
}

// Matches reports whether item satisfies the filter under
// union-minus-negation semantics. A filter without positive selectors
// matches nothing (pure negation only subtracts).
func (f *Filter) Matches(item *load.Item) bool {
	if item == nil {
		return false
	}
	positive := false
	for i := range f.selectors {
		s := &f.selectors[i]
		if !matchesSelector(s, item) {
			continue
		}
		if s.Negate {
			return false
		}
		positive = true
	}
	return positive
}

func matchesSelector(s *Selector, item *load.Item) bool {
	switch s.Kind {
	case SelectorKey:
		return item.Key == s.Text
	case SelectorGlob:
		return globMatch(s.Text, item.Key)
	case SelectorDecorator:
		return hasDecorator(item, s.Text)
	case SelectorTag:
		return hasTag(item, s.Text)
	}
	return false
}

// hasDecorator reports whether the item carries a decorator with the
// given name (any syntax form; the value is not inspected).
func hasDecorator(item *load.Item, name string) bool {
	for _, d := range item.Decorators {
		if d != nil && d.Name == name {
			return true
		}
	}
	return false
}

// hasTag reports whether the item carries an @tag(...) decorator whose
// arguments list the given tag (comma-separated, trimmed). Quoted tag
// arguments are stripped of a surrounding SAME-quote pair per segment
// (envspec keeps quoted arguments verbatim in Decorator.Raw; asymmetric
// quotes stay verbatim).
func hasTag(item *load.Item, tag string) bool {
	for _, d := range item.Decorators {
		if d == nil || d.Name != "tag" {
			continue
		}
		for t := range strings.SplitSeq(d.Raw, ",") {
			if unquoteTag(strings.TrimSpace(t)) == tag {
				return true
			}
		}
	}
	return false
}

// unquoteTag strips one surrounding quote pair from s and trims the
// result; s is returned unchanged unless both ends carry the same quote
// character and the content is at least one byte long.
func unquoteTag(s string) string {
	if len(s) >= 2 {
		q := s[0]
		if (q == '"' || q == '\'' || q == '`') && s[len(s)-1] == q {
			return strings.TrimSpace(s[1 : len(s)-1])
		}
	}
	return s
}

// Apply returns a copy of cfg whose Items contain only the items that
// match the filter (WP E3S5 scope item 3: the filter limits which keys
// are resolved/validated, so it must be applied to load.Config.Items
// BEFORE resolve.Resolve). Metadata is carried over unchanged; Warnings
// starts empty (load warnings are reported by the caller before
// filtering); the input cfg is not modified.
//
// Transitive reference dependencies of filtered items are NOT pulled in
// (documented simplification; §3.3 inspiration mentions them, the WP
// core does not require them) — a filtered item that references a
// filtered-out key fails with resolve's unknown-reference error.
func (f *Filter) Apply(cfg *load.Config) *load.Config {
	if cfg == nil {
		return nil
	}
	out := &load.Config{
		Items:          make(map[string]*load.Item, len(cfg.Items)),
		Files:          cfg.Files,
		RootDecorators: cfg.RootDecorators,
		CurrentEnv:     cfg.CurrentEnv,
		CurrentEnvFlag: cfg.CurrentEnvFlag,
	}
	for _, key := range sortedItemKeys(cfg.Items) {
		if item := cfg.Items[key]; f.Matches(item) {
			out.Items[key] = item
		}
	}
	return out
}

// globMatch matches a key against a pattern with `*` (any run, including
// none) and `?` (exactly one character); other characters match
// literally. Classic two-pointer backtracking, stdlib only.
func globMatch(pattern, s string) bool {
	var (
		p, sp       int
		star, sStar = -1, 0
	)
	for sp < len(s) {
		switch {
		case p < len(pattern) && pattern[p] == '?':
			p++
			sp++
		case p < len(pattern) && pattern[p] == '*':
			star = p
			p++
			sStar = sp
		case p < len(pattern) && pattern[p] == s[sp]:
			p++
			sp++
		case star >= 0:
			// Backtrack: let the last `*` swallow one more char.
			p = star + 1
			sStar++
			sp = sStar
		default:
			return false
		}
	}
	// Remaining pattern chars must all be `*`.
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

func sortedItemKeys(items map[string]*load.Item) []string {
	keys := make([]string, 0, len(items))
	for k := range items {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
