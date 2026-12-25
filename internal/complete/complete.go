// Package complete generates shell completion scripts for the golock CLI
// from the kong grammar model (WP E12S2).
//
// Generation is pure: the same *kong.Kong always produces the same script
// — no host-specific data (no paths, no versions), no I/O, deterministic
// walk order (root level first, then depth-first pre-order over the
// command tree, children and flags in model order). The scripts embed the
// command/flag knowledge of the CURRENT grammar snapshot at generation
// time; the completion logic itself is a small per-shell function that
// walks the typed words against the embedded table.
//
// Scope: subcommands (incl. nested groups and aliases) + static flags
// (long, short, aliases; hidden excluded). Value flags complete the flag
// NAME only — value words are marked so the completion logic can skip
// them ("values stay to the shell default", WP E12S2). Positional
// argument completion is out of scope.
//
// The design is clean-room (ADR 0002) and hand-rolled from kong's public
// grammar model (Kong.Model → Node.Children/Flags, Flag.Name/Short/
// Hidden/Aliases): kong v1.17.0 — the pinned and latest version — has no
// built-in completion for any shell (ADR 0004 correction, WP E12S2).
package complete

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/alecthomas/kong"
)

// Shell names accepted by Generate.
const (
	Bash       = "bash"
	Fish       = "fish"
	Powershell = "powershell"
	Zsh        = "zsh"
)

// Shells lists the supported completion shells in the canonical order
// used in docs and error messages listing the valid values.
var Shells = []string{Zsh, Bash, Fish, Powershell}

// Level is one command level of the grammar: the application root (Path
// "") or a subcommand path ("load", "proxy", "proxy grant", ...).
type Level struct {
	// Path is the space-joined command names from the application root
	// down to this level's command (the command's own name included;
	// "" for the root level). It is the key the generated tables are
	// indexed by and the key the shell walks build while descending.
	Path string
	// Candidates are the completable words of this level: visible
	// subcommand names and aliases, then the visible flags (long name,
	// aliases, short form) — in model order.
	Candidates []string
	// ValueFlags is the subset of Candidates that consume a separate
	// value word (everything that is not a bool flag or counter), in
	// the same long/alias/short forms.
	ValueFlags []string
}

// Levels walks the kong grammar model k and returns one Level per command
// level, deterministically: the root level first, then a depth-first
// pre-order walk of the command tree (children in model order). Hidden
// commands and hidden flags are excluded; command aliases and flag
// aliases are included. Levels without candidates (e.g. a leaf command
// without flags) are returned as empty levels so the generated tables
// cover the whole tree uniformly.
func Levels(k *kong.Kong) []Level {
	if k == nil || k.Model == nil {
		return nil
	}
	levels := make([]Level, 0, 16)
	levels = append(levels, levelFor(k.Model.Node))
	walkChildren(k.Model.Node, &levels)
	return levels
}

// walkChildren appends the levels of n's visible command children and
// their descendants (depth-first pre-order).
func walkChildren(n *kong.Node, levels *[]Level) {
	for _, child := range n.Children {
		if child.Type != kong.CommandNode || child.Hidden {
			continue
		}
		*levels = append(*levels, levelFor(child))
		walkChildren(child, levels)
	}
}

// levelFor builds the Level describing what a command node can complete:
// its visible children (names + aliases) and its visible flags.
func levelFor(n *kong.Node) Level {
	l := Level{Path: pathOf(n)}
	for _, child := range n.Children {
		if child.Type != kong.CommandNode || child.Hidden {
			continue
		}
		l.Candidates = append(l.Candidates, child.Name)
		l.Candidates = append(l.Candidates, child.Aliases...)
	}
	for _, f := range n.Flags {
		if f.Hidden {
			continue
		}
		names := flagNames(f)
		l.Candidates = append(l.Candidates, names...)
		if flagTakesValue(f) {
			l.ValueFlags = append(l.ValueFlags, names...)
		}
	}
	return l
}

// pathOf returns the space-joined names of the command nodes from the
// application root down to n (n's own name included) — the level key.
// The application root itself is the "" level.
func pathOf(n *kong.Node) string {
	if n.Type == kong.ApplicationNode {
		return ""
	}
	var parts []string
	for p := n; p != nil && p.Type == kong.CommandNode; p = p.Parent {
		parts = append([]string{p.Name}, parts...)
	}
	return strings.Join(parts, " ")
}

// flagNames returns the completable tokens of a flag: the long name,
// the aliases (single-rune aliases render in short form -x, mirroring
// kong's own parse-time matching), then the short form (if any).
func flagNames(f *kong.Flag) []string {
	out := []string{"--" + f.Name}
	for _, alias := range f.Aliases {
		if utf8.RuneCountInString(alias) == 1 {
			out = append(out, "-"+alias)
		} else {
			out = append(out, "--"+alias)
		}
	}
	if f.Short != 0 {
		out = append(out, "-"+string(f.Short))
	}
	return out
}

// flagTakesValue reports whether f consumes a separate value word —
// mirroring kong's own rendering (Flag.String appends "=<placeholder>"
// for everything that is not a bool flag or counter).
func flagTakesValue(f *kong.Flag) bool {
	return !f.IsBool() && !f.IsCounter()
}

// Generate returns the completion script for the given shell (one of
// Shells), generated from the kong grammar model k (k.Model). An
// unsupported shell is an error listing the valid shells. The result
// ends with a newline.
func Generate(shell string, k *kong.Kong) (string, error) {
	levels := Levels(k)
	name := appName(k)
	switch shell {
	case Bash:
		return bashScript(name, levels), nil
	case Fish:
		return fishScript(name, levels), nil
	case Powershell:
		return powershellScript(name, levels), nil
	case Zsh:
		return zshScript(name, levels), nil
	default:
		return "", fmt.Errorf("unsupported shell %q: expected one of %s", shell, strings.Join(Shells, ", "))
	}
}

// appName returns the application name from the grammar (kong.Name or the
// grammar's root node), falling back to "golock" for a nil/empty model.
func appName(k *kong.Kong) string {
	if k != nil && k.Model != nil && k.Model.Name != "" {
		return k.Model.Name
	}
	return "golock"
}

// ident turns the application name into a safe function-name prefix for
// the generated scripts (the name comes from the grammar, e.g. "golock"
// → "_golock"): every character outside [A-Za-z0-9_] becomes "_", and a
// leading digit is guarded with "_".
func ident(name string) string {
	var b strings.Builder
	b.WriteByte('_')
	for _, r := range name {
		switch {
		case r == '_', 'a' <= r && r <= 'z', 'A' <= r && r <= 'Z', '0' <= r && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}

// wrapWords breaks words into lines of at most width runes (greedy,
// never splitting a word), each prefixed with indent. Used for shell
// literals that may span lines natively (zsh array bodies, PowerShell
// array elements).
func wrapWords(words []string, width int, indent string) []string {
	var lines []string
	cur := ""
	flush := func() {
		if cur != "" {
			lines = append(lines, indent+cur)
			cur = ""
		}
	}
	for _, w := range words {
		sep := " "
		if cur == "" {
			sep = ""
		}
		if cur != "" && len([]rune(indent+cur+sep+w)) > width {
			flush()
			sep = ""
		}
		cur += sep + w
	}
	flush()
	return lines
}
