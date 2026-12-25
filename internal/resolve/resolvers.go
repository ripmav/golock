package resolve

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"unicode/utf8"

	"github.com/ripmav/golock/internal/envspec"
)

// literalResolver returns the literal text verbatim (single-quoted
// sections were already de-quoted by the parser; no further processing).
func literalResolver(_ *Scope, ex envspec.Expr, _ int) (string, error) {
	return ex.Text, nil
}

// refResolver resolves `$VAR`/`${VAR}`: process.env first (highest
// layer), then the resolved config value, then the GOLOCK_* builtins
// (E12S3, internal/platform); unknown keys yield *UnknownRefError
// (WP E2S4 base resolver `ref`).
func refResolver(s *Scope, ex envspec.Expr, _ int) (string, error) {
	return s.lookup(ex.Text)
}

// concatResolver joins the resolved Parts in order (`pre${ITEM}post`).
func concatResolver(s *Scope, ex envspec.Expr, depth int) (string, error) {
	var b strings.Builder
	for _, p := range ex.Parts {
		v, err := s.eval(p, depth+1)
		if err != nil {
			return "", err
		}
		b.WriteString(v)
	}
	return b.String(), nil
}

// fallbackResolver resolves `${VAR:-default}` / `${VAR-default}`: the
// ref value when it exists and is non-empty, otherwise the default.
//
// A missing ref (unknown) triggers the default; other ref errors
// (exec failures, depth caps) propagate. Default nil and &Expr{} are
// treated identically (empty default) — this normalizes the E1S4
// deviation where Expand always sets Default.
func fallbackResolver(s *Scope, ex envspec.Expr, depth int) (string, error) {
	if ex.Ref == nil {
		return "", errors.New("resolve: fallback expression without reference")
	}
	v, err := s.eval(*ex.Ref, depth+1)
	if err == nil {
		if v != "" {
			return v, nil
		}
	} else if !IsUnknownRef(err) {
		return "", err
	}
	// Missing or empty: use the default. A nil Default behaves exactly
	// like &Expr{} (zero-value literal → empty string).
	if ex.Default == nil {
		return "", nil
	}
	return s.eval(*ex.Default, depth+1)
}

// execResolver runs `$(cmd)` directly — no shell, no `sh -c` wrapper
// (security: no shell injection). The command text is split into
// command + args with simple quote awareness; exec.CommandContext
// applies the engine's timeout; trailing newlines are trimmed and a
// non-zero exit code is a resolution error.
func execResolver(s *Scope, ex envspec.Expr, _ int) (string, error) {
	fields, err := splitCommand(ex.Text)
	if err != nil {
		return "", fmt.Errorf("resolve: exec %q: %w", ex.Text, err)
	}
	if len(fields) == 0 {
		return "", errors.New("resolve: exec " + fmt.Sprintf("%q", ex.Text) + ": empty command")
	}
	ctx := context.Background()
	if s.eng.execTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.eng.execTimeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, fields[0], fields[1:]...)
	out, err := cmd.Output()
	if err != nil {
		if ee, ok := errors.AsType[*exec.ExitError](err); ok {
			return "", fmt.Errorf("resolve: exec %q: command exited with code %d: %s", ex.Text, ee.ExitCode(), clipStderr(ee.Stderr))
		}
		return "", fmt.Errorf("resolve: exec %q: %w", ex.Text, err)
	}
	// Trim trailing newlines (incl. CR on Windows-style output).
	return strings.TrimRight(string(out), "\r\n"), nil
}

// splitCommand splits raw command text into fields, honoring single and
// double quotes (quotes removed; inside double quotes `\$`, `\"`, `\\`
// and a backtick escape unescape; a backslash outside quotes escapes
// one byte).
// No shell semantics beyond quoting — this is the deliberate no-shell
// boundary (no pipes, globs, redirects or variable expansion inside the
// command text; those would require a shell, which is forbidden).
// clipStderr shortens command stderr for error messages: at most ~200
// bytes, cut at a UTF-8 rune boundary (never mid-rune), with a
// trailing ellipsis when truncated. Empty input yields an empty string.
func clipStderr(stderr []byte) string {
	const maxLen = 200
	if len(stderr) == 0 {
		return ""
	}
	s := string(stderr)
	if len(s) <= maxLen {
		return s
	}
	// Cut at maxLen, then walk back to a rune boundary.
	cut := maxLen
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

func splitCommand(text string) ([]string, error) {
	var fields []string
	var cur strings.Builder
	inField := false
	flush := func() {
		if inField {
			fields = append(fields, cur.String())
			cur.Reset()
			inField = false
		}
	}
	for i := 0; i < len(text); {
		c := text[i]
		switch {
		case c == '\'' || c == '"':
			q := c
			inField = true
			i++
			for i < len(text) && text[i] != q {
				if q == '"' && text[i] == '\\' && i+1 < len(text) &&
					(text[i+1] == '$' || text[i+1] == '"' || text[i+1] == '\\' || text[i+1] == '`') {
					i++
				}
				cur.WriteByte(text[i])
				i++
			}
			if i == len(text) {
				return nil, fmt.Errorf("unterminated %c quote in command", q)
			}
			i++ // closing quote
		case c == '\\' && i+1 < len(text):
			cur.WriteByte(text[i+1])
			inField = true
			i += 2
		case c == ' ' || c == '\t' || c == '\n':
			flush()
			i++
		default:
			cur.WriteByte(c)
			inField = true
			i++
		}
	}
	flush()
	return fields, nil
}
