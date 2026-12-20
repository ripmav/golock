package commands

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/ripmav/golock/internal/resolve"
)

// renderEnv writes the resolved values as KEY=VALUE lines (WP E3S2
// scope item 3, env format), one line per key in deterministic
// (sorted) key order. Keys are never quoted; values follow
// quoteEnvValue. An empty resolved value renders as `KEY=` (the
// "undefined" case: the key is always listed, even without a value).
func renderEnv(res resolve.Result, w io.Writer) error {
	var b strings.Builder
	for _, key := range sortedResultKeys(res) {
		b.WriteString(key)
		b.WriteByte('=')
		b.WriteString(quoteEnvValue(res[key]))
		b.WriteByte('\n')
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// quoteEnvValue renders one value for the env format.
//
// Values that are safe to emit raw (no quoting triggers) are written
// as-is; an empty value is written as the empty string (`KEY=`).
// Otherwise the value is double-quoted and escaped with the standard
// double-quote conventions (WP E3S2 scope item 3):
//
//	\   -> \\
//	"   -> \"
//	LF  -> \n
//	$   -> \$
//
// `'`, backtick and `#` are literal inside double quotes and stay
// unescaped; they only trigger quoting (E3S2 task log). NOTE: the
// escape set follows the WP and standard conventions; envspec's
// current unescape does not collapse double backslash, so 1:1
// round-trip of literal backslashes through the parser is a
// documented follow-up (see TestQuoteEnvValueRoundTrip).
func quoteEnvValue(v string) string {
	if v == "" || !envValueNeedsQuoting(v) {
		return v
	}
	var b strings.Builder
	b.Grow(len(v) + 2)
	b.WriteByte('"')
	for i := 0; i < len(v); i++ {
		switch v[i] {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '$':
			b.WriteString(`\$`)
		default:
			b.WriteByte(v[i])
		}
	}
	b.WriteByte('"')
	return b.String()
}

// envValueNeedsQuoting reports whether v must be double-quoted in the
// env format. Triggers:
//
//   - characters that would change re-parsing or leak structure:
//     ' " \ ` $ # (envspec quote bytes, backslash, dollar references,
//     post-comment marker) and embedded newlines;
//   - leading/trailing space or tab (unquoted values are trimmed by
//     the loader, so whitespace at the edges must be quoted to
//     survive).
//
// Characters like `#` or a backtick are trigger-only (literal inside
// double quotes); `$` and `\` are additionally escaped (see
// quoteEnvValue) so a re-load does not re-expand them.
func envValueNeedsQuoting(v string) bool {
	if v == "" {
		return false
	}
	if v[0] == ' ' || v[0] == '\t' || v[len(v)-1] == ' ' || v[len(v)-1] == '\t' {
		return true
	}
	return strings.ContainsAny(v, "'\"\\`$#\n")
}

// renderJSON writes the resolved values as a JSON object
// (WP E3S2 scope item 3, json format): keys sorted (encoding/json
// marshals map keys in sorted order), two-space indentation, trailing
// newline. An empty result renders as `{}`.
// shortcut: the richer json-full shape (errors, metadata, sources)
// is a deferred follow-up.
func renderJSON(res resolve.Result, w io.Writer) error {
	if res == nil {
		res = resolve.Result{}
	}
	data, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return fmt.Errorf("commands: render json: %w", err)
	}
	data = append(data, '\n')
	_, err = w.Write(data)
	return err
}

// sortedResultKeys returns the result keys in deterministic
// (sorted) order.
func sortedResultKeys(res resolve.Result) []string {
	keys := make([]string, 0, len(res))
	for k := range res {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
