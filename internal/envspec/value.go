package envspec

import (
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Value is a parsed, typed value (WP E1S2).
//
// It is a single struct (no interface hierarchy) and the zero value is
// usable: TypeString with empty Text. Text always holds the canonical
// export form of the value:
//
//   - string: the (trimmed, or unquoted/unescaped, or triple-raw) text;
//   - int:    decimal via strconv.FormatInt;
//   - float:  strconv.FormatFloat(f, 'g', -1, 64);
//   - bool:   "true" or "false";
//   - url:    the trimmed input text (no normalization in M1);
//   - timestamp: the parsed time re-formatted as RFC 3339;
//   - path:   the trimmed input text (no cleaning).
type Value struct {
	Type  Type
	Text  string
	Int   int64
	Float float64
	Bool  bool
	Time  time.Time
}

// maxSafeInteger is the JavaScript Number.MAX_SAFE_INTEGER (2^53-1);
// auto-coercion to int stops at this bound (§4.3).
const maxSafeInteger = 9007199254740991

// ParseValue parses the raw value text of a config item (E1S1 raw capture,
// PostComment already separated) into a typed Value.
//
// Quote handling (§4.3): leading/trailing whitespace is trimmed; if the
// value starts with a quote character the quotes are removed and escapes
// are processed (`\<quote>` → quote in all styles; `\$` → `$` and `\n` →
// newline only for `"` and backtick — single-quoted values perform no
// expansion and no `\$`-unescape). Triple-quote forms (`"""…"""`,
// ``` ```…``` ```) keep their content as-is: NO escape processing and no
// trimming (newlines preserved). Unquoted values are simply trimmed.
//
// An empty (or whitespace-only) raw value is valid for every type and
// yields the zero typed fields; the required/optional policy is E1S3/E2.
// For types other than string the content is trimmed before validation
// (§4.4), so quoted values such as `" 8080 "` still parse as int.
func ParseValue(raw string, t Type) (Value, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Value{Type: t}, nil
	}
	switch {
	case strings.HasPrefix(s, `"""`) || strings.HasPrefix(s, "```"):
		content, ok := unquoteTriple(s)
		if !ok {
			return Value{}, fmt.Errorf("envspec: unterminated triple-quoted value")
		}
		return parseTyped(content, t)
	case isQuoteByte(s[0]):
		content, ok := unquoteSingle(s)
		if !ok {
			return Value{}, fmt.Errorf("envspec: unterminated quoted value")
		}
		return parseTyped(unescape(content, s[0]), t)
	default:
		return parseTyped(s, t)
	}
}

// parseTyped validates and converts already-unquoted content for the given
// type. An empty content is valid for every type (zero typed fields).
func parseTyped(content string, t Type) (Value, error) {
	v := Value{Type: t}
	if t != TypeString {
		// §4.4: all types except string trim before validation.
		content = strings.TrimSpace(content)
	}
	if content == "" {
		return v, nil
	}
	switch t {
	case TypeString:
		v.Text = content
	case TypeInt:
		// Explicit type = validation only: ParseInt semantics for
		// sign/leading zeros (base 10, so no hex).
		n, err := strconv.ParseInt(content, 10, 64)
		if err != nil {
			return Value{}, fmt.Errorf("envspec: invalid int value %q: %w", content, err)
		}
		v.Int = n
		v.Text = strconv.FormatInt(n, 10)
	case TypeFloat:
		f, err := strconv.ParseFloat(content, 64)
		if err != nil {
			return Value{}, fmt.Errorf("envspec: invalid float value %q: %w", content, err)
		}
		// Note: ParseFloat semantics also accept "inf"/"NaN" spellings;
		// the WP defines the float type as exactly ParseFloat.
		v.Float = f
		v.Text = strconv.FormatFloat(f, 'g', -1, 64)
	case TypeBool:
		switch strings.ToLower(content) {
		case "t", "true", "yes", "on", "1":
			v.Bool = true
		case "f", "false", "no", "off", "0":
			v.Bool = false
		default:
			return Value{}, fmt.Errorf("envspec: invalid bool value %q", content)
		}
		v.Text = strconv.FormatBool(v.Bool)
	case TypeURL:
		u, err := url.Parse(content)
		if err != nil {
			return Value{}, fmt.Errorf("envspec: invalid url value %q: %w", content, err)
		}
		// M1 basics: scheme and host are required; the full option set
		// (allowedProtocols, host checks, …) comes later.
		if u.Scheme == "" {
			return Value{}, fmt.Errorf("envspec: invalid url value %q: missing scheme", content)
		}
		if u.Host == "" {
			return Value{}, fmt.Errorf("envspec: invalid url value %q: missing host", content)
		}
		v.Text = content
	case TypeTimestamp:
		ts, err := time.Parse(time.RFC3339, content)
		if err != nil {
			return Value{}, fmt.Errorf("envspec: invalid timestamp value %q: %w", content, err)
		}
		v.Time = ts
		v.Text = ts.Format(time.RFC3339)
	case TypePath:
		// "Nicht leer" is subsumed by the empty-value rule above (the
		// required/optional policy lives in E1S3/E2); only NUL bytes are
		// rejected here.
		if strings.IndexByte(content, 0) >= 0 {
			return Value{}, fmt.Errorf("envspec: invalid path value: contains NUL byte")
		}
		v.Text = content
	default:
		return Value{}, fmt.Errorf("envspec: unknown type %d", uint8(t))
	}
	return v, nil
}

// unquoteTriple strips a complete `"""…"""` or ``` ```…``` ``` wrapper.
// The content is returned as-is (no escape processing, no trimming).
func unquoteTriple(s string) (string, bool) {
	tri := s[:3]
	if len(s) >= 6 && strings.HasSuffix(s, tri) {
		return s[3 : len(s)-3], true
	}
	return "", false
}

// unquoteSingle strips a complete single-line single-quote, double-quote
// or backtick wrapper, honoring `\<char>` escapes while locating the
// closing quote.
func unquoteSingle(s string) (string, bool) {
	q := s[0]
	for i := 1; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == q {
			return s[1:i], true
		}
	}
	return "", false
}

// unescape applies the §4.3 escape rules to quoted content:
// `\<quote>` → quote (all styles); `\$` → `$` and `\n` → newline only for
// `"` and backtick (single-quoted: no expansion, no `\$`-unescape).
// Unrecognized escapes keep the backslash literally (design decision:
// §4.3 defines only the escapes above; dropping unknown backslashes would
// silently rewrite content).
func unescape(content string, q byte) string {
	var b strings.Builder
	b.Grow(len(content))
	for i := 0; i < len(content); i++ {
		c := content[i]
		if c == '\\' && i+1 < len(content) {
			n := content[i+1]
			switch {
			case n == q:
				b.WriteByte(q)
				i++
				continue
			case q != '\'' && (n == '$' || n == 'n'):
				if n == '$' {
					b.WriteByte('$')
				} else {
					b.WriteByte('\n')
				}
				i++
				continue
			}
			b.WriteByte('\\')
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// InferType reports the type an unquoted raw value auto-coerces to
// (§4.3/§4.12). It never fails; unknown shapes yield TypeString.
//
// Rules: the value is trimmed first (unquoted values lose surrounding
// whitespace, §4.3); quoted values (any style, including triple) are
// always strings; exactly `true`/`false` (case-sensitive) coerce to bool;
// `null` is deliberately NOT coerced; integers must round-trip
// (FormatInt == raw), carry no sign/leading zeros/hex/exponent and stay
// within |v| ≤ 9007199254740991 (JS MAX_SAFE_INTEGER); floats must
// round-trip via FormatFloat('g', -1, 64) — deviation from JS: exponent
// forms like `1e-7` (and `-0`, whose JS String() is "0") stay strings.
// Function-call-like values also yield TypeString here; their resolution
// and return-type coercion are E1S4.
func InferType(raw string) Type {
	s := strings.TrimSpace(raw)
	if s == "" {
		return TypeString
	}
	if isQuoteByte(s[0]) {
		return TypeString
	}
	if s == "true" || s == "false" {
		return TypeBool
	}
	if isSafeInt(s) {
		return TypeInt
	}
	if isRoundTripFloat(s) {
		return TypeFloat
	}
	return TypeString
}

// isSafeInt reports whether s is a decimal integer literal that survives
// the JS auto-coercion round-trip within the safe-integer bound.
func isSafeInt(s string) bool {
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return false
	}
	if v > maxSafeInteger || v < -maxSafeInteger {
		return false
	}
	// Round-trip: rejects "+5", "01", "0x10", "1e5", "-0", …
	return strconv.FormatInt(v, 10) == s
}

// isRoundTripFloat reports whether s survives ParseFloat +
// FormatFloat('g', -1, 64) unchanged. Negative zero is rejected: JS
// String(-0) is "0", so -0 stays a string (§4.3); Go's FormatFloat would
// otherwise preserve the sign bit.
func isRoundTripFloat(s string) bool {
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return false
	}
	if f == 0 && math.Signbit(f) {
		return false
	}
	return strconv.FormatFloat(f, 'g', -1, 64) == s
}
