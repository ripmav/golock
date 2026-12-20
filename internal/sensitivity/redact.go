package sensitivity

import "strings"

// RedactedValue is the replacement for sensitive non-string (composite)
// values in redacted output (§6.2).
const RedactedValue = "[REDACTED]"

const (
	// MaskRune is the masking character of the §6.2 mask: every masked
	// character becomes one MaskRune.
	MaskRune = '▒'
	// MaskPrefixLen is the number of leading characters the §6.2 mask
	// keeps in plain text (mysecret → my▒▒▒▒▒▒).
	MaskPrefixLen = 2
)

// Mask returns the §6.2 redacted form of a sensitive string value: the
// first MaskPrefixLen characters followed by one MaskRune per remaining
// character ("mysecret" → "my" + 6 MaskRunes).
//
// Three shape rules refine the mask, all in the safe direction (the
// full value is never part of the output):
//
//   - composite (non-string) values — `{…}`/`[…]` literals — become
//     RedactedValue ("[REDACTED]"), per §6.2;
//   - values of at most MaskPrefixLen characters are fully masked (one
//     MaskRune per character): keeping a 2-character prefix would expose
//     the entire secret;
//   - short values (fewer than ShortValueLen characters) are fully
//     masked unless `@sensitive(allowShortValue=true)` — for a short
//     secret a 2-character prefix reveals too large a share of a small
//     value space (WP E4S2 interpretation; the option is consumed here
//     on top of its plausibility-rule use).
//
// The empty string has no secret content and is returned unchanged.
// Length stays visible by design (the §6.2 mask shape).
func Mask(value string, opts Options) string {
	if value == "" {
		return ""
	}
	if isCompositeValue("", value) {
		return RedactedValue
	}
	runes := []rune(value)
	keep := 0
	if len(runes) > MaskPrefixLen &&
		(len(runes) >= ShortValueLen || opts.AllowShortValue) {
		keep = MaskPrefixLen
	}
	return string(runes[:keep]) + strings.Repeat(string(MaskRune), len(runes)-keep)
}

// Redacts reports whether the item's value must be redacted in output
// routes: the item is sensitive AND its effective `@sensitive` options
// carry redact=true (the E4S1 model, consumed by E4S2).
func (r Result) Redacts() bool { return r.Sensitive && r.Options.Redact }
