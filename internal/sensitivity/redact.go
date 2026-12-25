package sensitivity

import "strings"

// RedactedValue is the replacement for sensitive non-string (composite)
// values in redacted output (§6.2).
const RedactedValue = "[REDACTED]"

const (
	MaskRune      = '▒'
	MaskPrefixLen = 2 // leading characters the §6.2 mask keeps in plain text
)

// Mask returns the §6.2 redacted form of a sensitive string: the first
// MaskPrefixLen characters, then one MaskRune per remaining character
// ("mysecret" → "my▒▒▒▒▒▒"). Length stays visible by design.
//
// Shape rules, all in the safe direction (the full value never appears
// in the output): composite literals become RedactedValue; values of at
// most MaskPrefixLen characters are fully masked — a 2-character prefix
// would expose the entire secret; values shorter than ShortValueLen are
// fully masked unless allowShortValue=true, because for a short secret
// a 2-character prefix reveals too large a share of a small value space
// (WP E4S2 interpretation; the option is consumed here on top of its
// plausibility-rule use).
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

// Redacts reports whether output routes must redact the item's value.
func (r Result) Redacts() bool { return r.Sensitive && r.Options.Redact }
