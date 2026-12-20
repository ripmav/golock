package commands

import (
	"sort"
	"strings"

	"github.com/ripmav/golock/internal/errs"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/resolve"
	"github.com/ripmav/golock/internal/sensitivity"
)

// maskedSecret pairs one secret value with its §6.2 mask (the
// replacement text used when the secret occurs in output).
type maskedSecret struct {
	secret string
	masked string
}

// redactSecrets returns a copy of res with every sensitive value
// redacted (WP E4S2, §6.2): each value of an item the sensitivity
// model marks as redactable (sensitive + `redact` option on) is
// replaced by its §6.2 mask — first 2 characters + ▒, composite values
// become [REDACTED] (sensitivity.Mask) — and the secret is masked
// wherever it is embedded in another value (exact-string,
// longest-first matching). Items that are not sensitive (@public,
// @sensitive=false — the E4S1 determination model, fixing the E3S2
// decorator-presence check) or carry redact=false are left untouched
// and their values are not registered as secrets. Keys are not secrets
// and are never redacted.
//
// Note on error messages: they deliberately keep the errs scrubbing
// placeholder (***, complete removal) instead of the ▒ mask — see
// scrubbedError.
func redactSecrets(cfg *load.Config, res resolve.Result) resolve.Result {
	pairs := collectMaskedSecrets(cfg, res)
	out := make(resolve.Result, len(res))
	for key, value := range res {
		out[key] = scrubMasked(pairs, value)
	}
	return out
}

// scrubOutput redacts the registered sensitive values from text (WP
// E4S2: the explain output route).
func scrubOutput(cfg *load.Config, res resolve.Result, text string) string {
	return scrubMasked(collectMaskedSecrets(cfg, res), text)
}

// collectMaskedSecrets gathers the secrets to mask for output routes:
// for every item the sensitivity model marks Redacts(), its resolved
// value and (when different) its raw value, each paired with its §6.2
// mask. Duplicates collapse (first registration in key order wins);
// the result is sorted longest-first (ties lexicographic) so the
// scrubbing match is deterministic and overlap-safe.
func collectMaskedSecrets(cfg *load.Config, res resolve.Result) []maskedSecret {
	if cfg == nil {
		return nil
	}
	report := sensitivity.Analyze(cfg, sensitivity.Model{})
	bySecret := make(map[string]string, len(cfg.Items)*2)
	for _, key := range sortedItemKeys(cfg.Items) {
		item := cfg.Items[key]
		result := report.Results[key]
		if !result.Redacts() {
			continue
		}
		register := func(secret string) {
			if secret == "" {
				return
			}
			mask := sensitivity.Mask(secret, result.Options)
			if old, dup := bySecret[secret]; dup {
				// The same secret value under two items with
				// different options: the strictest mask wins
				// (fail-safe, WP E4S2).
				if stricterMask(mask, old) {
					bySecret[secret] = mask
				}
				return
			}
			bySecret[secret] = mask
		}
		if v, ok := res[key]; ok {
			register(v)
		}
		if item != nil && item.RawValue != "" && item.RawValue != res[key] {
			register(item.RawValue)
		}
	}
	pairs := make([]maskedSecret, 0, len(bySecret))
	for secret, masked := range bySecret {
		pairs = append(pairs, maskedSecret{secret: secret, masked: masked})
	}
	sort.Slice(pairs, func(i, j int) bool {
		if len(pairs[i].secret) != len(pairs[j].secret) {
			return len(pairs[i].secret) > len(pairs[j].secret)
		}
		return pairs[i].secret < pairs[j].secret
	})
	return pairs
}

// stricterMask reports whether candidate hides more of the secret
// than current: [REDACTED] is the strictest form; otherwise the mask
// with fewer visible (non-▒) characters wins. Equal strictness keeps
// the incumbent (deterministic via key-order registration).
func stricterMask(candidate, current string) bool {
	if candidate == sensitivity.RedactedValue {
		return current != sensitivity.RedactedValue
	}
	if current == sensitivity.RedactedValue {
		return false
	}
	return visibleCount(candidate) < visibleCount(current)
}

// visibleCount counts the characters of a mask that are not the
// masking rune (the kept prefix; [REDACTED] never reaches here).
func visibleCount(mask string) int {
	count := 0
	for _, r := range mask {
		if r != sensitivity.MaskRune {
			count++
		}
	}
	return count
}

// scrubMasked replaces every occurrence of each registered secret in
// text with its mask (exact-string, longest-first — the errs.Scrubber
// matching contract, with per-secret §6.2 replacements instead of the
// single *** placeholder).
func scrubMasked(pairs []maskedSecret, text string) string {
	if len(pairs) == 0 {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	for i := 0; i < len(text); {
		matched := -1
		for j, p := range pairs {
			if strings.HasPrefix(text[i:], p.secret) {
				matched = j
				break // pairs are sorted longest-first
			}
		}
		if matched >= 0 {
			b.WriteString(pairs[matched].masked)
			i += len(pairs[matched].secret)
			continue
		}
		b.WriteByte(text[i])
		i++
	}
	return b.String()
}

// collectSecrets gathers the plain secret values for the errs
// scrubber (WP E4S2: model-driven — sensitive items per the E4S1
// determination, replacing the E3S2 decorator-presence check, so
// @sensitive=false / @public values are no longer scrubbed): for every
// redactable item its resolved value and raw value (when non-empty).
// Empty values are skipped (errs.NewScrubber drops them anyway).
func collectSecrets(cfg *load.Config, res resolve.Result) []string {
	if cfg == nil {
		return nil
	}
	report := sensitivity.Analyze(cfg, sensitivity.Model{})
	var secrets []string
	for _, key := range sortedItemKeys(cfg.Items) {
		item := cfg.Items[key]
		if !report.Results[key].Redacts() {
			continue
		}
		if v, ok := res[key]; ok && v != "" {
			secrets = append(secrets, v)
		}
		if item != nil && item.RawValue != "" {
			secrets = append(secrets, item.RawValue)
		}
	}
	return secrets
}

// decoratedSecrets gathers the secret values by decorator presence
// (the E3S2/E3S3 contract): every item carrying a `@sensitive`
// decorator contributes its resolved and raw values. It feeds the
// run-command child-output pipe only — that pipe is the documented
// E3S3 stopgap, and which values stream redaction covers (including
// the E4S1 default-sensitive model) is E4S3 scope (§6.2 run/
// _VARLOCK_REDACT_STDOUT, decision D9), deliberately not E4S2.
func decoratedSecrets(cfg *load.Config, res resolve.Result) []string {
	if cfg == nil {
		return nil
	}
	var secrets []string
	for key, item := range cfg.Items {
		if !hasSensitiveDecorator(item) {
			continue
		}
		if v, ok := res[key]; ok && v != "" {
			secrets = append(secrets, v)
		}
		if item.RawValue != "" {
			secrets = append(secrets, item.RawValue)
		}
	}
	return secrets
}

// hasSensitiveDecorator reports whether item carries a `@sensitive`
// decorator (bare or with a value).
func hasSensitiveDecorator(item *load.Item) bool {
	if item == nil {
		return false
	}
	for _, dec := range item.Decorators {
		if dec != nil && dec.Name == errs.SensitiveDecoratorName {
			return true
		}
	}
	return false
}

// scrubbedError returns err with all redactable sensitive values
// removed from its message (WP E4S2 error scrubbing). The errs
// scrubber's *** placeholder is kept for this route — a deliberate
// decision, not the E3S2 shortcut: error messages end up in logs and
// CI artifacts, where complete removal (no prefix, no length hint) is
// the safe default; the ▒ mask is reserved for output routes where
// shape helps correlate values. Pass res=nil when resolution failed
// (raw values still scrub the messages resolve emits).
func scrubbedError(cfg *load.Config, res resolve.Result, err error) error {
	if err == nil {
		return nil
	}
	return errs.NewScrubber(collectSecrets(cfg, res)...).ScrubErr(err)
}

// sortedItemKeys lists config item keys in sorted order, keeping
// secret collection (and thus output) deterministic.
func sortedItemKeys(items map[string]*load.Item) []string {
	keys := make([]string, 0, len(items))
	for key := range items {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
