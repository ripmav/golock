package errs

import (
	"sort"
	"strings"
)

// RedactionPlaceholder replaces every occurrence of a sensitive value
// in scrubbed text.
const RedactionPlaceholder = "***"

// Scrubber scrubs sensitive values (e.g. secrets) out of text and error
// messages (§6.2 — security-critical for a secrets tool).
//
// Matching is exact-string (no regex, no heuristics) and longest-first,
// so overlapping secrets cannot leave fragments behind: at each position
// the longest registered secret that matches wins and is replaced as a
// whole. Empty secrets are ignored.
//
// A Scrubber is immutable after NewScrubber and safe for concurrent use.
type Scrubber struct {
	secrets []string // non-empty, sorted longest-first
}

// NewScrubber creates a Scrubber for the given sensitive values.
// Duplicate and empty values are dropped; ordering is normalized
// (longest-first) internally.
func NewScrubber(secrets ...string) *Scrubber {
	seen := make(map[string]struct{}, len(secrets))
	kept := make([]string, 0, len(secrets))
	for _, s := range secrets {
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		kept = append(kept, s)
	}
	sort.Slice(kept, func(i, j int) bool { return len(kept[i]) > len(kept[j]) })
	return &Scrubber{secrets: kept}
}

// Scrub replaces every occurrence of each sensitive value in text with
// RedactionPlaceholder. If no sensitive values are registered, text is
// returned unchanged.
func (s *Scrubber) Scrub(text string) string {
	if s == nil || len(s.secrets) == 0 {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	for i := 0; i < len(text); {
		matched := ""
		for _, secret := range s.secrets {
			if strings.HasPrefix(text[i:], secret) {
				matched = secret
				break // secrets are longest-first
			}
		}
		if matched != "" {
			b.WriteString(RedactionPlaceholder)
			i += len(matched)
			continue
		}
		b.WriteByte(text[i])
		i++
	}
	return b.String()
}

// ScrubErr returns err with all sensitive values redacted from its
// message and, recursively, from its entire cause chain (each errs
// diagnostic cause becomes a scrubbed copy of its concrete type; any
// other wrapped error becomes a class-less error carrying only its
// scrubbed message). The five errs diagnostic types are returned as
// copies of their concrete type (class and location preserved); any
// other error is returned as a class-less error carrying only the
// scrubbed message. err == nil returns nil.
//
// Location metadata (File, Item) is not scrubbed: item keys are not
// secrets.
func (s *Scrubber) ScrubErr(err error) error {
	if err == nil || s == nil || len(s.secrets) == 0 {
		return err
	}
	scrubbed := func(d diagnostic) error {
		d.msg = s.Scrub(d.msg)
		d.cause = s.ScrubErr(d.cause)
		switch d.class {
		case ClassSchema:
			return &SchemaError{d}
		case ClassValidation:
			return &ValidationError{d}
		case ClassCoercion:
			return &CoercionError{d}
		case ClassResolution:
			return &ResolutionError{d}
		case ClassWarning:
			return &Warning{d}
		default:
			return &plainError{d}
		}
	}
	switch e := err.(type) {
	case *SchemaError:
		return scrubbed(e.diagnostic)
	case *ValidationError:
		return scrubbed(e.diagnostic)
	case *CoercionError:
		return scrubbed(e.diagnostic)
	case *ResolutionError:
		return scrubbed(e.diagnostic)
	case *Warning:
		return scrubbed(e.diagnostic)
	default:
		return &plainError{diagnostic{msg: s.Scrub(err.Error())}}
	}
}
