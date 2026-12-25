package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/textproto"
	"slices"
	"strings"
)

// Substitution defaults (clean-room decisions, documented in
// docs/tasks/E11S1.log.md).
const (
	// DefaultBodyLimit bounds the request body the substituter reads
	// for body substitution. Larger bodies pass through WITHOUT body
	// substitution (the placeholders remain; no secret is injected
	// into an oversized body — fail safe).
	DefaultBodyLimit = 1 << 20 // 1 MiB
	// DefaultScrubMaxBytes bounds the response body the scrubber
	// buffers (defense in depth: small/uncompressed text bodies only).
	DefaultScrubMaxBytes = 1 << 16 // 64 KiB
)

// ErrTargetConflict reports more than one distinct known placeholder
// inside a single substitution target (header value, path, query
// parameter value or body target). The §7.2 rule is one substitution
// per target — a conflict is refused with 403, never guessed.
var ErrTargetConflict = errors.New("proxy: more than one secret in one substitution target")

// neverSubstituteHeaders lists header names that are NEVER used as
// substitution targets, even when a rule targets all headers: cookie
// and host carry routing/session semantics, x-forwarded-* and proxy-*
// are hop metadata, and the framing headers would corrupt the
// message if rewritten (Content-Length is recomputed by the forward
// path instead of substituted).
var neverSubstituteHeaders = []string{
	"cookie",
	"host",
	"content-length",
	"connection",
	"transfer-encoding",
	"te",
	"trailer",
	"upgrade",
	"keep-alive",
}

// neverSubstituteHeaderPrefixes lists header-name prefixes that are
// never substitution targets.
var neverSubstituteHeaderPrefixes = []string{
	"x-forwarded-",
	"proxy-",
}

// IsNeverSubstitute reports whether the header name is excluded from
// substitution (case-insensitive).
func IsNeverSubstitute(name string) bool {
	n := strings.ToLower(name)
	if slices.Contains(neverSubstituteHeaders, n) {
		return true
	}
	for _, p := range neverSubstituteHeaderPrefixes {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

// RequestMutator applies the placeholder→secret substitutions of one
// request. The mutator is single-use per request and holds secrets in
// memory only.
type RequestMutator struct {
	// secrets maps placeholder → secret, restricted to the keys the
	// request's rules matched.
	secrets map[string]string
	// ordered holds the placeholders sorted longest-first so a
	// placeholder that contains another one is matched as a whole.
	ordered []string
	targets []Target
}

// NewRequestMutator builds a mutator for the given substitution map
// and targets.
func NewRequestMutator(secrets map[string]string, targets []Target) *RequestMutator {
	m := &RequestMutator{secrets: secrets, targets: targets}
	m.ordered = slices.SortedFunc(maps.Keys(secrets), func(a, b string) int {
		if len(a) != len(b) {
			return len(b) - len(a) // longest first
		}
		return strings.Compare(a, b)
	})
	return m
}

// Apply mutates the request in place according to the targets. It
// returns ErrTargetConflict when a single target carries more than
// one distinct placeholder. Bodies are only read when a body target
// exists; oversized bodies skip body substitution (fail safe).
func (m *RequestMutator) Apply(req *http.Request, bodyLimit int64) error {
	if len(m.ordered) == 0 {
		return nil // nothing known to substitute
	}
	var hasBody bool
	for _, t := range m.targets {
		if t.Kind == TargetBodyAll || t.Kind == TargetBodyPath {
			hasBody = true
		}
	}
	if err := m.applyHeaders(req); err != nil {
		return err
	}
	if err := m.applyPath(req); err != nil {
		return err
	}
	if err := m.applyQuery(req); err != nil {
		return err
	}
	if hasBody {
		if err := m.applyBody(req, bodyLimit); err != nil {
			return err
		}
	}
	return nil
}

// applyHeaders substitutes in the targeted header(s).
func (m *RequestMutator) applyHeaders(req *http.Request) error {
	named := map[string]bool{}
	all := false
	for _, t := range m.targets {
		switch t.Kind {
		case TargetHeaderAll:
			all = true
		case TargetHeaderNamed:
			named[textproto.CanonicalMIMEHeaderKey(t.Name)] = true
		}
	}
	if !all && len(named) == 0 {
		return nil
	}
	for name, values := range req.Header {
		target := all || named[name]
		if !target || IsNeverSubstitute(name) {
			continue
		}
		for i, v := range values {
			newV, _, conflict := replaceKnown(m.ordered, m.secrets, v)
			if conflict {
				return fmt.Errorf("%w: header %q", ErrTargetConflict, name)
			}
			if newV != v {
				values[i] = newV
			}
		}
	}
	return nil
}

// applyPath substitutes in the request path.
func (m *RequestMutator) applyPath(req *http.Request) error {
	if !slices.Contains(m.targets, Target{Kind: TargetPath}) {
		return nil
	}
	newPath, _, conflict := replaceKnown(m.ordered, m.secrets, req.URL.Path)
	if conflict {
		return fmt.Errorf("%w: path", ErrTargetConflict)
	}
	if newPath != req.URL.Path {
		req.URL.Path = newPath
		// The escaped form is recomputed from Path; an original
		// RawPath (unambiguous encoding) is dropped. Documented
		// trade-off of path substitution.
		req.URL.RawPath = ""
	}
	return nil
}

// applyQuery substitutes in the targeted query parameter(s).
func (m *RequestMutator) applyQuery(req *http.Request) error {
	all := false
	named := map[string]bool{}
	for _, t := range m.targets {
		switch t.Kind {
		case TargetQueryAll:
			all = true
		case TargetQueryNamed:
			named[t.Name] = true
		}
	}
	if !all && len(named) == 0 {
		return nil
	}
	q := req.URL.Query()
	changed := false
	for name, values := range q {
		if !all && !named[name] {
			continue
		}
		for i, v := range values {
			newV, _, conflict := replaceKnown(m.ordered, m.secrets, v)
			if conflict {
				return fmt.Errorf("%w: query parameter %q", ErrTargetConflict, name)
			}
			if newV != v {
				values[i] = newV
				changed = true
			}
		}
	}
	if changed {
		// Re-encoding normalizes the query (documented trade-off).
		req.URL.RawQuery = q.Encode()
	}
	return nil
}

// applyBody substitutes in the request body (whole body or one JSON
// body path). Only invoked when a body target exists.
func (m *RequestMutator) applyBody(req *http.Request, bodyLimit int64) error {
	if req.Body == nil || req.Body == http.NoBody {
		return nil
	}
	// Encoded bodies (gzip, …) are not substituted — the placeholder
	// would not be findable; fail safe by passing the body through.
	if enc := req.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(req.Body, bodyLimit+1))
	if err != nil {
		return fmt.Errorf("proxy: reading request body: %w", err)
	}
	if int64(len(data)) > bodyLimit {
		// Oversized: restore everything the bounded read consumed
		// (exactly bodyLimit+1 bytes) plus the original stream and
		// skip body substitution (fail safe). The stream stays open —
		// it is forwarded as-is.
		req.Body = io.NopCloser(io.MultiReader(bytes.NewReader(data), req.Body))
		return nil
	}
	if err := req.Body.Close(); err != nil {
		return fmt.Errorf("proxy: closing request body: %w", err)
	}
	newData := data
	switch {
	case slices.Contains(m.targets, Target{Kind: TargetBodyAll}):
		s, _, conflict := replaceKnown(m.ordered, m.secrets, string(data))
		if conflict {
			return fmt.Errorf("%w: body", ErrTargetConflict)
		}
		newData = []byte(s)
	case bodyPathTarget(m.targets) != "":
		newData, err = substituteBodyPath(m.ordered, m.secrets, data, bodyPathTarget(m.targets))
		if err != nil {
			return err
		}
	}
	// The (possibly substituted) body replaces the original stream;
	// ContentLength is only adjusted when the body actually changed.
	req.Body = io.NopCloser(bytes.NewReader(newData))
	if !bytes.Equal(newData, data) {
		req.ContentLength = int64(len(newData))
	}
	return nil
}

// bodyPathTarget returns the body:<path> target name, or "".
func bodyPathTarget(targets []Target) string {
	for _, t := range targets {
		if t.Kind == TargetBodyPath {
			return t.Name
		}
	}
	return ""
}

// substituteBodyPath substitutes inside one dotted JSON key path. The
// path walks map[string]any levels; a string leaf carrying a known
// placeholder is substituted. Non-JSON bodies, missing paths and
// non-string leaves are skipped (no error). Re-marshalling happens
// only when a substitution occurred.
func substituteBodyPath(ordered []string, secrets map[string]string, data []byte, path string) ([]byte, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || (trimmed[0] != '{' && trimmed[0] != '[') {
		return data, nil
	}
	var root any
	if err := json.Unmarshal(data, &root); err != nil {
		return data, nil // not JSON: skip silently
	}
	segments := strings.Split(path, ".")
	var (
		changed  bool
		conflict bool
	)
	var fixString func(container any, segs []string) any
	fixString = func(container any, segs []string) any {
		if len(segs) == 0 {
			return container
		}
		obj, ok := container.(map[string]any)
		if !ok {
			return container
		}
		key := segs[0]
		child, ok := obj[key]
		if !ok {
			return container
		}
		if len(segs) == 1 {
			if s, ok := child.(string); ok {
				newS, _, c := replaceKnown(ordered, secrets, s)
				if c {
					conflict = true
					return newS
				}
				if newS != s {
					obj[key] = newS
					changed = true
				}
			}
			return container
		}
		obj[key] = fixString(child, segs[1:])
		return container
	}
	fixed := fixString(root, segments)
	if conflict {
		return nil, fmt.Errorf("%w: body path %q", ErrTargetConflict, path)
	}
	if !changed {
		return data, nil
	}
	out, err := json.Marshal(fixed)
	if err != nil {
		return nil, fmt.Errorf("proxy: re-marshalling request body: %w", err)
	}
	return out, nil
}

// replaceKnown replaces every occurrence of the known placeholders in
// s (longest-first, so a placeholder containing another one is matched
// as a whole) and reports the distinct placeholders found plus whether
// more than one was found (the §7.2 one-substitution-per-target rule).
func replaceKnown(ordered []string, secrets map[string]string, s string) (out string, found []string, conflict bool) {
	var (
		b    strings.Builder
		seen = map[string]bool{}
		i    int
	)
	b.Grow(len(s))
	for i < len(s) {
		matched := ""
		for _, ph := range ordered {
			if strings.HasPrefix(s[i:], ph) {
				matched = ph
				break
			}
		}
		if matched != "" {
			seen[matched] = true
			b.WriteString(secrets[matched])
			i += len(matched)
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	if len(seen) == 0 {
		return s, nil, false
	}
	for ph := range seen {
		found = append(found, ph)
	}
	slices.Sort(found)
	return b.String(), found, len(seen) > 1
}

// ScrubBody replaces known secrets (secret → placeholder) in a small
// response body (defense in depth: an upstream echoing a secret back
// never reaches the child). Longest-first replacement; no conflict
// semantics here.
func ScrubBody(orderedSecrets []string, secretToPlaceholder map[string]string, data []byte) []byte {
	s, _, _ := replaceKnown(orderedSecrets, secretToPlaceholder, string(data))
	return []byte(s)
}
