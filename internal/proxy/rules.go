package proxy

import (
	"path"
	"strings"

	"github.com/ripmav/golock/internal/envspec"
)

// EgressMode decides what happens to requests whose host matches no
// rule (functional analysis §7.2, @proxyConfig egress).
type EgressMode uint8

const (
	// EgressPermissive is the default: unmatched hosts are tunneled /
	// forwarded unchanged — the child keeps sending its placeholders
	// and never sees a secret.
	EgressPermissive EgressMode = iota
	// EgressStrict: only matched rules are allowed; unmatched hosts
	// (and unmatched requests on matched hosts) are refused with 403.
	EgressStrict
)

// String returns the canonical egress mode name.
func (m EgressMode) String() string {
	if m == EgressStrict {
		return "strict"
	}
	return "permissive"
}

// TargetKind identifies a substitution target family (see
// envspec.ProxySubstituteTargetKind).
type TargetKind uint8

const (
	TargetHeaderAll TargetKind = iota
	TargetHeaderNamed
	TargetPath
	TargetQueryAll
	TargetQueryNamed
	TargetBodyAll
	TargetBodyPath
)

// Target is one substitution target of a rule.
type Target struct {
	Kind TargetKind
	// Name is the header name (lower case), query parameter or body
	// path; empty for whole-family targets.
	Name string
}

// String returns a human-readable target description (for logs and
// error messages; never contains values).
func (t Target) String() string {
	switch t.Kind {
	case TargetHeaderAll:
		return "header"
	case TargetHeaderNamed:
		return "header:" + t.Name
	case TargetPath:
		return "path"
	case TargetQueryAll:
		return "query"
	case TargetQueryNamed:
		return "query:" + t.Name
	case TargetBodyAll:
		return "body"
	case TargetBodyPath:
		return "body:" + t.Name
	default:
		return "unknown"
	}
}

// Rule is one compiled proxy rule (attached or detached).
type Rule struct {
	// ItemKey is the attached item key ("" for detached rules).
	ItemKey string
	// Domains holds the domain globs (required, at least one).
	Domains []string
	// Path is a glob matched against the canonicalized request path
	// ("" = any path).
	Path string
	// Method is an upper-case HTTP method ("" = any).
	Method string
	// Block marks a deny rule: a matching request is always refused.
	Block bool
	// Keys lists further items injected for this rule.
	Keys []string
	// Targets lists the substitution targets (never empty: the default
	// is TargetHeaderAll).
	Targets []Target
}

// Matches reports whether the rule applies to a request. host must be
// lower case; reqPath must be the canonicalized request path.
func (r *Rule) Matches(method, host, reqPath string) bool {
	if r.Method != "" && r.Method != strings.ToUpper(method) {
		return false
	}
	if !r.MatchesHost(host) {
		return false
	}
	if r.Path != "" && !MatchGlob(r.Path, reqPath) {
		return false
	}
	return true
}

// MatchesHost reports whether any of the rule's domain globs matches
// host (lower case), ignoring path/method.
func (r *Rule) MatchesHost(host string) bool {
	for _, d := range r.Domains {
		if MatchDomain(d, host) {
			return true
		}
	}
	return false
}

// MatchDomain reports whether the domain glob pattern matches host
// (both lower case). Clean-room glob semantics (documented in
// docs/tasks/E11S1.log.md): `*` matches any run of characters
// including dots; `*.example.com` additionally matches the apex
// `example.com` (the common convention); no other wildcards.
//
// A trailing root dot is normalized away on BOTH sides before
// matching, so "evil.com." and "evil.com" are the same name — the
// engine agrees with IsPublicHost (which trims the trailing dot too)
// and a block rule cannot be bypassed by a dotted host, nor go inert
// when written with a zone dot. MatchDomain is the single chokepoint
// for HostBlocked, MatchHost and Evaluate.
func MatchDomain(pattern, host string) bool {
	pattern = strings.TrimSuffix(strings.ToLower(pattern), ".")
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if pattern == "*" {
		return true
	}
	if MatchGlob(pattern, host) {
		return true
	}
	// Apex match: *.example.com also covers example.com.
	if strings.HasPrefix(pattern, "*.") && host == pattern[2:] {
		return true
	}
	return false
}

// MatchGlob matches s against a glob pattern where `*` matches any run
// of characters (including empty and `/`); every other character is
// literal. Iterative two-pointer scan with backtracking.
func MatchGlob(pattern, s string) bool {
	var (
		pi, si      int // pattern / subject indices
		star        = -1
		starRestore int
	)
	for si < len(s) {
		switch {
		case pi < len(pattern) && pattern[pi] == '*':
			// Tentative star: remember where to backtrack to.
			star = pi
			starRestore = si
			pi++
		case pi < len(pattern) && pattern[pi] == s[si]:
			pi++
			si++
		case star >= 0:
			// Mismatch after a star: extend the star by one char.
			pi = star + 1
			starRestore++
			si = starRestore
		default:
			return false
		}
	}
	// The remainder of the pattern must be stars only.
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}

// CanonicalizePath normalizes a request path for glob matching: an
// absolute, cleaned path (path.Clean collapses "//" and "."/".."
// segments).
func CanonicalizePath(p string) string {
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return path.Clean(p)
}

// targetsFromSpec converts envspec substitution targets, applying the
// default (all substitutable headers) when none are given.
func targetsFromSpec(spec []envspec.ProxySubstituteTarget) []Target {
	if len(spec) == 0 {
		return []Target{{Kind: TargetHeaderAll}}
	}
	out := make([]Target, 0, len(spec))
	for _, s := range spec {
		out = append(out, Target{Kind: targetKind(s.Kind), Name: s.Name})
	}
	return out
}

func targetKind(k envspec.ProxySubstituteTargetKind) TargetKind {
	switch k {
	case envspec.ProxySubstituteHeaderAll:
		return TargetHeaderAll
	case envspec.ProxySubstituteHeaderNamed:
		return TargetHeaderNamed
	case envspec.ProxySubstitutePath:
		return TargetPath
	case envspec.ProxySubstituteQueryAll:
		return TargetQueryAll
	case envspec.ProxySubstituteQueryNamed:
		return TargetQueryNamed
	case envspec.ProxySubstituteBodyAll:
		return TargetBodyAll
	case envspec.ProxySubstituteBodyPath:
		return TargetBodyPath
	default:
		return TargetHeaderAll
	}
}

// Decision is the outcome of evaluating a request against the policy.
type Decision struct {
	// Block reports a matching block=true rule: the request is
	// refused with 403 (block always wins).
	Block bool
	// StrictDeny reports egress=strict with no matching rule: the
	// request is refused with 403.
	StrictDeny bool
	// Keys lists the items whose values are injected for this request
	// (attached items + rule keys, deduplicated, stable order).
	Keys []string
	// Targets is the union of the matched rules' substitution targets.
	Targets []Target
}

// MatchHost reports whether any rule's domain globs match host (lower
// case). Used for the CONNECT gate: permissive mode tunnels hosts
// without a matching rule, strict mode refuses them.
func (p *Policy) MatchHost(host string) bool {
	for _, r := range p.rules {
		if r.MatchesHost(host) {
			return true
		}
	}
	return false
}

// HostBlocked reports whether any block=true rule's domain globs match
// host (lower case). Block always wins, in every egress mode.
func (p *Policy) HostBlocked(host string) bool {
	for _, r := range p.rules {
		if r.Block && r.MatchesHost(host) {
			return true
		}
	}
	return false
}

// Evaluate matches a request (method, lower-case host, canonicalized
// path) against the policy and returns the decision.
func (p *Policy) Evaluate(method, host, reqPath string) Decision {
	var (
		matched []*Rule
		keys    []string
		seenKey = map[string]bool{}
		targets []Target
		seenTgt = map[Target]bool{}
		blocked bool
	)
	for _, r := range p.rules {
		if !r.Matches(method, host, reqPath) {
			continue
		}
		if r.Block {
			blocked = true
			continue // block wins; keep scanning for other block rules
		}
		matched = append(matched, r)
		if r.ItemKey != "" && !seenKey[r.ItemKey] {
			seenKey[r.ItemKey] = true
			keys = append(keys, r.ItemKey)
		}
		for _, k := range r.Keys {
			if !seenKey[k] {
				seenKey[k] = true
				keys = append(keys, k)
			}
		}
		for _, t := range r.Targets {
			if !seenTgt[t] {
				seenTgt[t] = true
				targets = append(targets, t)
			}
		}
		if len(r.Targets) == 0 && !seenTgt[Target{Kind: TargetHeaderAll}] {
			// A rule without explicit targets defaults to the
			// substitutable-header target.
			seenTgt[Target{Kind: TargetHeaderAll}] = true
			targets = append(targets, Target{Kind: TargetHeaderAll})
		}
	}
	if blocked {
		return Decision{Block: true}
	}
	if len(matched) == 0 && p.egress == EgressStrict {
		return Decision{StrictDeny: true}
	}
	return Decision{Keys: keys, Targets: targets}
}
