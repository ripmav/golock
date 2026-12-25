package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"strings"
	"time"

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

// RuleApproval is the compiled approval option of a rule (E11S2).
type RuleApproval struct {
	// Enabled reports approval=true on the rule.
	Enabled bool
	// Each is the approval granularity: "host" (the default when the
	// schema omits it), "endpoint" or "request".
	Each string
	// MaxDuration is the optional maximum approval duration (> 0);
	// it caps duration-lifetime standing grants.
	MaxDuration time.Duration
}

// RuleTransform is the compiled transform option of a rule (E11S3).
type RuleTransform struct {
	// Scheme is the registered transform scheme name
	// (`transform={scheme=<name>}`; validated against the registry at
	// compile time — see RegisterProxyTransformScheme).
	Scheme string
}

// Rule is one compiled proxy rule (attached or detached).
type Rule struct {
	// ID is the stable rule identifier (16 hex characters, a SHA-256
	// prefix over the rule's structural fields): the anchor of the
	// grant key (ruleId + granularity) and of the audit trail. It is
	// stable across reloads of the same schema.
	ID string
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
	// Approval is the rule's approval option (nil = no approval).
	Approval *RuleApproval
	// Transform is the rule's transform option (nil = no transform).
	// A rule with a transform CONSUMES its credential at the network
	// boundary: the attached item's secret (or, for a detached rule,
	// the first listed key) authenticates the final outbound request;
	// the child only ever holds the placeholder (E11S3). The credential
	// item must therefore be child-invisible: a sensitive schema item
	// with a placeholder that is NOT passthrough (the policy compile
	// refuses otherwise — a child holding the credential could forge
	// the boundary signature). When several transform rules match one
	// request, they apply in compile order and the LAST rule wins on a
	// header its scheme shares with an earlier rule (last-wins; the
	// compile emits a co-match warning for the realistic
	// duplicate-rule misconfiguration).
	Transform *RuleTransform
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

// normalizeHost prepares a domain pattern or a request host for
// matching: lower case, surrounding whitespace trimmed, and ALL
// trailing root dots removed. Both policy gates (MatchDomain and
// IsPublicHost) normalize through this one helper, so a dotted or
// whitespace-padded host form can never be classified differently by
// the two gates — a block rule cannot be bypassed by a multi-dot host
// ("evil.com.."), and "127.0.0.1.." still parses as the loopback IP.
//
// Note: this makes "*." a match-all pattern (it normalizes to "*").
// That is fail-safe for block rules (blocks everything) and harmless
// for injection rules (still gated by IsPublicHost); envspec
// deliberately does not reject "*." at parse time (see
// docs/tasks/E11S1.log.md, fix round 2).
func normalizeHost(x string) string {
	return strings.TrimRight(strings.ToLower(strings.TrimSpace(x)), ".")
}

// MatchDomain reports whether the domain glob pattern matches host
// (both lower case). Clean-room glob semantics (documented in
// docs/tasks/E11S1.log.md): `*` matches any run of characters
// including dots; `*.example.com` additionally matches the apex
// `example.com` (the common convention); no other wildcards.
//
// Pattern and host are normalized with normalizeHost on BOTH sides
// before matching, so "evil.com.", "evil.com.." and whitespace-padded
// forms are the same name as "evil.com" — the engine agrees with
// IsPublicHost (which normalizes the same way) and a block rule
// cannot be bypassed by a dotted host, nor go inert when written with
// a zone dot. MatchDomain is the single chokepoint for HostBlocked,
// MatchHost and Evaluate.
func MatchDomain(pattern, host string) bool {
	pattern = normalizeHost(pattern)
	host = normalizeHost(host)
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
	// Matched lists the rules that matched the request (block rules
	// excluded; stable compile order). Empty for a block or strict
	// denial. Used for the audit trail (rule IDs) and the approval
	// gate (E11S2).
	Matched []*Rule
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
		// No empty-target fallback here: targetsFromSpec guarantees
		// every compiled rule at least one target (the default is
		// TargetHeaderAll), so an empty Targets slice is unreachable.
	}
	if blocked {
		return Decision{Block: true}
	}
	if len(matched) == 0 && p.egress == EgressStrict {
		return Decision{StrictDeny: true}
	}
	return Decision{Matched: matched, Keys: keys, Targets: targets}
}

// RuleID derives the stable rule identifier from a rule spec's
// structural fields: a 16-hex-character SHA-256 prefix. Identical
// specs (item key, domains, path, method, block, keys, transform
// scheme) yield the same ID across runs and reloads, so standing
// grants keyed by rule ID survive schema reloads. The transform scheme
// participates only when set (a transform rule behaves differently —
// it consumes its credential at the boundary), so rules WITHOUT a
// transform keep their historical IDs across the E11S3 upgrade
// (persisted standing grants are not orphaned).
func RuleID(itemKey string, domains []string, reqPath, method string, block bool, keys []string, transform string) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s|%s|%s|%s|%t|%s", itemKey, strings.Join(domains, ","), reqPath, method, block, strings.Join(keys, ","))
	if transform != "" {
		_, _ = fmt.Fprintf(h, "|transform=%s", transform)
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}
