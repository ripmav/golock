package proxy

// Schema fingerprint and hot-reload gating (WP E11S2).
//
// The schema fingerprint is a SHA-256 over the compiled policy's
// structural surface: egress mode, every rule (with its approval
// option) and every item's child-visible decision (placeholder, mode,
// sensitivity, internal). It answers the reload question "may this
// policy be swapped into the running proxy?":
//
//   - The child processes hold the placeholders of the policy they
//     were started with. A reload that changes any placeholder, rule
//     or egress decision would silently desynchronise the running
//     children from the broker — it is refused; the operator must
//     restart the proxy (`proxy stop` + `proxy start` / `proxy run`).
//   - A reload with an UNCHANGED fingerprint only refreshes the
//     resolved secret values (dynamic resolvers, rotated credentials)
//     and is applied hot.
//
// Hot reload additionally requires reload="manual" or "auto" in
// @proxyConfig (reload="off" refuses) and — for operator-initiated
// reloads — a human terminal; an agent-initiated reload is refused and
// logged (the CLI enforces the terminal gate before signalling the
// daemon, and the refusal is written to the session audit log).

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/ripmav/golock/internal/envspec"
)

// Fingerprint returns the schema fingerprint of the policy: a SHA-256
// (hex) over the compiled structural surface (egress mode, rules with
// their approval options, item placeholders/modes). Two policies
// compiled from the same schema with the same run suffix share the
// fingerprint; a changed schema or a fresh placeholder suffix does
// not.
func (p *Policy) Fingerprint() string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "egress=%s\n", p.egress)
	for _, r := range p.rules {
		_, _ = fmt.Fprintf(h, "rule=%s|%s|%s|%s|%t|%s|%s", r.ID, r.ItemKey,
			strings.Join(r.Domains, ","), r.Path, r.Block,
			strings.Join(r.Keys, ","), r.approvalKey())
		if r.Transform != nil {
			_, _ = fmt.Fprintf(h, "|transform=%s", r.Transform.Scheme)
		}
		for _, t := range r.Targets {
			_, _ = fmt.Fprintf(h, "|%s", t)
		}
		_, _ = fmt.Fprint(h, "\n")
	}
	for _, key := range slices.Sorted(maps.Keys(p.items)) {
		ip := p.items[key]
		_, _ = fmt.Fprintf(h, "item=%s|%t|%t|%s|%s\n", key, ip.Sensitive, ip.Internal, ip.Mode, ip.Placeholder)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// approvalKey renders the rule's approval option for the fingerprint
// ("" when the rule needs no approval).
func (r *Rule) approvalKey() string {
	if r.Approval == nil || !r.Approval.Enabled {
		return ""
	}
	return fmt.Sprintf("approval=%s,%s", r.Approval.Each, r.Approval.MaxDuration)
}

// CheckReload validates a hot reload of incoming against the running
// policy under the configured reload mode. It returns nil when the
// reload may proceed; otherwise an error explaining the refusal
// (reload mode, fingerprint drift). The human-terminal gate is
// enforced by the caller (the CLI refuses agent-initiated reloads
// before signalling the daemon).
func CheckReload(mode string, running, incoming *Policy) error {
	switch mode {
	case envspec.ReloadOff:
		return fmt.Errorf("proxy: hot reload refused: @proxyConfig reload=%q (expected %q or %q)", envspec.ReloadOff, envspec.ReloadManual, envspec.ReloadAuto)
	case envspec.ReloadManual, envspec.ReloadAuto:
	default:
		return fmt.Errorf("proxy: hot reload refused: unknown reload mode %q", mode)
	}
	if running == nil || incoming == nil {
		return fmt.Errorf("proxy: hot reload refused: missing running or incoming policy")
	}
	if running.Fingerprint() != incoming.Fingerprint() {
		return fmt.Errorf("proxy: hot reload refused: schema fingerprint changed (%s -> %s); restart the proxy to apply structural changes",
			shortHash(running.Fingerprint()), shortHash(incoming.Fingerprint()))
	}
	return nil
}

// shortHash renders the first 12 characters of a hex hash (log and
// error messages).
func shortHash(sum string) string {
	if len(sum) > 12 {
		return sum[:12]
	}
	return sum
}
