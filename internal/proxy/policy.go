package proxy

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/sensitivity"
)

// Policy is the compiled proxy policy of one project: the rules
// (attached @proxy decorators and detached header rules), the egress
// mode and the per-item placeholder/mode decisions. A Policy is
// schema-derived and holds NO secret values (those are handed to the
// Server per run, in memory only).
type Policy struct {
	egress EgressMode
	// reload is the validated @proxyConfig reload value ("off",
	// "manual", "auto"); the reload BEHAVIOUR is E11S2 — the value is
	// parsed and validated only.
	reload string
	rules  []*Rule
	items  map[string]*ItemPolicy
	// runSuffix is the random per-run placeholder suffix.
	runSuffix string
}

// ItemPolicy is the proxy decision for one schema item.
type ItemPolicy struct {
	// Key is the item key.
	Key string
	// Sensitive reports the E4S1-model sensitivity decision.
	Sensitive bool
	// Internal reports @internal (the child environment excludes
	// internal items).
	Internal bool
	// Mode is the @proxy mode (ProxyModeNone = default handling).
	Mode envspec.ProxyMode
	// Placeholder is the placeholder handed to the child instead of
	// the secret; non-empty exactly for sensitive items in the default
	// mode.
	Placeholder string
	// ExplicitPlaceholder records an @placeholder decorator.
	ExplicitPlaceholder bool
}

// NewPolicy compiles the proxy policy from a loaded config:
//
//   - `@proxyConfig` root decorators set the egress mode (and record
//     the validated reload value; behaviour is E11S2).
//   - `@proxy` root decorators are DETACHED policy rules (they inject
//     their `keys` only).
//   - `@proxy` item decorators are ATTACHED rules for their item (or
//     the passthrough/omit modes); nested `rules=[…]` entries are
//     additional rule groups for the same item.
//   - Sensitive items receive placeholders: explicit `@placeholder` →
//     type-based (from the item's `@type`) → generic
//     golock_placeholder_<KEY>_<suffix> (with a warning). Sensitive
//     items without any rule therefore always carry a placeholder
//     (§7.2).
//
// warn receives non-fatal findings (generic placeholders, duplicate
// @proxyConfig, plausibility diagnostics). Errors are returned for
// invalid decorators (parse/validate failures) and duplicate explicit
// placeholders.
func NewPolicy(cfg *load.Config, warn func(format string, args ...any)) (*Policy, error) {
	return NewPolicyWithOptions(cfg, warn, NewPolicyOptions{})
}

// NewPolicyOptions customizes policy compilation (E11S2).
type NewPolicyOptions struct {
	// RunSuffix reuses the per-run placeholder suffix of a running
	// policy for a hot reload: the child processes hold the OLD
	// placeholders, so a reload must not mint a new suffix. Empty
	// generates a fresh random suffix (normal start).
	RunSuffix string
}

// NewPolicyWithOptions compiles the proxy policy like NewPolicy, with
// options (run-suffix reuse for hot reloads).
func NewPolicyWithOptions(cfg *load.Config, warn func(format string, args ...any), opts NewPolicyOptions) (*Policy, error) {
	if warn == nil {
		warn = func(string, ...any) {}
	}
	runSuffix := opts.RunSuffix
	if runSuffix == "" {
		var err error
		runSuffix, err = NewRunSuffix()
		if err != nil {
			return nil, err
		}
	}
	p := &Policy{
		egress:    EgressPermissive,
		reload:    envspec.ReloadOff,
		items:     map[string]*ItemPolicy{},
		runSuffix: runSuffix,
	}

	// Root decorators (detached rules + config). Deterministic order:
	// sorted file paths, decorator source order within a file.
	var sawProxyConfig bool
	for _, path := range slices.Sorted(maps.Keys(cfg.RootDecorators)) {
		for _, dec := range cfg.RootDecorators[path] {
			if dec == nil {
				continue
			}
			switch {
			case strings.EqualFold(dec.Name, envspec.ProxyConfigDecoratorName):
				spec, err := envspec.ParseProxyConfigDecorator(dec)
				if err != nil {
					return nil, fmt.Errorf("%s: %w", path, err)
				}
				if sawProxyConfig {
					// Multiple @proxyConfig decorators: keep the last
					// one, warn about the ambiguity.
					warn("multiple @proxyConfig decorators: using the last one (egress=%s)", spec.Egress)
				}
				sawProxyConfig = true
				p.egress = egressMode(spec.Egress)
				p.reload = spec.Reload
			case strings.EqualFold(dec.Name, envspec.ProxyDecoratorName):
				spec, err := envspec.ParseProxyDecorator(dec)
				if err != nil {
					return nil, fmt.Errorf("%s: %w", path, err)
				}
				if spec.Mode != envspec.ProxyModeNone {
					warn("%s: @proxy mode %q is an item mode and is ignored on a detached rule", path, spec.Mode)
					continue
				}
				rules, err := rulesFromSpec(spec.Rule, "", warn)
				if err != nil {
					return nil, fmt.Errorf("%s: %w", path, err)
				}
				p.rules = append(p.rules, rules...)
			}
		}
	}

	// Items: attached rules, modes and placeholders. Sorted keys for
	// deterministic warnings.
	for _, key := range slices.Sorted(maps.Keys(cfg.Items)) {
		item := cfg.Items[key]
		ip := &ItemPolicy{Key: key, Mode: envspec.ProxyModeNone}
		var explicitPlaceholder string
		var decErr error
		for _, dec := range item.Decorators {
			if dec == nil {
				continue
			}
			switch {
			case strings.EqualFold(dec.Name, envspec.ProxyDecoratorName):
				spec, err := envspec.ParseProxyDecorator(dec)
				if err != nil {
					decErr = fmt.Errorf("%s: %w", key, err)
					continue
				}
				switch {
				case spec.Mode != envspec.ProxyModeNone:
					ip.Mode = spec.Mode
				case spec.Rule != nil:
					rules, err := rulesFromSpec(spec.Rule, key, warn)
					if err != nil {
						decErr = fmt.Errorf("%s: %w", key, err)
						continue
					}
					p.rules = append(p.rules, rules...)
				}
			case strings.EqualFold(dec.Name, envspec.PlaceholderDecoratorName):
				text, err := envspec.ParsePlaceholderDecorator(dec)
				if err != nil {
					decErr = fmt.Errorf("%s: %w", key, err)
					continue
				}
				explicitPlaceholder = text
			}
		}
		if decErr != nil {
			return nil, decErr
		}

		// Sensitivity decision (E4S1 model, zero Model: default
		// sensitive). Plausibility diagnostics become warnings.
		sres, diags := sensitivity.Determine(cfg, item, sensitivity.Model{})
		for _, d := range diags {
			warn("%s: %s", key, d.Message)
		}
		ip.Sensitive = sres.Sensitive
		ip.Internal = sres.Internal

		// Placeholder chain: explicit → type-based → generic.
		switch {
		case explicitPlaceholder != "" && !sres.Sensitive:
			warn("%s: @placeholder ignored (item is not sensitive)", key)
		case explicitPlaceholder != "":
			ip.Placeholder = explicitPlaceholder
			ip.ExplicitPlaceholder = true
		case sres.Sensitive:
			if ph, ok := TypePlaceholder(sres.TypeName); ok {
				ip.Placeholder = ph
			} else {
				ip.Placeholder = GenericPlaceholder(key, runSuffix)
				warn("%s: no @placeholder and no distinctive @type; generated generic placeholder %s", key, ip.Placeholder)
			}
		}
		p.items[key] = ip
	}

	// Duplicate explicit placeholders would make substitution
	// ambiguous — refuse.
	seen := map[string]string{}
	for _, ip := range p.items {
		if !ip.ExplicitPlaceholder {
			continue
		}
		if other, ok := seen[ip.Placeholder]; ok {
			return nil, fmt.Errorf("proxy: duplicate @placeholder %q for items %s and %s", ip.Placeholder, other, ip.Key)
		}
		seen[ip.Placeholder] = ip.Key
	}
	return p, nil
}

// Egress returns the policy egress mode.
func (p *Policy) Egress() EgressMode { return p.egress }

// Reload returns the validated @proxyConfig reload value (behaviour is
// E11S2).
func (p *Policy) Reload() string { return p.reload }

// Item returns the ItemPolicy for key, or nil when the key has no
// proxy policy (unknown/ambient key).
func (p *Policy) Item(key string) *ItemPolicy { return p.items[key] }

// RunSuffix returns the per-run placeholder suffix.
func (p *Policy) RunSuffix() string { return p.runSuffix }

// Rules returns the compiled rules (read-only view).
func (p *Policy) Rules() []*Rule { return slices.Clone(p.rules) }

// SecretMapForKeys builds the placeholder→secret substitution map for
// the given keys (only keys with a placeholder and a resolved value
// are included). Secrets stay in memory.
func (p *Policy) SecretMapForKeys(keys []string, secrets map[string]string) map[string]string {
	out := map[string]string{}
	for _, key := range keys {
		ip := p.items[key]
		if ip == nil || ip.Placeholder == "" {
			continue
		}
		if v, ok := secrets[key]; ok && v != "" {
			out[ip.Placeholder] = v
		}
	}
	return out
}

// ScrubMap builds the secret→placeholder map for response scrubbing
// (all sensitive items with a placeholder and a resolved value), plus
// the secrets ordered longest-first for the replacement scan.
func (p *Policy) ScrubMap(secrets map[string]string) (map[string]string, []string) {
	out := map[string]string{}
	for key, ip := range p.items {
		if ip.Placeholder == "" || !ip.Sensitive {
			continue
		}
		if v, ok := secrets[key]; ok && v != "" {
			out[v] = ip.Placeholder
		}
	}
	ordered := slices.SortedFunc(maps.Keys(out), func(a, b string) int {
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})
	return out, ordered
}

func egressMode(s string) EgressMode {
	if s == envspec.EgressStrict {
		return EgressStrict
	}
	return EgressPermissive
}

// rulesFromSpec expands one rule spec into compiled rules: the spec
// itself (when it has a domain) plus every nested rules=[…] entry,
// all guarding itemKey ("" for detached rules). substituteIn targets
// that can never be substituted (never-substitute headers) are
// reported through warn: they compile but no-op at substitution time
// (IsNeverSubstitute wins), so the config author needs to know.
// Transform options are validated against the scheme registry here:
// an unregistered scheme is a compile error (clear, fail-fast — the
// request pipeline never sees it).
func rulesFromSpec(spec *envspec.ProxyRuleSpec, itemKey string, warn func(format string, args ...any)) ([]*Rule, error) {
	if spec == nil {
		return nil, nil
	}
	own, err := ruleFromSpec(spec, itemKey)
	if err != nil {
		return nil, err
	}
	out := []*Rule{own}
	for _, nested := range spec.Rules {
		r, err := ruleFromSpec(nested, itemKey)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if warn == nil {
		warn = func(string, ...any) {}
	}
	scope := "@proxy rule"
	if itemKey != "" {
		scope = itemKey
	}
	for _, r := range out {
		for _, t := range r.Targets {
			if t.Kind == TargetHeaderNamed && IsNeverSubstitute(t.Name) {
				warn("%s: substituteIn target %q is a never-substitute header; the target is ignored at substitution time", scope, t.Name)
			}
		}
	}
	return out, nil
}

func ruleFromSpec(spec *envspec.ProxyRuleSpec, itemKey string) (*Rule, error) {
	r := &Rule{
		ID:      RuleID(itemKey, spec.Domain, spec.Path, spec.Method, spec.Block, spec.Keys, transformSchemeOf(spec)),
		ItemKey: itemKey,
		Domains: slices.Clone(spec.Domain),
		Path:    spec.Path,
		Method:  spec.Method,
		Block:   spec.Block,
		Keys:    slices.Clone(spec.Keys),
		Targets: targetsFromSpec(spec.SubstituteIn),
	}
	if spec.Approval != nil && spec.Approval.Enabled {
		each := spec.Approval.Each
		if each == "" {
			// Clean-room default: approval without an explicit `each`
			// gates at host granularity (documented decision,
			// docs/tasks/E11S2.log.md).
			each = ApprovalEachHost
		}
		r.Approval = &RuleApproval{Enabled: true, Each: each, MaxDuration: spec.Approval.MaxDuration}
	}
	if spec.Transform != nil && spec.Transform.Scheme != "" {
		scheme := spec.Transform.Scheme
		// The transform credential must be resolvable: the attached
		// item, or (detached rule) the first listed key.
		if itemKey == "" && len(spec.Keys) == 0 {
			return nil, fmt.Errorf("proxy: transform on a detached rule requires an attached item or at least one key (the transform credential)")
		}
		if _, ok := LookupProxyTransformScheme(scheme); !ok {
			return nil, fmt.Errorf("proxy: unknown transform scheme %q (registered schemes: %s)", scheme, strings.Join(ProxyTransformSchemeNames(), ", "))
		}
		r.Transform = &RuleTransform{Scheme: scheme}
	}
	return r, nil
}

// transformSchemeOf returns the rule spec's transform scheme ("" when
// the spec has none).
func transformSchemeOf(spec *envspec.ProxyRuleSpec) string {
	if spec.Transform == nil {
		return ""
	}
	return spec.Transform.Scheme
}
