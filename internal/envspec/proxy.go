package envspec

// Proxy decorator grammar (WP E11S1, functional analysis §7.2).
//
// Three new decorators are defined here (parse + validate only; the
// runtime behaviour lives in internal/proxy):
//
//   - `@proxy=passthrough` / `@proxy=omit` — per-item modes.
//   - `@proxy={…}` — a proxy rule. As an item decorator it is an
//     ATTACHED rule (the item's value is injected for the rule's
//     hosts); in the document header (root decorator) it is a
//     DETACHED policy rule (injects the listed `keys` only).
//   - `@proxyConfig={egress=…, reload=…}` — header (root) proxy
//     configuration.
//   - `@placeholder=…` — the explicit placeholder string for an item.
//
// Object literals reuse the §4.3 value grammar (`key=value` entries,
// `=` not JSON `:`, arrays with `[…]`). `approval` and `transform`
// options are parsed and validated here; their behaviour lives in
// internal/proxy (approvals/grants: E11S2, transforms: E11S3 —
// documented in docs/tasks/E11S1.log.md). `reload` in @proxyConfig is
// likewise parsed and validated here; the hot-reload behaviour is
// E11S2 (internal/proxy).

import (
	"fmt"
	"strings"
	"time"
)

// Decorator names recognised for the proxy feature (E11S1). Consumers
// match decorator names case-insensitively (see internal/proxy).
const (
	ProxyDecoratorName       = "proxy"
	ProxyConfigDecoratorName = "proxyConfig"
	PlaceholderDecoratorName = "placeholder"
)

// ProxyMode is the per-item proxy mode from `@proxy=<mode>`.
type ProxyMode uint8

const (
	// ProxyModeNone is the default: no explicit mode (the item follows
	// the sensitivity-driven placeholder/default handling).
	ProxyModeNone ProxyMode = iota
	// ProxyModePassthrough hands the item's real value to the child.
	ProxyModePassthrough
	// ProxyModeOmit excludes the item from the child environment.
	ProxyModeOmit
)

// String returns the canonical mode name.
func (m ProxyMode) String() string {
	switch m {
	case ProxyModeNone:
		return "none"
	case ProxyModePassthrough:
		return "passthrough"
	case ProxyModeOmit:
		return "omit"
	default:
		return "unknown"
	}
}

// ProxyApprovalSpec is the parsed `approval` option of a proxy rule.
// Parsing and validation happen in E11S1; the approval BEHAVIOUR
// (requests, lifetimes, standing grants) is E11S2.
type ProxyApprovalSpec struct {
	// Enabled reports whether approval was requested (bare `approval`
	// or `approval=true`).
	Enabled bool
	// Each is the request granularity: "", "host", "endpoint" or
	// "request" ("" = not set; E11S2 decides the default).
	Each string
	// MaxDuration is the optional maximum approval duration (> 0).
	MaxDuration time.Duration
}

// ProxyTransformSpec is the parsed `transform` option of a proxy rule.
// Parsing and validation happen in E11S1; the transform BEHAVIOUR
// (scheme registry, boundary signing with the consumed credential:
// hmac-sha256/hmac-sha512/http-basic + plugin schemes) is implemented
// in internal/proxy (E11S3).
type ProxyTransformSpec struct {
	// Scheme is the (non-empty) transform scheme name.
	Scheme string
}

// ProxySubstituteTargetKind identifies a substitution target family.
type ProxySubstituteTargetKind uint8

const (
	// ProxySubstituteHeaderAll targets every substitutable request
	// header (the default target).
	ProxySubstituteHeaderAll ProxySubstituteTargetKind = iota
	// ProxySubstituteHeaderNamed targets one named header
	// (`header:<name>`).
	ProxySubstituteHeaderNamed
	// ProxySubstitutePath targets the request path.
	ProxySubstitutePath
	// ProxySubstituteQueryAll targets every query parameter.
	ProxySubstituteQueryAll
	// ProxySubstituteQueryNamed targets one query parameter
	// (`query:<param>`).
	ProxySubstituteQueryNamed
	// ProxySubstituteBodyAll targets the whole request body.
	ProxySubstituteBodyAll
	// ProxySubstituteBodyPath targets one JSON body path
	// (`body:<path>`, dotted key path; clean-room simplification).
	ProxySubstituteBodyPath
)

// ProxySubstituteTarget is one parsed `substituteIn` entry.
type ProxySubstituteTarget struct {
	Kind ProxySubstituteTargetKind
	// Name is the header name, query parameter or body path; empty for
	// the whole-family targets.
	Name string
}

// ProxyRuleSpec is one parsed proxy rule (the object form of `@proxy`,
// attached or detached). Domain is required; every other field is
// optional.
type ProxyRuleSpec struct {
	// Domain holds the required domain globs (`*` matches any run of
	// characters, `*.example.com` also matches the apex `example.com`).
	Domain []string
	// Path is an optional glob matched against the canonicalized
	// request path (`*` crosses `/`).
	Path string
	// Method is an optional HTTP method (normalized to upper case;
	// empty = any method).
	Method string
	// Block marks a deny rule: a matching request is always refused,
	// regardless of any other matching rule.
	Block bool
	// Keys lists further items whose values are injected for this rule
	// (in addition to the attached item, if any).
	Keys []string
	// Rules holds nested rule specs (grouping per domain): each entry
	// guards the same item (attached case) or keys (detached case).
	Rules []*ProxyRuleSpec
	// SubstituteIn lists the substitution targets; empty means the
	// default (all substitutable headers).
	SubstituteIn []ProxySubstituteTarget
	// Approval is the parsed approval option (behaviour deferred to
	// E11S2).
	Approval *ProxyApprovalSpec
	// Transform is the parsed transform option (behaviour: the
	// internal/proxy network boundary, E11S3).
	Transform *ProxyTransformSpec
	// Position points at the decorator the spec was parsed from.
	Position Position
}

// ProxySpec is the parsed result of one `@proxy` decorator.
type ProxySpec struct {
	// Mode is set for the value forms `@proxy=passthrough`/`@proxy=omit`.
	Mode ProxyMode
	// Rule is set for the object form `@proxy={…}` (exactly one of
	// Mode/Rule is meaningful; ModeNone with a nil Rule is a parse
	// error and never produced).
	Rule *ProxyRuleSpec
	// Position points at the decorator.
	Position Position
}

// ProxyConfigSpec is the parsed result of the header `@proxyConfig`
// decorator. Egress is "permissive" (default) or "strict"; Reload is
// "off" (default), "manual" or "auto" — parsed and validated in E11S1,
// the reload BEHAVIOUR is E11S2.
type ProxyConfigSpec struct {
	// Egress is "permissive" or "strict".
	Egress string
	// Reload is "off", "manual" or "auto".
	Reload string
	// Position points at the decorator.
	Position Position
}

// Valid egress/reload values (§7.2).
const (
	EgressPermissive = "permissive"
	EgressStrict     = "strict"
	ReloadOff        = "off"
	ReloadManual     = "manual"
	ReloadAuto       = "auto"
)

// ParseProxyDecorator parses one `@proxy` decorator into a ProxySpec.
// Accepted forms: `@proxy=passthrough`, `@proxy=omit` and
// `@proxy={…}` (value form) or `@proxy(…)` (call form, the argument
// text is the object body). Bare `@proxy` and invalid options are
// errors.
func ParseProxyDecorator(dec *Decorator) (*ProxySpec, error) {
	if dec == nil {
		return nil, fmt.Errorf("envspec: nil @proxy decorator")
	}
	switch dec.Kind {
	case DecoratorValue:
		raw := strings.TrimSpace(dec.Raw)
		switch strings.ToLower(raw) {
		case "passthrough":
			return &ProxySpec{Mode: ProxyModePassthrough, Position: dec.Position}, nil
		case "omit":
			return &ProxySpec{Mode: ProxyModeOmit, Position: dec.Position}, nil
		}
		if raw == "" {
			return nil, fmt.Errorf("envspec: @proxy: empty value (expected passthrough, omit or {…})")
		}
		if raw[0] != '{' {
			return nil, fmt.Errorf("envspec: @proxy: invalid value %q (expected passthrough, omit or {…})", raw)
		}
		rule, err := parseProxyRuleSpec(raw, dec.Position)
		if err != nil {
			return nil, err
		}
		return &ProxySpec{Rule: rule, Position: dec.Position}, nil
	case DecoratorCall:
		raw := strings.TrimSpace(dec.Raw)
		if raw == "" {
			return nil, fmt.Errorf("envspec: @proxy(…): empty argument list (expected the object body without braces)")
		}
		// The call form carries the object entries without braces
		// (same convention as @sensitive(…)): re-brace for parsing.
		rule, err := parseProxyRuleSpec("{"+raw+"}", dec.Position)
		if err != nil {
			return nil, err
		}
		return &ProxySpec{Rule: rule, Position: dec.Position}, nil
	default:
		return nil, fmt.Errorf("envspec: @proxy: bare form is not allowed (expected passthrough, omit or {…})")
	}
}

// ParseProxyConfigDecorator parses one `@proxyConfig` decorator.
// Accepted: `@proxyConfig={egress=…, reload=…}` (value or call form);
// both options are optional, unknown options are errors.
func ParseProxyConfigDecorator(dec *Decorator) (*ProxyConfigSpec, error) {
	if dec == nil {
		return nil, fmt.Errorf("envspec: nil @proxyConfig decorator")
	}
	var raw string
	switch dec.Kind {
	case DecoratorValue:
		raw = strings.TrimSpace(dec.Raw)
		if raw == "" || raw[0] != '{' {
			return nil, fmt.Errorf("envspec: @proxyConfig: expected {…}, found %q", firstWord(raw))
		}
	case DecoratorCall:
		raw = strings.TrimSpace(dec.Raw)
		if raw == "" {
			return nil, fmt.Errorf("envspec: @proxyConfig(…): empty argument list")
		}
		// Call form: entries without braces; re-brace for parsing.
		raw = "{" + raw + "}"
	default:
		return nil, fmt.Errorf("envspec: @proxyConfig: bare form is not allowed (expected {…})")
	}
	spec := &ProxyConfigSpec{
		Egress:   EgressPermissive,
		Reload:   ReloadOff,
		Position: dec.Position,
	}
	expr, err := ParseValueExpr(raw)
	if err != nil {
		return nil, fmt.Errorf("envspec: @proxyConfig: %w", err)
	}
	if expr.Kind != ExprObject {
		return nil, fmt.Errorf("envspec: @proxyConfig: expected an object literal {…}")
	}
	seen := map[string]bool{}
	for _, entry := range expr.Entries {
		if seen[entry.Key] {
			return nil, fmt.Errorf("envspec: @proxyConfig: duplicate option %q", entry.Key)
		}
		seen[entry.Key] = true
		switch entry.Key {
		case "egress":
			s, err := proxyLiteralString(entry.Value, "egress")
			if err != nil {
				return nil, err
			}
			switch s {
			case EgressPermissive, EgressStrict:
			default:
				return nil, fmt.Errorf("envspec: @proxyConfig: egress must be %q or %q, found %q", EgressPermissive, EgressStrict, s)
			}
			spec.Egress = s
		case "reload":
			s, err := proxyLiteralString(entry.Value, "reload")
			if err != nil {
				return nil, err
			}
			switch s {
			case ReloadOff, ReloadManual, ReloadAuto:
			default:
				return nil, fmt.Errorf("envspec: @proxyConfig: reload must be %q, %q or %q, found %q", ReloadOff, ReloadManual, ReloadAuto, s)
			}
			spec.Reload = s
		default:
			return nil, fmt.Errorf("envspec: @proxyConfig: unknown option %q", entry.Key)
		}
	}
	return spec, nil
}

// ParsePlaceholderDecorator parses one `@placeholder=…` decorator and
// returns the placeholder text (one layer of matching quotes is
// stripped; an empty placeholder is an error).
func ParsePlaceholderDecorator(dec *Decorator) (string, error) {
	if dec == nil {
		return "", fmt.Errorf("envspec: nil @placeholder decorator")
	}
	if dec.Kind != DecoratorValue {
		return "", fmt.Errorf("envspec: @placeholder: expected @placeholder=<text>")
	}
	text := unquoteDecoratorText(dec.Raw)
	if strings.TrimSpace(text) == "" {
		return "", fmt.Errorf("envspec: @placeholder: empty placeholder")
	}
	return text, nil
}

// parseProxyRuleSpec parses one rule object body `{…}` (braces
// included) into a ProxyRuleSpec.
func parseProxyRuleSpec(body string, pos Position) (*ProxyRuleSpec, error) {
	expr, err := ParseValueExpr(body)
	if err != nil {
		return nil, fmt.Errorf("envspec: @proxy: %w", err)
	}
	if expr.Kind != ExprObject {
		return nil, fmt.Errorf("envspec: @proxy: expected an object literal {…}")
	}
	return parseProxyRuleObject(expr, pos)
}

// parseProxyRuleObject converts a parsed object Expr into a
// ProxyRuleSpec, validating every option.
func parseProxyRuleObject(expr Expr, pos Position) (*ProxyRuleSpec, error) {
	spec := &ProxyRuleSpec{Position: pos}
	seen := map[string]bool{}
	for _, entry := range expr.Entries {
		if seen[entry.Key] {
			return nil, fmt.Errorf("envspec: @proxy: duplicate option %q", entry.Key)
		}
		seen[entry.Key] = true
		var err error
		switch entry.Key {
		case "domain":
			spec.Domain, err = proxyStringList(entry.Value, "domain")
		case "path":
			spec.Path, err = proxyLiteralString(entry.Value, "path")
		case "method":
			spec.Method, err = proxyLiteralString(entry.Value, "method")
			if err == nil {
				if spec.Method != "" && !isValidMethodToken(spec.Method) {
					err = fmt.Errorf("envspec: @proxy: invalid method %q", spec.Method)
					spec.Method = ""
				} else {
					spec.Method = strings.ToUpper(spec.Method)
				}
			}
		case "block":
			spec.Block, err = proxyLiteralBool(entry.Value, "block")
		case "keys":
			spec.Keys, err = proxyStringList(entry.Value, "keys")
		case "rules":
			spec.Rules, err = parseProxyRuleList(entry.Value)
		case "substituteIn":
			spec.SubstituteIn, err = proxyTargetList(entry.Value)
		case "approval":
			spec.Approval, err = parseProxyApproval(entry.Value)
		case "transform":
			spec.Transform, err = parseProxyTransform(entry.Value)
		default:
			err = fmt.Errorf("envspec: @proxy: unknown option %q", entry.Key)
		}
		if err != nil {
			return nil, err
		}
	}
	if len(spec.Domain) == 0 {
		return nil, fmt.Errorf("envspec: @proxy: domain is required")
	}
	for _, d := range spec.Domain {
		if strings.TrimSpace(d) == "" {
			return nil, fmt.Errorf("envspec: @proxy: empty domain glob")
		}
	}
	for _, k := range spec.Keys {
		if strings.TrimSpace(k) == "" {
			return nil, fmt.Errorf("envspec: @proxy: empty entry in keys")
		}
	}
	return spec, nil
}

// parseProxyRuleList parses the `rules=[…]` array (grouping per
// domain); each element must be an object with its own domain.
func parseProxyRuleList(value Expr) ([]*ProxyRuleSpec, error) {
	if value.Kind != ExprArray {
		return nil, fmt.Errorf("envspec: @proxy: rules expects an array of rule objects")
	}
	var out []*ProxyRuleSpec
	for i, elem := range value.Elements {
		if elem.Kind != ExprObject {
			return nil, fmt.Errorf("envspec: @proxy: rules[%d]: expected a rule object", i)
		}
		rule, err := parseProxyRuleObject(elem, Position{})
		if err != nil {
			return nil, fmt.Errorf("envspec: @proxy: rules[%d]: %w", i, err)
		}
		out = append(out, rule)
	}
	return out, nil
}

// parseProxyApproval parses `approval=true` (or the bare value form
// handled by the caller) and `approval={each=…, maxDuration=…}`.
func parseProxyApproval(value Expr) (*ProxyApprovalSpec, error) {
	switch value.Kind {
	case ExprLiteral:
		b, err := proxyLiteralBool(value, "approval")
		if err != nil {
			return nil, err
		}
		if !b {
			return &ProxyApprovalSpec{Enabled: false}, nil
		}
		return &ProxyApprovalSpec{Enabled: true}, nil
	case ExprObject:
		spec := &ProxyApprovalSpec{Enabled: true}
		seen := map[string]bool{}
		for _, entry := range value.Entries {
			if seen[entry.Key] {
				return nil, fmt.Errorf("envspec: @proxy: duplicate approval option %q", entry.Key)
			}
			seen[entry.Key] = true
			switch entry.Key {
			case "each":
				s, err := proxyLiteralString(entry.Value, "approval.each")
				if err != nil {
					return nil, err
				}
				switch s {
				case "", "host", "endpoint", "request":
				default:
					return nil, fmt.Errorf("envspec: @proxy: approval.each must be host, endpoint or request, found %q", s)
				}
				spec.Each = s
			case "maxDuration":
				s, err := proxyLiteralString(entry.Value, "approval.maxDuration")
				if err != nil {
					return nil, err
				}
				d, err := time.ParseDuration(s)
				if err != nil {
					return nil, fmt.Errorf("envspec: @proxy: invalid approval.maxDuration %q", s)
				}
				if d <= 0 {
					return nil, fmt.Errorf("envspec: @proxy: approval.maxDuration must be positive")
				}
				spec.MaxDuration = d
			default:
				return nil, fmt.Errorf("envspec: @proxy: unknown approval option %q", entry.Key)
			}
		}
		return spec, nil
	default:
		return nil, fmt.Errorf("envspec: @proxy: approval expects true/false or {…}")
	}
}

// parseProxyTransform parses `transform={scheme=…}`. The scheme is
// validated to be a non-empty token; the built-in schemes
// (hmac-sha256/hmac-sha512/http-basic) and plugin schemes register in
// internal/proxy (E11S3 — RegisterProxyTransformScheme); an
// unregistered scheme is refused at policy compile time.
func parseProxyTransform(value Expr) (*ProxyTransformSpec, error) {
	if value.Kind != ExprObject {
		return nil, fmt.Errorf("envspec: @proxy: transform expects {scheme=…}")
	}
	spec := &ProxyTransformSpec{}
	seen := map[string]bool{}
	for _, entry := range value.Entries {
		if seen[entry.Key] {
			return nil, fmt.Errorf("envspec: @proxy: duplicate transform option %q", entry.Key)
		}
		seen[entry.Key] = true
		switch entry.Key {
		case "scheme":
			s, err := proxyLiteralString(entry.Value, "transform.scheme")
			if err != nil {
				return nil, err
			}
			if s == "" || !isValidMethodToken(s) {
				return nil, fmt.Errorf("envspec: @proxy: invalid transform scheme %q", s)
			}
			spec.Scheme = s
		default:
			return nil, fmt.Errorf("envspec: @proxy: unknown transform option %q", entry.Key)
		}
	}
	if spec.Scheme == "" {
		return nil, fmt.Errorf("envspec: @proxy: transform requires scheme")
	}
	return spec, nil
}

// proxyTargetList parses a `substituteIn` value (string or array of
// strings) into validated targets.
func proxyTargetList(value Expr) ([]ProxySubstituteTarget, error) {
	strs, err := proxyStringList(value, "substituteIn")
	if err != nil {
		return nil, err
	}
	var out []ProxySubstituteTarget
	for _, s := range strs {
		t, err := parseProxySubstituteTarget(s)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, nil
}

// parseProxySubstituteTarget parses one `substituteIn` entry.
func parseProxySubstituteTarget(s string) (ProxySubstituteTarget, error) {
	kind, name, hasName := strings.Cut(s, ":")
	nameIsTarget := name
	switch kind {
	case "header":
		if hasName {
			if !isValidTargetName(nameIsTarget) {
				return ProxySubstituteTarget{}, fmt.Errorf("envspec: @proxy: invalid substituteIn header name %q", nameIsTarget)
			}
			return ProxySubstituteTarget{Kind: ProxySubstituteHeaderNamed, Name: strings.ToLower(nameIsTarget)}, nil
		}
		return ProxySubstituteTarget{Kind: ProxySubstituteHeaderAll}, nil
	case "path":
		if hasName {
			return ProxySubstituteTarget{}, fmt.Errorf("envspec: @proxy: substituteIn path takes no parameter")
		}
		return ProxySubstituteTarget{Kind: ProxySubstitutePath}, nil
	case "query":
		if hasName {
			if !isValidTargetName(nameIsTarget) {
				return ProxySubstituteTarget{}, fmt.Errorf("envspec: @proxy: invalid substituteIn query parameter %q", nameIsTarget)
			}
			return ProxySubstituteTarget{Kind: ProxySubstituteQueryNamed, Name: nameIsTarget}, nil
		}
		return ProxySubstituteTarget{Kind: ProxySubstituteQueryAll}, nil
	case "body":
		if !hasName || nameIsTarget == "*" {
			return ProxySubstituteTarget{Kind: ProxySubstituteBodyAll}, nil
		}
		if !isValidBodyPath(nameIsTarget) {
			return ProxySubstituteTarget{}, fmt.Errorf("envspec: @proxy: invalid substituteIn body path %q", nameIsTarget)
		}
		return ProxySubstituteTarget{Kind: ProxySubstituteBodyPath, Name: nameIsTarget}, nil
	default:
		return ProxySubstituteTarget{}, fmt.Errorf("envspec: @proxy: unknown substituteIn target %q (expected header[:name], path, query[:param], body[:path|*])", s)
	}
}

// isValidTargetName reports whether s is usable as a header name or
// query parameter in a substituteIn target (token-ish, no whitespace
// or separators).
func isValidTargetName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= ' ' || c == 0x7f {
			return false
		}
		switch c {
		case '(', ')', '<', '>', '@', ',', ';', ':', '\\', '"', '/', '[', ']', '?', '=', '{', '}':
			return false
		}
	}
	return true
}

// isValidBodyPath reports whether s is a usable dotted body path:
// non-empty segments of target-name characters separated by dots.
func isValidBodyPath(s string) bool {
	if s == "" {
		return false
	}
	for seg := range strings.SplitSeq(s, ".") {
		if !isValidTargetName(seg) {
			return false
		}
	}
	return true
}

// isValidMethodToken reports whether s is a plausible HTTP method /
// scheme token: printable ASCII without whitespace and the
// non-token separators (RFC 9110 tchar subset).
func isValidMethodToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= ' ' || c == 0x7f {
			return false
		}
		switch c {
		case '(', ')', '<', '>', '@', ',', ';', ':', '\\', '"', '/', '[', ']', '?', '=', '{', '}':
			return false
		}
	}
	return true
}

// proxyLiteralString extracts a string from a literal Expr, trimming
// one layer of matching quotes.
func proxyLiteralString(ex Expr, field string) (string, error) {
	if ex.Kind != ExprLiteral {
		return "", fmt.Errorf("envspec: @proxy: %s expects a string", field)
	}
	return unquoteDecoratorText(ex.Text), nil
}

// proxyLiteralBool extracts a boolean from a literal Expr (also
// accepting quoted "true"/"false").
func proxyLiteralBool(ex Expr, field string) (bool, error) {
	if ex.Kind != ExprLiteral {
		return false, fmt.Errorf("envspec: @proxy: %s expects a boolean", field)
	}
	s := strings.ToLower(unquoteDecoratorText(ex.Text))
	switch s {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("envspec: @proxy: %s must be true or false, found %q", field, ex.Text)
	}
}

// proxyStringList extracts a string or an array of strings from an
// Expr.
func proxyStringList(ex Expr, field string) ([]string, error) {
	switch ex.Kind {
	case ExprLiteral:
		s := unquoteDecoratorText(ex.Text)
		if s == "" {
			return nil, nil
		}
		return []string{s}, nil
	case ExprArray:
		var out []string
		for i, elem := range ex.Elements {
			s, err := proxyLiteralString(elem, fmt.Sprintf("%s[%d]", field, i))
			if err != nil {
				return nil, err
			}
			out = append(out, s)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("envspec: @proxy: %s expects a string or an array of strings", field)
	}
}

// unquoteDecoratorText trims one layer of matching single/double
// quotes from decorator option text (decorator literals keep their
// quotes per the Expand input contract).
func unquoteDecoratorText(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}
