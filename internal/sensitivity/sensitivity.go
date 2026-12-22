// Package sensitivity implements the sensitivity determination model
// (WP E4S1, functional analysis §6.1) and the §6.2 redaction mask
// (WP E4S2, see redact.go).
//
// Determination order — first matching rule wins:
//
//  1. explicit `@sensitive` / `@public` decorators on the item
//     (including the options object
//     `@sensitive={enabled=…, preventLeaks=…, redact=…, allowShortValue=…}`)
//  2. data-type default — an extension point that is a deliberate NO-OP
//     in golock (see Model.DataTypeDefault)
//  3. root `@defaultSensitive=<bool>` / prefix inference via root
//     `@inferFromPrefix(<prefix>, …)` (a key matching a listed prefix
//     is not sensitive)
//  4. default: sensitive
//
// Additionally, `@internal` marks items for exclusion (env blob, typed
// codegen, ambient env injection — the consumers apply the exclusion;
// this package only decides and reports), and the plausibility rules
// (§6.1) compare the decided sensitivity against the value shape:
// violations are Errors when sensitivity was decided explicitly
// (rule 1) and Warnings otherwise.
//
// Deliberately NOT implemented (out of E4S1 scope): `varlock()` /
// `keychain()` imply-sensitive (naming decision D9 is open, see
// docs/decisions-open.md) and `@proxy`-managed forced sensitivity (M3
// feature).
package sensitivity

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/errs"
	"github.com/ripmav/golock/internal/load"
)

// Decorator names recognised by the model. The sensitive name is shared
// with internal/errs so scrubbing and determination stay consistent.
const (
	// PublicDecoratorName is the `@public` decorator (explicit
	// non-sensitive).
	PublicDecoratorName = "public"
	// InternalDecoratorName is the `@internal` decorator.
	InternalDecoratorName = "internal"
	// DefaultSensitiveDecoratorName is the root decorator
	// `@defaultSensitive=<bool>` (rule 3 baseline).
	DefaultSensitiveDecoratorName = "defaultSensitive"
	// InferFromPrefixDecoratorName is the root decorator
	// `@inferFromPrefix(<prefix>, …)` (rule 3 prefix inference).
	InferFromPrefixDecoratorName = "inferFromPrefix"
	// TypeDecoratorName is the `@type` decorator; its name is read for
	// the data-type default extension point.
	TypeDecoratorName = "type"
)

// Rule names used in Diagnostic.Rule.
const (
	// RuleShortValue flags sensitive values below ShortValueLen.
	RuleShortValue = "short-value"
	// RuleBooleanValue flags sensitive values that are booleans.
	RuleBooleanValue = "boolean-value"
	// RuleNumberValue flags sensitive values that are numbers.
	RuleNumberValue = "number-value"
	// RuleCompositeValue flags sensitive composite (non-string) values.
	RuleCompositeValue = "composite-value"
	// RuleCurrentEnv flags sensitive currentEnv flag items.
	RuleCurrentEnv = "current-env"
	// RuleSecretInPublic flags public values that look like secrets.
	RuleSecretInPublic = "secret-in-public-value"
	// RuleInvalidOptions flags a malformed `@sensitive` options object.
	RuleInvalidOptions = "invalid-sensitive-options"
	// RuleInvalidDefault flags a malformed root `@defaultSensitive`.
	RuleInvalidDefault = "invalid-default-sensitive"
	// RuleInvalidInternal flags a malformed `@internal` value.
	RuleInvalidInternal = "invalid-internal"
)

// Thresholds for the plausibility rules; documented constants, tunable
// here alone (WP E4S1).
const (
	// ShortValueLen is the minimum length (in runes) a sensitive value
	// needs to be plausible as a secret; shorter values raise the
	// short-value rule unless `@sensitive(allowShortValue=true)`.
	ShortValueLen = 8
	// SecretLikeMinLen is the minimum length (in runes) at which a
	// non-sensitive value is screened by the secret-in-public-value
	// heuristic.
	SecretLikeMinLen = 20
)

// Severity distinguishes the two diagnostic levels of §6.1.
type Severity uint8

const (
	// SeverityWarning marks non-fatal findings (inferred sensitivity).
	SeverityWarning Severity = iota
	// SeverityError marks findings on explicitly annotated items.
	SeverityError
)

// String renders the severity as "warning" or "error".
func (s Severity) String() string {
	if s == SeverityError {
		return "error"
	}
	return "warning"
}

// Diagnostic is one determination or plausibility finding.
type Diagnostic struct {
	// Severity is the finding level.
	Severity Severity
	// Key is the item key; empty for root-level (file) findings.
	Key string
	// Rule is one of the Rule* constants.
	Rule string
	// Message describes the finding (human-readable, one line).
	Message string
}

// String renders the diagnostic as "severity: key: rule: message".
func (d Diagnostic) String() string {
	if d.Key == "" {
		return fmt.Sprintf("%s: %s: %s", d.Severity, d.Rule, d.Message)
	}
	return fmt.Sprintf("%s: %s: %s: %s", d.Severity, d.Key, d.Rule, d.Message)
}

// Source records which determination rule decided an item's sensitivity.
type Source uint8

const (
	// SourceExplicit means rule 1 matched (`@sensitive`/`@public`).
	SourceExplicit Source = iota
	// SourceTypeDefault means rule 2 matched (data-type default).
	SourceTypeDefault
	// SourcePrefix means rule 3 matched via prefix inference.
	SourcePrefix
	// SourceRootDefault means rule 3 matched via `@defaultSensitive`.
	SourceRootDefault
	// SourceDefault means rule 4 applied (sensitive by default).
	SourceDefault
)

// String renders the source as its rule name.
func (s Source) String() string {
	switch s {
	case SourceExplicit:
		return "explicit"
	case SourceTypeDefault:
		return "type-default"
	case SourcePrefix:
		return "prefix"
	case SourceRootDefault:
		return "root-default"
	case SourceDefault:
		return "default"
	}
	return "unknown"
}

// Options is the effective `@sensitive` options object (§6.1). The zero
// value is not meaningful; use DefaultOptions.
type Options struct {
	// Enabled decides sensitivity (rule 1).
	Enabled bool
	// PreventLeaks asks downstream consumers to scrub the item's value
	// from process output (E4S3); parsed and carried here only.
	PreventLeaks bool
	// Redact asks downstream consumers to redact the item's value in
	// output (E4S2); parsed and carried here only.
	Redact bool
	// AllowShortValue suppresses the short-value plausibility rule.
	AllowShortValue bool
}

// DefaultOptions returns the documented option defaults for a bare or
// value-form `@sensitive`: enabled, leak prevention and redaction on,
// short values not allowed.
func DefaultOptions() Options {
	return Options{Enabled: true, PreventLeaks: true, Redact: true}
}

// Result is the determination outcome for one item.
type Result struct {
	// Sensitive is the decided sensitivity.
	Sensitive bool
	// Source records which rule decided.
	Source Source
	// Options holds the effective `@sensitive` options (DefaultOptions
	// when the decorator is absent).
	Options Options
	// Internal is set by the `@internal` decorator.
	Internal bool
	// Public marks an explicitly declared non-sensitive item
	// (`@public` or `@sensitive=false`).
	Public bool
	// Explicit records whether rule 1 matched; it drives the
	// Errors-vs-Warnings severity of plausibility findings.
	Explicit bool
	// TypeName is the item's `@type` name ("" when absent); read for
	// the data-type default extension point.
	TypeName string
}

// Model configures determination. The zero value is the documented
// golock default (rule 2 disabled).
type Model struct {
	// DataTypeDefault is the rule-2 extension point: it maps a data
	// type name to its default sensitivity (ok=false declines the
	// type). A nil hook disables the rule entirely — the deliberate
	// golock default: varlock's per-type defaults are NOT replicated
	// here (clean-room; do not guess varlock semantics). FOLLOW-UP
	// (E4S1): decide whether and which golock types imply sensitivity
	// and install the hook here.
	DataTypeDefault func(typeName string) (sensitive bool, ok bool)
}

// Report is the result of Analyze over a whole Config.
type Report struct {
	// Results maps item keys to their determination, one entry per
	// config item.
	Results map[string]Result
	// Warnings collects non-fatal findings, in item-key order.
	Warnings []Diagnostic
	// Errors collects fatal findings, in item-key order.
	Errors []Diagnostic
}

// HasErrors reports whether any Error-severity finding was collected.
func (r Report) HasErrors() bool { return len(r.Errors) > 0 }

// Analyze determines sensitivity for every item of cfg and applies the
// plausibility rules, splitting findings into Warnings and Errors.
// Item iteration is sorted by key, so the report is deterministic.
func Analyze(cfg *load.Config, m Model) Report {
	rep := Report{Results: map[string]Result{}}
	if cfg == nil {
		return rep
	}
	for _, key := range sortedKeys(cfg.Items) {
		item := cfg.Items[key]
		res, diags := Determine(cfg, item, m)
		rep.Results[key] = res
		diags = append(diags, CheckPlausibility(cfg, item, res)...)
		for _, d := range diags {
			if d.Severity == SeverityError {
				rep.Errors = append(rep.Errors, d)
			} else {
				rep.Warnings = append(rep.Warnings, d)
			}
		}
	}
	return rep
}

// Determine applies the §6.1 determination order to one item and
// returns the result plus any annotation findings (malformed
// decorators). It never mutates cfg or item.
func Determine(cfg *load.Config, item *load.Item, m Model) (Result, []Diagnostic) {
	res := Result{Sensitive: true, Source: SourceDefault, Options: DefaultOptions()}
	var diags []Diagnostic
	if item == nil {
		return res, diags
	}
	res.TypeName = itemTypeName(item)

	// Rule 1: explicit decorators. The last matching decorator in
	// source order wins (repeated @sensitive/@public lines are
	// allowed); @internal is orthogonal and always applies.
	explicit := false
	for _, dec := range item.Decorators {
		if dec == nil {
			continue
		}
		switch dec.Name {
		case errs.SensitiveDecoratorName:
			opts, err := parseSensitiveDecorator(dec)
			if err != nil {
				diags = append(diags, Diagnostic{
					Severity: SeverityError,
					Key:      item.Key,
					Rule:     RuleInvalidOptions,
					Message:  err.Error(),
				})
				opts = DefaultOptions()
			}
			explicit = true
			res.Explicit = true
			res.Source = SourceExplicit
			res.Sensitive = opts.Enabled
			res.Options = opts
			res.Public = !opts.Enabled
		case PublicDecoratorName:
			explicit = true
			res.Explicit = true
			res.Source = SourceExplicit
			res.Sensitive = false
			res.Public = true
		case InternalDecoratorName:
			internal, err := parseBoolDecorator(dec)
			if err != nil {
				diags = append(diags, Diagnostic{
					Severity: SeverityWarning,
					Key:      item.Key,
					Rule:     RuleInvalidInternal,
					Message:  fmt.Sprintf("@internal: %v; treating as internal", err),
				})
				internal = true // fail-safe: hiding is the safe direction
			}
			res.Internal = internal
		}
	}
	if explicit {
		return res, diags
	}

	// Rule 2: data-type default (extension point; NO-OP unless a hook
	// is installed — see Model.DataTypeDefault).
	if res.TypeName != "" && m.DataTypeDefault != nil {
		if sensitive, ok := m.DataTypeDefault(res.TypeName); ok {
			res.Sensitive = sensitive
			res.Source = SourceTypeDefault
			return res, diags
		}
	}

	// Rule 3: root decorators — prefix inference first, then
	// @defaultSensitive; rule 4 (sensitive) applies when neither is set.
	defaultSensitive, prefixes, rootDiags := rootSensitivitySettings(cfg)
	diags = append(diags, rootDiags...)
	if slices.ContainsFunc(prefixes, func(p string) bool {
		return strings.HasPrefix(item.Key, p)
	}) {
		res.Sensitive = false
		res.Source = SourcePrefix
	} else if defaultSensitive != nil {
		res.Sensitive = *defaultSensitive
		res.Source = SourceRootDefault
	}
	return res, diags
}

// CheckPlausibility applies the §6.1 plausibility rules to one item and
// its determination result. Violations are Errors when the sensitivity
// was decided explicitly (rule 1) and Warnings otherwise; each item
// yields at most one value-shape finding (first specific rule wins).
func CheckPlausibility(cfg *load.Config, item *load.Item, res Result) []Diagnostic {
	if item == nil {
		return nil
	}
	severity := SeverityWarning
	if res.Explicit {
		severity = SeverityError
	}
	var diags []Diagnostic
	if res.Sensitive {
		if isCurrentEnvItem(cfg, item.Key) {
			diags = append(diags, Diagnostic{
				Severity: severity,
				Key:      item.Key,
				Rule:     RuleCurrentEnv,
				Message:  "currentEnv flag items should not be sensitive",
			})
		}
		if d, ok := checkSensitiveValue(item, res); ok {
			d.Key = item.Key
			d.Severity = severity
			diags = append(diags, d)
		}
	} else if looksLikeSecret(item.RawValue) {
		diags = append(diags, Diagnostic{
			Severity: severity,
			Key:      item.Key,
			Rule:     RuleSecretInPublic,
			Message: fmt.Sprintf(
				"public value looks like a secret (≥%d chars, mixed letters/digits); check @public",
				SecretLikeMinLen),
		})
	}
	return diags
}

// checkSensitiveValue screens one sensitive value against the
// value-shape rules (boolean, number, composite, short). Dynamic
// (unresolved reference) and empty raw values are skipped: their shape
// is not known yet. ok reports whether a finding was raised.
func checkSensitiveValue(item *load.Item, res Result) (Diagnostic, bool) {
	raw := item.RawValue
	if raw == "" || isDynamicValue(raw) {
		return Diagnostic{}, false
	}
	switch {
	case isBoolLiteral(raw):
		return Diagnostic{Rule: RuleBooleanValue,
			Message: "sensitive value is a boolean; booleans are not plausible secrets"}, true
	case isNumberLiteral(raw):
		return Diagnostic{Rule: RuleNumberValue,
			Message: "sensitive value is a number; numbers are not plausible secrets"}, true
	case isCompositeValue(res.TypeName, raw):
		return Diagnostic{Rule: RuleCompositeValue,
			Message: "sensitive value is composite (array/record); only strings can be secrets"}, true
	case runeLen(raw) < ShortValueLen && !res.Options.AllowShortValue:
		return Diagnostic{Rule: RuleShortValue,
			Message: fmt.Sprintf("sensitive value is shorter than %d characters; set allowShortValue=true to accept it",
				ShortValueLen)}, true
	}
	return Diagnostic{}, false
}

// rootSensitivitySettings collects the root-level sensitivity settings
// from all loaded files: @defaultSensitive (later files in cfg.Files
// order win) and the union of all @inferFromPrefix prefixes (in
// encounter order, deduplicated). Malformed values become root-level
// warnings (Key "").
func rootSensitivitySettings(cfg *load.Config) (defaultSensitive *bool, prefixes []string, diags []Diagnostic) {
	if cfg == nil {
		return nil, nil, nil
	}
	paths := cfg.Files
	if len(paths) == 0 {
		// No merge order recorded (e.g. hand-built configs): fall back
		// to sorted file paths for determinism.
		paths = make([]string, 0, len(cfg.RootDecorators))
		for path := range cfg.RootDecorators {
			paths = append(paths, path)
		}
		sort.Strings(paths)
	}
	for _, path := range paths {
		for _, dec := range cfg.RootDecorators[path] {
			if dec == nil {
				continue
			}
			switch dec.Name {
			case DefaultSensitiveDecoratorName:
				value, err := parseBoolDecorator(dec)
				if err != nil {
					diags = append(diags, Diagnostic{
						Severity: SeverityWarning,
						Rule:     RuleInvalidDefault,
						Message:  fmt.Sprintf("@defaultSensitive: %v; ignoring", err),
					})
					continue
				}
				defaultSensitive = &value
			case InferFromPrefixDecoratorName:
				prefixes = appendUniquePrefixes(prefixes, dec.Raw)
			}
		}
	}
	return defaultSensitive, prefixes, diags
}

// appendUniquePrefixes appends the comma-separated prefixes of raw to
// prefixes, skipping empties and duplicates (order preserved).
func appendUniquePrefixes(prefixes []string, raw string) []string {
	for p := range strings.SplitSeq(raw, ",") {
		p = strings.TrimSpace(p)
		if p != "" && !slices.Contains(prefixes, p) {
			prefixes = append(prefixes, p)
		}
	}
	return prefixes
}

// parseSensitiveDecorator parses the three `@sensitive` forms: bare
// (`@sensitive`), value (`@sensitive=true|false` or the options object
// `@sensitive={enabled=…, preventLeaks=…, redact=…, allowShortValue=…}`)
// and call (the options object behind `@sensitive(…)`). Unknown option
// keys and non-boolean values are errors.
func parseSensitiveDecorator(dec *envspec.Decorator) (Options, error) {
	switch dec.Kind {
	case envspec.DecoratorBare:
		return DefaultOptions(), nil
	case envspec.DecoratorValue:
		raw := strings.TrimSpace(dec.Raw)
		if raw == "" {
			return DefaultOptions(), nil
		}
		if b, ok := parseBoolText(raw); ok {
			opts := DefaultOptions()
			opts.Enabled = b
			return opts, nil
		}
		return parseOptionsObject(raw)
	case envspec.DecoratorCall:
		raw := strings.TrimSpace(dec.Raw)
		if raw == "" {
			return DefaultOptions(), nil
		}
		return parseOptionsObject(raw)
	}
	return Options{}, fmt.Errorf("unexpected decorator kind")
}

// parseOptionsObject parses an options object body of the form
// `{key=value, …}`; keys are the four documented booleans, values must
// be `true`/`false` (case-insensitive). Unbraced bodies are accepted
// (the `@sensitive(…)` call form already strips the outer context).
func parseOptionsObject(raw string) (Options, error) {
	body := strings.TrimSpace(raw)
	body = strings.TrimPrefix(body, "{")
	body = strings.TrimSuffix(body, "}")
	opts := DefaultOptions()
	for part := range strings.SplitSeq(body, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		key, value, found := strings.Cut(part, "=")
		if !found {
			return Options{}, fmt.Errorf("expected key=value in @sensitive options, found %q", part)
		}
		key = strings.TrimSpace(key)
		b, ok := parseBoolText(strings.TrimSpace(value))
		if !ok {
			return Options{}, fmt.Errorf("@sensitive option %q must be true or false, found %q", key, value)
		}
		switch key {
		case "enabled":
			opts.Enabled = b
		case "preventLeaks":
			opts.PreventLeaks = b
		case "redact":
			opts.Redact = b
		case "allowShortValue":
			opts.AllowShortValue = b
		default:
			return Options{}, fmt.Errorf("unknown @sensitive option %q", key)
		}
	}
	return opts, nil
}

// parseBoolDecorator reads a boolean from a bare (`=true`), value or
// call decorator; anything else is an error.
func parseBoolDecorator(dec *envspec.Decorator) (bool, error) {
	if dec.Kind == envspec.DecoratorBare {
		return true, nil
	}
	b, ok := parseBoolText(strings.TrimSpace(dec.Raw))
	if !ok {
		return false, fmt.Errorf("expected true or false, found %q", dec.Raw)
	}
	return b, nil
}

// parseBoolText parses `true`/`false` (case-insensitive); ok=false
// means "not a boolean at all".
func parseBoolText(s string) (b bool, ok bool) {
	switch strings.ToLower(s) {
	case "true":
		return true, true
	case "false":
		return false, true
	}
	return false, false
}

// itemTypeName extracts the type name from the item's `@type`
// decorator (value or call form); "" when absent or unparseable. The
// name is the text before the first `(` — full option parsing belongs
// to typeconv, not here.
func itemTypeName(item *load.Item) string {
	for _, dec := range item.Decorators {
		if dec == nil || dec.Name != TypeDecoratorName {
			continue
		}
		name, _, _ := strings.Cut(strings.TrimSpace(dec.Raw), "(")
		if name = strings.Trim(name, `"'`); name != "" {
			return name
		}
	}
	return ""
}

// isCurrentEnvItem reports whether key is the `@currentEnv=$FLAG`
// decorator's flag key (WP E2S3).
func isCurrentEnvItem(cfg *load.Config, key string) bool {
	return cfg != nil && cfg.CurrentEnvFlag != "" && cfg.CurrentEnvFlag == key
}

// isDynamicValue reports whether raw is (or may be) an unresolved
// reference (`$VAR`, `${VAR}`, `$(cmd)`); such values are skipped by
// the value-shape rules until resolution (E2S4).
func isDynamicValue(raw string) bool {
	return strings.Contains(raw, "$")
}

// isBoolLiteral reports whether raw is the auto-coercion token
// `true`/`false` (case-insensitive).
func isBoolLiteral(raw string) bool {
	return strings.EqualFold(raw, "true") || strings.EqualFold(raw, "false")
}

// isNumberLiteral reports whether raw parses as a number. The check is
// a plausibility heuristic, not the E2S5 number coercion (which has
// stricter round-trip rules).
func isNumberLiteral(raw string) bool {
	_, err := strconv.ParseFloat(raw, 64)
	return err == nil
}

// compositeTypeNames are the builtin composite (non-string) types;
// array/record are documented E2S5 follow-ups but the sensitivity rule
// is forward-compatible.
var compositeTypeNames = []string{"array", "record"}

// isCompositeValue reports whether the item is composite: either its
// declared type is a composite type or its raw value has object/array
// literal shape.
func isCompositeValue(typeName, raw string) bool {
	if slices.Contains(compositeTypeNames, typeName) {
		return true
	}
	return (strings.HasPrefix(raw, "{") && strings.HasSuffix(raw, "}")) ||
		(strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]"))
}

// looksLikeSecret is the documented secret-in-public heuristic: a value
// of at least SecretLikeMinLen runes drawn from the base64/hex alphabet
// that contains both letters and digits. It is intentionally
// conservative (false negatives over false positives); a real entropy
// detector is a follow-up.
func looksLikeSecret(raw string) bool {
	if runeLen(raw) < SecretLikeMinLen || isDynamicValue(raw) {
		return false
	}
	var letters, digits bool
	for _, r := range raw {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
			letters = true
		case r >= '0' && r <= '9':
			digits = true
		case strings.ContainsRune("+/=_-.", r):
			// base64url/base64/hex separator characters
		default:
			return false // whitespace, quotes or other prose
		}
	}
	return letters && digits
}

// runeLen counts runes (not bytes) so multi-byte values are measured
// fairly.
func runeLen(s string) int {
	return len([]rune(s))
}

// sortedKeys lists the item keys of items in sorted order, keeping
// iteration (and thus reports) deterministic.
func sortedKeys(items map[string]*load.Item) []string {
	keys := make([]string, 0, len(items))
	for key := range items {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
