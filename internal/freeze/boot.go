package freeze

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/errs"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/sensitivity"
	"github.com/ripmav/golock/internal/typeconv"
)

// Boot-key inspection and the §7.1 restriction checks (WP E6S2).
//
// A boot key is an item with `@dynamic=boot`. Its frozen entry records
// `boot={type,typeArgs,required}` so the frozen runtime (E6S3) can
// take the value from process.env (set, even when empty — overriding
// the recorded default) and validate it against type/required.
//
// Restrictions (§7.1), each a schema error (internal/errs):
//
//   - nothing may reference a boot key (any `${KEY}`/`$KEY` reference
//     in ANY item's raw value, including the boot key itself),
//   - the type must be a builtin, non-composite typeconv type (the
//     default type "string" qualifies; an unknown or composite type
//     fails),
//   - a boot key must not be `@internal`,
//   - the currentEnv must not be a boot key (neither the selected flag
//     key nor an item carrying `@currentEnv`).
//
// Decorator semantics (clean-room decisions, documented in
// docs/tasks/E6S2.log.md): `@dynamic`/`@type`/`@required` repeat like
// other decorators — the LAST decorator wins; `@required` takes the
// bare form (true), `=true` or `=false`; an unknown `@dynamic` value
// marks the item dynamic without boot semantics (runtime handling of
// other dynamic values is a follow-up).

// dynamicDecoratorName and bootValue are the `@dynamic` decorator
// name and its boot value.
const (
	dynamicDecoratorName = "dynamic"
	bootValue            = "boot"
)

// inspection carries the decorator-level findings of one config.
type inspection struct {
	// version is recorded as Document.GolockVersion (set by Run).
	version string
	// boots maps boot-key keys to their recorded boot metadata.
	boots map[string]*BootSpec
	// dynamic marks items with any `@dynamic` decorator.
	dynamic map[string]bool
	// typeSpecs maps item keys to their raw `@type` spec ("" absent).
	typeSpecs map[string]string
}

// inspect runs the boot-key inspection and the §7.1 restriction checks
// over cfg. All violations are collected and returned as joined schema
// errors; a non-nil error aborts the freeze before any resolution
// (fail-fast: no prompts, no write-backs).
func inspect(cfg *load.Config) (*inspection, error) {
	insp := &inspection{
		boots:     map[string]*BootSpec{},
		dynamic:   map[string]bool{},
		typeSpecs: map[string]string{},
	}
	var schemaErrs []error
	keys := sortedItemKeys(cfg.Items)

	// Pass 1: per-item decorator extraction.
	typeSpecs := make(map[string]*typeconv.Spec, len(cfg.Items))
	for _, key := range keys {
		item := cfg.Items[key]
		if value, ok := dynamicValue(item); ok {
			insp.dynamic[key] = true
			switch value {
			case "":
				schemaErrs = append(schemaErrs, errs.NewSchemaError(
					"item "+quote(key)+": empty @dynamic value", itemLocation(item, key)))
			case bootValue:
				insp.boots[key] = &BootSpec{} // completed in pass 2
			}
		}
		spec, raw, err := parseTypeSpec(item)
		if err != nil {
			schemaErrs = append(schemaErrs, err)
			continue
		}
		if raw != "" {
			insp.typeSpecs[key] = raw
			if spec != nil {
				typeSpecs[key] = spec
			}
		}
	}

	// Pass 2: boot metadata + restrictions per boot key.
	registry := typeconv.NewRegistry()
	for _, key := range keys {
		spec, isBoot := insp.boots[key]
		if !isBoot {
			continue
		}
		item := cfg.Items[key]
		if err := completeBootSpec(cfg, item, key, spec, typeSpecs[key], registry); err != nil {
			schemaErrs = append(schemaErrs, err)
		}
	}

	// Pass 3: no item may reference a boot key (§7.1). Checked over the
	// parsed reference graph of every raw value, boot keys included
	// (a self-reference is a reference).
	if len(insp.boots) > 0 {
		for _, key := range keys {
			item := cfg.Items[key]
			refs, err := referenceKeys(item)
			if err != nil {
				// Unparseable raw values fail in resolve anyway; the
				// boot reference check skips them (resolve reports the
				// parse error with its own context).
				continue
			}
			for _, ref := range refs {
				if insp.boots[ref] != nil {
					schemaErrs = append(schemaErrs, errs.NewSchemaError(fmt.Sprintf(
						"item %s: nothing may reference boot key %s", quote(key), quote(ref)),
						itemLocation(item, key)))
				}
			}
		}
	}

	if len(schemaErrs) > 0 {
		return nil, joinSchemaErrors(schemaErrs)
	}
	return insp, nil
}

// completeBootSpec fills the boot metadata of one boot key and applies
// its type/internal/currentEnv restrictions.
func completeBootSpec(cfg *load.Config, item *load.Item, key string, spec *BootSpec, parsedType *typeconv.Spec, registry *typeconv.Registry) error {
	loc := itemLocation(item, key)

	// Type: the parsed @type spec or the default "string".
	typeName, typeArgs := "string", []string(nil)
	if parsedType != nil {
		typeName, typeArgs = parsedType.Name, parsedType.Args
	}
	if !registry.Has(typeName) {
		return errs.NewSchemaError(fmt.Sprintf(
			"boot key %s: type %s is not a builtin type", quote(key), quote(typeName)), loc)
	}
	if isCompositeType(typeName) {
		return errs.NewSchemaError(fmt.Sprintf(
			"boot key %s: type %s is composite; boot keys need a builtin non-composite type",
			quote(key), quote(typeName)), loc)
	}
	spec.Type = typeName
	spec.TypeArgs = typeArgs

	// required: `@required` (bare or =true|=false).
	required, err := requiredFlag(item)
	if err != nil {
		// The diagnostic renders class+location+message (not the
		// wrapped cause), so the reason goes into the message; the
		// cause stays available via Unwrap.
		return errs.WrapSchema(err, fmt.Sprintf("boot key %s: %v", quote(key), err), loc)
	}
	spec.Required = required

	// No @internal on boot keys.
	if result, _ := sensitivity.Determine(cfg, item, sensitivity.Model{}); result.Internal {
		return errs.NewSchemaError("boot key "+quote(key)+" must not be @internal", loc)
	}

	// The currentEnv must not be a boot key (the selected flag key or
	// an item carrying @currentEnv; case-insensitive, mirroring load).
	if cfg.CurrentEnvFlag == key || hasCurrentEnvDecorator(item) {
		return errs.NewSchemaError(
			"boot key "+quote(key)+" must not be the currentEnv flag", loc)
	}
	return nil
}

// isCompositeType reports whether a registered typeconv type name is a
// composite (structured) type. None of the builtin core types is
// composite today; the set is the documented extension point for
// future structured types (arrays/objects), which boot keys must not
// use (§7.1: builtin/non-composite).
func isCompositeType(name string) bool {
	compositeTypes := map[string]bool{} // extension point (see doc)
	return compositeTypes[name]
}

// dynamicValue reports the effective `@dynamic` value of an item (the
// last `@dynamic` decorator wins, trimmed) and whether the item has
// one.
func dynamicValue(item *load.Item) (value string, ok bool) {
	value, ok = "", false
	for _, dec := range item.Decorators {
		if dec != nil && dec.Name == dynamicDecoratorName {
			value, ok = strings.TrimSpace(dec.Raw), true
		}
	}
	return value, ok
}

// parseTypeSpec parses the item's last `@type` decorator spec. It
// returns the parsed spec (nil when absent), the raw spec text ("" when
// absent) and a schema error for malformed specs.
func parseTypeSpec(item *load.Item) (*typeconv.Spec, string, error) {
	raw, found := "", false
	for _, dec := range item.Decorators {
		if dec != nil && dec.Name == "type" {
			raw, found = strings.TrimSpace(dec.Raw), true
		}
	}
	if !found {
		return nil, "", nil
	}
	spec, err := typeconv.ParseSpec(raw)
	if err != nil {
		return nil, raw, errs.NewSchemaError(
			fmt.Sprintf("invalid @type spec %s: %v", quote(raw), err),
			itemLocation(item, item.Key))
	}
	return &spec, raw, nil
}

// requiredFlag reads the item's `@required` decorator (bare form or
// `=true`/`=false`; the last decorator wins).
func requiredFlag(item *load.Item) (bool, error) {
	required := false
	for _, dec := range item.Decorators {
		if dec == nil || dec.Name != "required" {
			continue
		}
		switch dec.Kind {
		case envspec.DecoratorBare:
			required = true
		case envspec.DecoratorValue:
			switch strings.TrimSpace(dec.Raw) {
			case "true":
				required = true
			case "false":
				required = false
			default:
				return false, fmt.Errorf("invalid @required value %s (want true or false)", quote(dec.Raw))
			}
		default: // DecoratorCall
			return false, errors.New("@required does not take call arguments")
		}
	}
	return required, nil
}

// hasCurrentEnvDecorator reports whether the item carries a
// `@currentEnv` decorator (case-insensitive, mirroring load's
// currentEnv detection).
func hasCurrentEnvDecorator(item *load.Item) bool {
	for _, dec := range item.Decorators {
		if dec != nil && strings.EqualFold(dec.Name, "currentenv") {
			return true
		}
	}
	return false
}

// referenceKeys parses the item's raw value and collects the referenced
// keys (recursively: refs, concat parts, fallback ref/default, call
// arguments, object entries, array elements — a superset of the
// resolver's own dependency walk, so no reference form slips through).
func referenceKeys(item *load.Item) ([]string, error) {
	ex, err := envspec.ParseValueExpr(item.RawValue)
	if err != nil {
		return nil, err
	}
	var out []string
	collectExprRefs(&ex, &out)
	return out, nil
}

// collectExprRefs appends every ExprRef target of ex (recursively) to
// out.
func collectExprRefs(ex *envspec.Expr, out *[]string) {
	switch ex.Kind {
	case envspec.ExprRef:
		*out = append(*out, ex.Text)
	case envspec.ExprConcat:
		for i := range ex.Parts {
			collectExprRefs(&ex.Parts[i], out)
		}
	case envspec.ExprFallback:
		if ex.Ref != nil {
			collectExprRefs(ex.Ref, out)
		}
		if ex.Default != nil {
			collectExprRefs(ex.Default, out)
		}
	case envspec.ExprCall:
		for i := range ex.Args {
			collectExprRefs(&ex.Args[i], out)
		}
	case envspec.ExprObject:
		for i := range ex.Entries {
			collectExprRefs(&ex.Entries[i].Value, out)
		}
	case envspec.ExprArray:
		for i := range ex.Elements {
			collectExprRefs(&ex.Elements[i], out)
		}
	}
}

// joinSchemaErrors joins the collected schema errors into one error
// (errors.Join keeps errors.Is/As working per constituent).
func joinSchemaErrors(errsList []error) error {
	return errors.Join(errsList...)
}

// itemLocation builds the diagnostic location of an item.
func itemLocation(item *load.Item, key string) errs.Location {
	return errs.Location{File: item.Source, Item: key}
}

// quote renders s as a Go-quoted string for error messages.
func quote(s string) string { return fmt.Sprintf("%q", s) }

// sortedItemKeys lists config item keys in sorted order (deterministic
// error output).
func sortedItemKeys(items map[string]*load.Item) []string {
	keys := make([]string, 0, len(items))
	for key := range items {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}
