// Package bitwarden implements the Bitwarden first-party plugin (WP
// E10S3): bitwarden(<cipher>/<field>) references resolve from
// Bitwarden (or a Vaultwarden-compatible secrets manager) through two
// backends — the secrets-manager REST API with a machine token
// (primary, the default) and the bw CLI (secondary, bw's own auth).
// Read-only surface, stdlib only (T1), clean-room (ADR 0002: varlock's
// Bitwarden plugin is behavioral inspiration only — functional
// analysis §7.5).
//
// <cipher> is a cipher id or an item title (an exact id match wins,
// then a unique case-sensitive substring match over the titles — the
// pass plugin's inference convention; titles are not unique, so an
// exact title is not special-cased); <field> is required: password,
// username or a custom field name. Both backends resolve the SAME
// reference syntax.
//
// Bulk reads are bounded: the REST access token is fetched once per
// resolve pass (the plugin's scoped cache — never per value); with
// organization= one cached cipher listing feeds title inference for
// many references; cipher values are cached per cipher. The CLI path
// runs one cached bw list items per instance plus one cached
// bw get item per resolved item.
//
// Registration is explicit through the contrib registry (no init()
// magic): [Register] adds the plugin identity, the @initBitwarden
// init decorator (the machine-token credentials as $ITEM references,
// the optional server= base-URL override, the backend= selection and
// the optional organization= scoping; id= segmentation is the E10S2
// lifecycle's job) and the bitwarden resolver. The resolver reads the
// load's activation through the registry — the generic E10S3
// activation seam ([(*plugin.Registry).SetActivation] /
// [(*plugin.Registry).Activation]): a bitwarden() call without an
// activation fails loudly.
package bitwarden

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/plugin"
	"github.com/ripmav/golock/internal/resolve"
)

const (
	// pluginName is the plugin's registry name; the resolver shares it
	// (bitwarden(<cipher>/<field>)).
	pluginName = "bitwarden"

	// initDecoratorName is the @initBitwarden init decorator.
	initDecoratorName = "initBitwarden"

	// init argument keys (decision 5).
	clientIDArgKey     = "client_id"
	clientSecretArgKey = "client_secret"
	serverArgKey       = "server"
	backendArgKey      = "backend"
	organizationArgKey = "organization"

	// idArgKey names the instance on a resolver call
	// (bitwarden(<ref>, id=<instance>)); the same word the E10S2
	// lifecycle uses for the init decorator's instance id.
	idArgKey = "id"

	// backend names (decision 4: default rest).
	backendREST = "rest"
	backendCLI  = "cli"

	// defaultServer is the Bitwarden secrets-manager base URL
	// (decision 6); server= overrides it for self-hosted /
	// Vaultwarden-compatible deployments — the host changes, the TLS
	// verification never does.
	defaultServer = "https://vault.bitwarden.com"

	// pluginVersion is informational (E10S1: no version enforcement).
	pluginVersion = "1.0.0"

	// forEnvPrefix marks the lifecycle's environment-gated argument
	// form (the gated flag value is "true", never a plugin value).
	forEnvPrefix = "forEnv("
)

// snapshotTTL is the plugin cache TTL for every cached value (token,
// listing, cipher): one load resolves one snapshot of the backend, so
// the values live for the process (the pass plugin's listing/show TTL
// precedent).
const snapshotTTL = "forever"

// Register registers the bitwarden plugin (identity, @initBitwarden
// init decorator, bitwarden resolver) into reg. The resolver reads the
// load's activation through reg — the load wiring records it via
// (*plugin.Registry).SetActivation after instantiation. On error the
// registration may be partial (the steps run in order); a fresh
// registry with this plugin's first-party contribs cannot fail after
// the first step — the error paths are misuse.
func Register(reg *plugin.Registry) error {
	if reg == nil {
		return errors.New("bitwarden: nil registry")
	}
	if err := reg.Register(plugin.Plugin{Name: pluginName, Version: pluginVersion}); err != nil {
		return err
	}
	if err := reg.RegisterRootDecorator(pluginName, initDecoratorName, validateInitDecorator); err != nil {
		return err
	}
	if err := reg.RegisterResolver(pluginName, pluginName, resolver{reg: reg}); err != nil {
		return err
	}
	return nil
}

// validateInitDecorator is the @initBitwarden argument policy: the
// allowed arguments are client_id= and client_secret= (the machine-
// token credentials — sensitive: $ITEM references, never inline
// literals), server= (the base-URL override), backend= (rest|cli, the
// default rest), organization= (the secrets-manager organization the
// ciphers live in — title inference needs it) and id= (the E10S2
// lifecycle's instance id). Anything else is an error; a malformed
// argument is left to the generic init-argument parser (the pass
// plugin's split of responsibilities); the rest backend (also the
// default) requires both credentials — an indirect $ITEM backend=
// cannot be known at declaration time, so such a decorator must carry
// them too; backend=forEnv(...) is rejected outright (backend is not a
// boolean flag — the gated value is the "true" flag, never a backend
// name, and on the explicit id= path a gated-off argument would
// silently fall back to rest).
func validateInitDecorator(d *envspec.Decorator) error {
	var hasClientID, hasClientSecret bool
	var backend string
	backendLiteral := false
	malformed := false
	for part := range strings.SplitSeq(d.Raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue // tolerate an empty trailing slot ("a=1,") and no arguments
		}
		key, value, ok := strings.Cut(part, "=")
		if !ok {
			malformed = true // the generic init-argument parser reports the malformed argument
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		switch key {
		case clientIDArgKey, clientSecretArgKey:
			if !strings.HasPrefix(value, "$") {
				return fmt.Errorf("@%s: argument %s is sensitive; pass a reference ($ITEM), not an inline literal", initDecoratorName, key)
			}
			hasClientID = hasClientID || key == clientIDArgKey
			hasClientSecret = hasClientSecret || key == clientSecretArgKey
		case backendArgKey:
			if strings.HasPrefix(value, forEnvPrefix) {
				return fmt.Errorf("@%s: backend=forEnv(...) is not supported: backend is not a boolean flag (the gated value is %q, never a backend); pass backend=%s, backend=%s or a $ITEM reference resolving to one",
					initDecoratorName, "true", backendREST, backendCLI)
			}
			backend = value
			backendLiteral = !strings.HasPrefix(value, "$")
		case serverArgKey, organizationArgKey, idArgKey:
		default:
			return fmt.Errorf("@%s: unknown argument %q (allowed: %s, %s, %s, %s, %s, %s)",
				initDecoratorName, key, clientIDArgKey, clientSecretArgKey, serverArgKey, backendArgKey, organizationArgKey, idArgKey)
		}
	}
	if malformed {
		return nil
	}
	if backendLiteral && backend != backendREST && backend != backendCLI {
		return fmt.Errorf("@%s: unknown backend %q (allowed: %s, %s)", initDecoratorName, backend, backendREST, backendCLI)
	}
	if !backendLiteral || backend != backendCLI {
		var missing []string
		if !hasClientID {
			missing = append(missing, clientIDArgKey+"=")
		}
		if !hasClientSecret {
			missing = append(missing, clientSecretArgKey+"=")
		}
		if len(missing) > 0 {
			return fmt.Errorf("@%s: the %s backend requires the machine-token credentials %s=$ITEM and %s=$ITEM (missing: %s; for the CLI backend set backend=%s explicitly)",
				initDecoratorName, backendREST, clientIDArgKey, clientSecretArgKey, strings.Join(missing, " and "), backendCLI)
		}
	}
	return nil
}

// resolver is the bitwarden resolver contribution:
// bitwarden(<cipher>/<field>[, id=<instance>]).
type resolver struct {
	reg *plugin.Registry
}

// Process statically validates the call shape (no value access):
// exactly one positional reference argument plus at most one named id=
// argument; a literal reference is checked for the <cipher>/<field>
// shape outright (an expansion resolves first, so its shape is checked
// at resolve time). References inside the arguments are declared as
// item dependencies — the engine's graph orders them before this call
// (collectRefs does not walk into call arguments; addDep is the
// contribution seam for exactly this).
func (r resolver) Process(_ string, ex envspec.Expr, addDep func(string)) error {
	if err := validateCallShape(ex); err != nil {
		return err
	}
	for _, arg := range ex.Args {
		if arg.Kind == envspec.ExprLiteral {
			if _, _, err := splitRef(arg.Text); err != nil {
				return err
			}
		}
		addExprRefs(arg, addDep)
	}
	return nil
}

// validateCallShape enforces the bitwarden(…) call grammar.
func validateCallShape(ex envspec.Expr) error {
	var positional, ids int
	for _, arg := range ex.Args {
		if arg.Kind == envspec.ExprObject {
			// Named arguments are single-entry objects (the parser's
			// representation); a positional single-entry object is
			// indistinguishable from one — the E1S6 parser limitation.
			if len(arg.Entries) != 1 || arg.Entries[0].Key != idArgKey {
				return fmt.Errorf("bitwarden: only the named argument %s= is allowed", idArgKey)
			}
			ids++
			if ids > 1 {
				return fmt.Errorf("bitwarden: duplicate %s= argument", idArgKey)
			}
			continue
		}
		positional++
		if positional > 1 {
			return errors.New("bitwarden: takes exactly one reference argument")
		}
	}
	if positional == 0 {
		return errors.New("bitwarden(<cipher>/<field>) requires a reference, e.g. bitwarden(db/password)")
	}
	return nil
}

// addExprRefs declares every $-reference inside ex as an item
// dependency (addDep). The walker mirrors pass's (the internal/resolve
// and internal/plugins/pass copies are unexported — the wiring-seam
// rule keeps those packages untouched).
func addExprRefs(ex envspec.Expr, addDep func(string)) {
	switch ex.Kind {
	case envspec.ExprRef:
		addDep(ex.Text)
	case envspec.ExprConcat:
		for _, p := range ex.Parts {
			addExprRefs(p, addDep)
		}
	case envspec.ExprFallback:
		if ex.Ref != nil {
			addExprRefs(*ex.Ref, addDep)
		}
		if ex.Default != nil {
			addExprRefs(*ex.Default, addDep)
		}
	case envspec.ExprCall:
		for _, arg := range ex.Args {
			addExprRefs(arg, addDep)
		}
	case envspec.ExprObject:
		for _, entry := range ex.Entries {
			addExprRefs(entry.Value, addDep)
		}
	case envspec.ExprArray:
		for _, el := range ex.Elements {
			addExprRefs(el, addDep)
		}
	}
}

// Resolve produces the reference's secret: instance selection, backend
// selection, reference evaluation and the backend resolution.
func (r resolver) Resolve(s *resolve.Scope, ex envspec.Expr, depth int) (string, error) {
	act := r.reg.Activation()
	if act == nil {
		return "", errors.New("bitwarden: no activation (the load wiring must instantiate the plugin before resolving)")
	}
	id := ""
	var refExpr envspec.Expr
	for _, arg := range ex.Args {
		if arg.Kind == envspec.ExprObject {
			v, err := s.Eval(arg.Entries[0].Value, depth+1)
			if err != nil {
				return "", err
			}
			id = v
			continue
		}
		refExpr = arg
	}
	// validateCallShape ran in Process: exactly one positional argument.
	inst, err := instanceFor(act, id)
	if err != nil {
		return "", err
	}
	backend, err := backendOf(inst)
	if err != nil {
		return "", err
	}
	ref, err := s.Eval(refExpr, depth+1)
	if err != nil {
		return "", err
	}
	cipherRef, field, err := splitRef(ref)
	if err != nil {
		return "", err
	}
	var value string
	switch backend {
	case backendCLI:
		value, err = resolveCLI(inst, cipherRef, field)
	default: // backendREST — backendOf rejected anything else
		value, err = resolveREST(inst, cipherRef, field)
	}
	if err != nil {
		// Every backend error names the reference (decision 9); the
		// engine's item key adds the location.
		return "", fmt.Errorf("bitwarden: %q: %w", ref, err)
	}
	return value, nil
}

// instanceFor selects the plugin instance: by id (explicit) or by the
// deterministic current-environment default (the E10S2 lifecycle).
func instanceFor(act *plugin.Activation, id string) (*plugin.Instance, error) {
	if id != "" {
		return act.Instance(pluginName, id)
	}
	return act.DefaultInstance(pluginName)
}

// backendOf reads the backend= init argument (decision 4): the default
// is rest; an unknown value is a loud error naming the allowed ones.
func backendOf(inst *plugin.Instance) (string, error) {
	v, _ := inst.Get(backendArgKey)
	switch v {
	case "", backendREST:
		return backendREST, nil
	case backendCLI:
		return backendCLI, nil
	default:
		return "", fmt.Errorf("bitwarden: instance %q: unknown backend %q (allowed: %s, %s)", inst.ID, v, backendREST, backendCLI)
	}
}

// splitRef splits a reference into its <cipher> and <field> halves at
// the LAST "/" (a title may contain "/", a field may not): a missing
// field part or an empty component is a loud error naming the
// reference.
func splitRef(ref string) (cipher, field string, err error) {
	i := strings.LastIndex(ref, "/")
	if i < 0 {
		return "", "", fmt.Errorf("bitwarden: %q is missing the field part: the syntax is bitwarden(<cipher>/<field>) with field password, username or a custom field name", ref)
	}
	cipher, field = ref[:i], ref[i+1:]
	if cipher == "" || field == "" {
		return "", "", fmt.Errorf("bitwarden: %q has an empty component: the syntax is bitwarden(<cipher>/<field>)", ref)
	}
	return cipher, field, nil
}

// cipherBrief is the inference view of a cipher: its id and title.
type cipherBrief struct {
	id, name string
}

// findCipher maps a reference to a cipher id (decision 3): an exact id
// match wins; otherwise every title containing the reference as a
// case-sensitive substring is a candidate — a unique match resolves,
// zero or several are loud errors (never guess silently; the pass
// plugin's inference convention). Titles are not unique (duplicated or
// renamed items are routine), so an exact title is deliberately not
// special-cased: two ciphers titled "Gmail" are several candidates,
// never a silent first match.
func findCipher(scope, ref string, ciphers []cipherBrief) (string, error) {
	for _, c := range ciphers {
		if c.id == ref {
			return c.id, nil
		}
	}
	var matches []cipherBrief
	for _, c := range ciphers {
		if strings.Contains(c.name, ref) {
			matches = append(matches, c)
		}
	}
	switch len(matches) {
	case 1:
		return matches[0].id, nil
	case 0:
		return "", fmt.Errorf("no cipher in %s matches %q (cipher id or title)", scope, ref)
	default:
		names := make([]string, 0, len(matches))
		for _, c := range matches {
			names = append(names, c.name)
		}
		slices.Sort(names)
		return "", fmt.Errorf("%q matches multiple cipher titles in %s (%s); use the cipher id (titles may repeat)", ref, scope, strings.Join(names, ", "))
	}
}

// namedValue is one custom field (REST customFields / bw fields).
type namedValue struct {
	name, value string
}

// secretItem is the field view both backends normalize their cipher/
// item JSON into; nil login fields mean "the field is absent" (an
// empty string is a present, empty value).
type secretItem struct {
	username *string
	password *string
	custom   []namedValue
}

// field returns the named field's value: password/username read the
// login object, anything else matches a custom field name exactly.
// The second result is false when the field is absent.
func (it secretItem) field(name string) (string, bool) {
	switch name {
	case "password":
		if it.password != nil {
			return *it.password, true
		}
	case "username":
		if it.username != nil {
			return *it.username, true
		}
	}
	for _, cv := range it.custom {
		if cv.name == name {
			return cv.value, true
		}
	}
	return "", false
}

// fieldError is the loud error for an absent field on a resolved
// cipher (names the reference and the field, never any value).
func fieldError(ref, field string) error {
	return fmt.Errorf("cipher %q has no field %q (password, username or a custom field name)", ref, field)
}

// lp length-prefixes a cache-key component: the plugin cache is shared
// by every instance and component values may contain the separator
// (the pass plugin's showKey precedent — ':' alone cannot separate
// components without a wrong-secret collision).
func lp(s string) string {
	return fmt.Sprintf("%d:%s", len(s), s)
}

func tokenCacheKey(id string) string          { return "token:" + lp(id) }
func listCacheKey(id string) string           { return "list:" + lp(id) }
func cipherCacheKey(id, cipher string) string { return "cipher:" + lp(id) + ":" + lp(cipher) }

func bwListCacheKey(id string) string      { return "bwlist:" + lp(id) }
func bwGetCacheKey(id, item string) string { return "bwget:" + lp(id) + ":" + lp(item) }
