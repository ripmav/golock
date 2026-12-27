// Package dashlane implements the Dashlane first-party plugin
// (WP E10S3): dl(dl://<identifier>[/<field>]) references resolve from a
// Dashlane vault through the official Dashlane CLI (dcli) — read-only
// surface (read only), stdlib only (T1), clean-room (ADR 0002: varlock's
// Dashlane plugin is behavioral inspiration only — functional analysis
// §7.5).
//
// The reference is dcli's own secret-reference URI (the shape verified
// against Dashlane's official docs and CLI sources — see
// docs/plugins/dashlane.md): the identifier is the secret's ID (UUID) or
// its title, the field is OPTIONAL — without it dcli resolves the whole
// secret as JSON — and an optional ?transformer query (?otp,
// ?json=<path>, …) rides through unvalidated: the CLI owns the
// transformer grammar.
//
// Auth: the service device key for CI — device_key=$ITEM (the whole
// dls_… credential blob `dcli devices register` prints; it carries the
// device identity, so the verified surface has no separate device-id
// input) — delivered through the CLI's documented
// DASHLANE_SERVICE_DEVICE_KEYS env mechanism, never argv (argv is
// world-visible in the process list). The interactive path (no
// device_key=) uses the CLI's own local credential store (a prior
// `dcli sync` login). stdin stays closed on every invocation: a prompt
// fails loudly, never hangs. dcli reads the env credentials at every
// startup — there is no session-establishing command and no session
// directory: one cached `dcli read` per unique reference, the device key
// riding the env on every invocation.
//
// Registration is explicit through the contrib registry (no init()
// magic): [Register] adds the plugin identity ("dashlane"), the
// @initDashlane init decorator (device_key=, id=) and the dl resolver.
// The resolver reads the load's activation through the registry — the
// generic E10S3 activation seam ([(*plugin.Registry).SetActivation] /
// [(*plugin.Registry).Activation]): a dl() call without an activation
// fails loudly.
package dashlane

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/plugin"
	"github.com/ripmav/golock/internal/resolve"
)

const (
	// pluginName is the plugin's registry name; the package identifier
	// is dashlane (decision 2).
	pluginName = "dashlane"

	// initDecoratorName is the @initDashlane init decorator.
	initDecoratorName = "initDashlane"

	// resolverName is the dl resolver (dl(dl://<identifier>[/<field>])).
	resolverName = "dl"

	// deviceKeyArgKey names the sensitive init argument: the service
	// device key (the whole dls_… credential blob). The WP's prose name
	// device-key= is not implementable — the E10S2 init-argument
	// grammar ([a-zA-Z][a-zA-Z0-9_]*) excludes hyphens (the bitwarden
	// client_id precedent); the validator points the hyphenated form at
	// this name.
	deviceKeyArgKey = "device_key"

	// idArgKey names the instance on a resolver call
	// (dl(<ref>, id=<instance>)); the same word the E10S2 lifecycle
	// uses for the init decorator's instance id.
	idArgKey = "id"

	// refScheme is the reference scheme — required (dcli's parsePath
	// rejects a reference without the dl:// prefix).
	refScheme = "dl://"

	// deviceKeysEnv is the CLI's documented service-device-key env var —
	// the only carrier of the device key to the dcli subprocess, set on
	// every invocation (the CLI reads it at startup; never argv: argv is
	// world-visible in the process list).
	deviceKeysEnv = "DASHLANE_SERVICE_DEVICE_KEYS"

	// dcliCLI is the external command this plugin execs.
	dcliCLI = "dcli"

	// pluginVersion is informational (E10S1: no version enforcement).
	pluginVersion = "1.0.0"

	// forEnvPrefix marks the lifecycle's environment-gated argument
	// form (the gated flag value is "true", never a plugin value).
	forEnvPrefix = "forEnv("

	// redactedDeviceKey stands in for a device-key occurrence inside
	// clipped CLI diagnostics: the device key travels via env and must
	// never surface in an error even if the CLI's own stderr echoed it.
	redactedDeviceKey = "[redacted]"

	// refSyntax describes the reference grammar in the parse errors
	// (dcli's documented secret-reference form).
	refSyntax = "dl(dl://<identifier>[/<field>][?<transformer>]): the identifier is the secret's ID (UUID) or title, the field is optional (the whole secret resolves as JSON), the ?transformer query is the CLI's"
)

// snapshotTTL is the plugin cache TTL for every cached value: one load
// resolves one snapshot of the backend, so the values live for the
// process (the pass plugin's show TTL precedent).
const snapshotTTL = "forever"

// dcliExecTimeout caps one dcli invocation (the engine execResolver
// precedent: resolve.DefaultExecTimeout); without WaitDelay a
// pipe-holding grandchild can still extend the wait (the engine carries
// the same residual). An unexported var so tests can shrink it.
var dcliExecTimeout = resolve.DefaultExecTimeout

// Register registers the dashlane plugin (identity, @initDashlane init
// decorator, dl resolver) into reg. The resolver reads the load's
// activation through reg — the load wiring records it via
// (*plugin.Registry).SetActivation after instantiation. On error the
// registration may be partial (the steps run in order); a fresh
// registry with this plugin's first-party contribs cannot fail after
// the first step — the error paths are misuse.
func Register(reg *plugin.Registry) error {
	if reg == nil {
		return errors.New("dashlane: nil registry")
	}
	if err := reg.Register(plugin.Plugin{Name: pluginName, Version: pluginVersion}); err != nil {
		return err
	}
	if err := reg.RegisterRootDecorator(pluginName, initDecoratorName, validateInitDecorator); err != nil {
		return err
	}
	if err := reg.RegisterResolver(pluginName, resolverName, resolver{reg: reg}); err != nil {
		return err
	}
	return nil
}

// validateInitDecorator is the @initDashlane argument policy: the
// allowed arguments are device_key= (the service device key — sensitive:
// a $ITEM reference, never an inline literal or forEnv(...); OPTIONAL —
// without it the instance runs the CLI's interactive local-credential
// path) and id= (the E10S2 lifecycle's instance id). Anything else is
// an error; a malformed argument is left to the generic init-argument
// parser (the proton-pass precedent).
func validateInitDecorator(d *envspec.Decorator) error {
	for part := range strings.SplitSeq(d.Raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue // tolerate an empty trailing slot ("a=1,") and no arguments
		}
		key, value, ok := strings.Cut(part, "=")
		if !ok {
			continue // the generic init-argument parser reports the malformed argument
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		switch key {
		case deviceKeyArgKey:
			if strings.HasPrefix(value, forEnvPrefix) {
				return fmt.Errorf("@%s: argument %s=forEnv(...) is not supported: the gated value is %q, never a service device key; pass %s=$ITEM",
					initDecoratorName, deviceKeyArgKey, "true", deviceKeyArgKey)
			}
			if !strings.HasPrefix(value, "$") {
				return fmt.Errorf("@%s: argument %s is sensitive; pass a $ITEM reference, not an inline literal", initDecoratorName, deviceKeyArgKey)
			}
		case "device-key":
			// The E10S2 init-argument grammar excludes '-'
			// (envspec.ValidateDecoratorName); the handout's "service
			// device key" wording invites the hyphenated form — point at
			// the workable name instead of a bare "unknown argument".
			return fmt.Errorf("@%s: argument %q: init argument names cannot contain hyphens; use %s=", initDecoratorName, key, deviceKeyArgKey)
		case idArgKey:
		default:
			return fmt.Errorf("@%s: unknown argument %q (allowed: %s, %s)",
				initDecoratorName, key, deviceKeyArgKey, idArgKey)
		}
	}
	return nil
}

// resolver is the dashlane resolver contribution:
// dl(dl://<identifier>[/<field>][, id=<instance>]).
type resolver struct {
	reg *plugin.Registry
}

// Process statically validates the call shape (no value access):
// exactly one positional reference argument plus at most one named id=
// argument; a literal reference is checked for the dl:// shape outright
// (an expansion resolves first, so its shape is checked at resolve
// time). References inside the arguments are declared as item
// dependencies — the engine's graph orders them before this call
// (collectRefs does not walk into call arguments; addDep is the
// contribution seam for exactly this).
func (r resolver) Process(_ string, ex envspec.Expr, addDep func(string)) error {
	if err := validateCallShape(ex); err != nil {
		return err
	}
	for _, arg := range ex.Args {
		if arg.Kind == envspec.ExprLiteral {
			if err := parseRef(arg.Text); err != nil {
				return err
			}
		}
		addExprRefs(arg, addDep)
	}
	return nil
}

// validateCallShape enforces the dl(…) call grammar.
func validateCallShape(ex envspec.Expr) error {
	var positional, ids int
	for _, arg := range ex.Args {
		if arg.Kind == envspec.ExprObject {
			// Named arguments are single-entry objects (the parser's
			// representation); a positional single-entry object is
			// indistinguishable from one — the E1S6 parser limitation.
			if len(arg.Entries) != 1 || arg.Entries[0].Key != idArgKey {
				return fmt.Errorf("dl: only the named argument %s= is allowed", idArgKey)
			}
			ids++
			if ids > 1 {
				return fmt.Errorf("dl: duplicate %s= argument", idArgKey)
			}
			continue
		}
		positional++
		if positional > 1 {
			return errors.New("dl: takes exactly one reference argument")
		}
	}
	if positional == 0 {
		return errors.New("dl(dl://<identifier>[/<field>]) requires a reference, e.g. dl(dl://918E3113-CA48-4642-8FAF-CE832BDED6BE/password)")
	}
	return nil
}

// addExprRefs declares every $-reference inside ex as an item
// dependency (addDep). The walker mirrors pass's and proton-pass's (the
// internal/resolve and plugin copies are unexported — the
// wiring-seam rule keeps those packages untouched).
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

// Resolve produces the reference's secret: instance selection, device
// key handoff, reference evaluation and the cached read.
func (r resolver) Resolve(s *resolve.Scope, ex envspec.Expr, depth int) (string, error) {
	act := r.reg.Activation()
	if act == nil {
		return "", errors.New("dashlane: no activation (the load wiring must instantiate the plugin before resolving)")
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
	deviceKey, err := deviceKeyOf(inst)
	if err != nil {
		return "", err
	}
	ref, err := s.Eval(refExpr, depth+1)
	if err != nil {
		return "", err
	}
	if err := parseRef(ref); err != nil {
		return "", err
	}
	value, err := cachedRead(inst, deviceKey, ref)
	if err != nil {
		// Every step past the reference names the reference (decision
		// 7); the engine's item key adds the location.
		return "", fmt.Errorf("dashlane: %q: %w", ref, err)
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

// deviceKeyOf reads the instance's service device key (decision 5): the
// device_key= $ITEM reference resolved at instantiation — the schema
// holds the reference, the instance receives the value. Without the
// argument the instance runs the CLI's interactive local-credential
// path; a configured-but-empty key is a loud error (an empty env value
// would silently drop back to the interactive path).
func deviceKeyOf(inst *plugin.Instance) (string, error) {
	key, ok := inst.Get(deviceKeyArgKey)
	if !ok {
		return "", nil
	}
	if key == "" {
		return "", fmt.Errorf("dashlane: instance %q: the service device key %s=$ITEM resolved to an empty value", inst.ID, deviceKeyArgKey)
	}
	return key, nil
}

// parseRef validates a reference (decision 3) against dcli's documented
// secret-reference grammar: the dl:// scheme (required — the CLI's
// parsePath rejects anything else) plus one or two non-empty
// slash-separated components: the secret identifier (its ID or title)
// and the OPTIONAL field (without it dcli resolves the whole secret as
// JSON — the verified shape relaxes the house field-required precedent;
// the flag is in the WP report). The optional ?transformer query is not
// validated here: the CLI owns the transformer grammar and its rejection
// surfaces as a located error naming the reference. A missing scheme, a
// wrong component count or an empty component is a loud error naming
// the reference.
func parseRef(ref string) error {
	rest, hasScheme := strings.CutPrefix(ref, refScheme)
	if !hasScheme {
		return fmt.Errorf("dashlane: %q: missing the dl:// scheme (%s)", ref, refSyntax)
	}
	path, _, _ := strings.Cut(rest, "?")
	chunks := strings.Split(path, "/")
	switch {
	case len(chunks) > 2:
		return fmt.Errorf("dashlane: %q: too many components (%s)", ref, refSyntax)
	case slices.Contains(chunks, ""):
		return fmt.Errorf("dashlane: %q: empty component (%s)", ref, refSyntax)
	}
	return nil
}

// cachedRead returns one reference's secret: one cached invocation per
// (instance, reference) per resolve pass (decision 6 — bounded bulk: N
// unique references = N invocations, duplicates deduped by the scoped
// cache; dcli has no batch value form — `read` takes one path, while
// `exec`/`inject` resolve references into a child command's environment
// or a template and return no values). The device key rides the child
// env on every invocation (the CLI reads it at startup): no
// re-prompting, no session state. `dcli read` prints the value with a
// single trailing newline (the CLI's winston console-transport shape);
// exactly one trailing newline is trimmed, so a secret's own trailing
// newline survives byte-exact.
func cachedRead(inst *plugin.Instance, deviceKey, ref string) (string, error) {
	return inst.Cache().GetOrSet(readCacheKey(inst.ID, ref), snapshotTTL, func() (string, error) {
		out, err := runDcli(deviceKey, "read", ref)
		if err != nil {
			return "", err
		}
		return strings.TrimSuffix(out, "\n"), nil
	})
}

func readCacheKey(id, ref string) string {
	return "read:" + lp(id) + ":" + lp(ref)
}

// lp length-prefixes a cache-key component: the plugin cache is shared
// by every instance and component values may contain the separator
// (the bitwarden cache-key precedent — ':' alone cannot separate
// components without a wrong-secret collision).
func lp(s string) string {
	return fmt.Sprintf("%d:%s", len(s), s)
}

// runDcli execs the dcli CLI: exec.LookPath at call time (a missing dcli
// is a loud located error at resolve time — decision 4: at RESOLVE time,
// not load), every argument a single argv entry (never shell-interpolated;
// the reference is one argv entry). The child environment is built by
// dcliEnv — the service device key via the CLI's documented env mechanism,
// never argv. stdin stays closed (Output with nil Stdin reads /dev/null):
// a prompt fails loudly instead of hanging the load. The invocation's
// process is killed at dcliExecTimeout. The failing command's stderr is
// redacted of any device-key occurrence and clipped into the error (the
// CLI diagnostics; a failing read produces no secret).
func runDcli(deviceKey string, args ...string) (string, error) {
	bin, err := exec.LookPath(dcliCLI)
	if err != nil {
		return "", fmt.Errorf("the %q CLI was not found on PATH (install the Dashlane CLI or adjust PATH): %w", dcliCLI, err)
	}
	ctx := context.Background()
	if dcliExecTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, dcliExecTimeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = dcliEnv(deviceKey)
	out, err := cmd.Output()
	if err != nil {
		desc := dcliCLI + " " + strings.Join(args, " ")
		if ctx.Err() != nil {
			// The timeout fired (the process was killed); the
			// ExitError branch below would report a misleading
			// "exit -1".
			return "", fmt.Errorf("%q timed out after %s: %w", desc, dcliExecTimeout, ctx.Err())
		}
		if ee, ok := errors.AsType[*exec.ExitError](err); ok {
			// Redact before clip: the clip boundary can split the device key, and a
			// split key escapes the full-key replace.
			return "", fmt.Errorf("%q failed (exit %d): %s", desc, ee.ExitCode(), clipStderr([]byte(redactDeviceKey(string(ee.Stderr), deviceKey))))
		}
		return "", fmt.Errorf("%q failed: %w", desc, err)
	}
	return string(out), nil
}

// dcliEnv builds the child environment: the process environment with
// every ambient DASHLANE_SERVICE_DEVICE_KEYS occurrence removed (an
// ambient device key would replace the selected auth), then the
// instance's service device key set when configured — the CLI reads the
// env at every startup, so the key rides every invocation. Without a
// configured key the child sees no service device key: the CLI runs its
// interactive local-credential path (stdin closed: a prompt fails
// loudly, never hangs).
func dcliEnv(deviceKey string) []string {
	env := make([]string, 0, len(os.Environ())+1)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, deviceKeysEnv+"=") {
			continue
		}
		env = append(env, kv)
	}
	if deviceKey != "" {
		env = append(env, deviceKeysEnv+"="+deviceKey)
	}
	return env
}

// redactDeviceKey replaces every occurrence of the service device key
// inside dcli diagnostics: the key must never surface in an error even
// if the CLI's own stderr echoed its environment.
func redactDeviceKey(s, deviceKey string) string {
	if deviceKey == "" {
		return s
	}
	return strings.ReplaceAll(s, deviceKey, redactedDeviceKey)
}

// clipStderr shortens command stderr for error messages: at most ~200
// bytes, cut at a UTF-8 rune boundary, with a trailing ellipsis when
// truncated (the internal/resolve exec precedent — that copy and the
// pass/bitwarden/1password/proton-pass/keepass copies are unexported).
func clipStderr(stderr []byte) string {
	const maxLen = 200
	if len(stderr) == 0 {
		return ""
	}
	s := string(stderr)
	if len(s) <= maxLen {
		return s
	}
	cut := maxLen
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}
