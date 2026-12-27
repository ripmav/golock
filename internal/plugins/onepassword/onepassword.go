// Package onepassword implements the 1Password first-party plugin
// (WP E10S3): op(op://vault/item/field) references resolve from
// 1Password through the op CLI — read-only surface, stdlib only (T1),
// clean-room (ADR 0002: varlock's 1Password plugin is behavioral
// inspiration only — functional analysis §7.5).
//
// Two auth paths, selected by the auth= init argument (decision 4):
// app (the default — the desktop app's biometric unlock, inherently
// interactive) and service-account (the CI story — the
// OP_SERVICE_ACCOUNT_TOKEN value handed over as a token=$ITEM
// reference and passed to the op subprocess through that env var,
// never argv). The child environment is controlled: ambient
// OP_SERVICE_ACCOUNT_TOKEN, OP_CONNECT_HOST and OP_CONNECT_TOKEN are
// stripped (op documents the Connect vars taking precedence over the
// service token — an ambient override would silently replace the
// selected path), and the service-account token is set from the
// instance configuration. stdin stays closed on every invocation: a
// prompt fails loudly, never hangs.
//
// Bulk reads are bounded (decision 5, Option B): one cached op read
// per UNIQUE reference — duplicates are deduped by the scoped cache,
// never one spawn per value. op's batch forms do not map to per-item
// value resolution: op inject rewrites template text (its own
// --strict flag exists because a secret value can change the output
// structure), cannot carry references evaluated at resolve time, and
// fails every item sharing the template at once (mislocated errors);
// op run injects env into a child command and returns no values. The
// per-unique-ref shape is the pass decision-7 precedent.
//
// Registration is explicit through the contrib registry (no init()
// magic): [Register] adds the plugin identity ("1password"), the
// @init1password init decorator (auth=, token=, id=) and the op
// resolver. The resolver reads the load's activation through the
// registry — the generic E10S3 activation seam ([(*plugin.Registry).SetActivation] /
// [(*plugin.Registry).Activation]): an op() call without an
// activation fails loudly.
package onepassword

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
	// is onepassword (a valid Go identifier — decision 2).
	pluginName = "1password"

	// initDecoratorName is the @init1password init decorator.
	initDecoratorName = "init1password"

	// resolverName is the op resolver (op(op://vault/item/field)).
	resolverName = "op"

	// init argument keys (decision 4).
	authArgKey  = "auth"
	tokenArgKey = "token"

	// idArgKey names the instance on a resolver call
	// (op(<ref>, id=<instance>)); the same word the E10S2
	// lifecycle uses for the init decorator's instance id.
	idArgKey = "id"

	// auth names (decision 4: default app).
	authApp            = "app"
	authServiceAccount = "service-account"

	// refScheme is the reference scheme (decision 3).
	refScheme = "op://"

	// tokenEnv is the documented service-account auth env var — the
	// only carrier of the token to the op subprocess (never argv:
	// argv is world-visible in the process list).
	tokenEnv = "OP_SERVICE_ACCOUNT_TOKEN"

	// connectHostEnv / connectTokenEnv are 1Password Connect's env
	// vars; op documents them taking precedence over the service
	// token, so both auth paths strip them — the selected path must
	// be the path op uses.
	connectHostEnv  = "OP_CONNECT_HOST"
	connectTokenEnv = "OP_CONNECT_TOKEN"

	// noNewlineFlag makes op read print the secret byte-exact (no
	// trailing newline to trim — a secret's own trailing newline
	// survives; verified against op's public command reference).
	noNewlineFlag = "--no-newline"

	// opCLI is the external command this plugin execs.
	opCLI = "op"

	// pluginVersion is informational (E10S1: no version enforcement).
	pluginVersion = "1.0.0"

	// forEnvPrefix marks the lifecycle's environment-gated argument
	// form (the gated flag value is "true", never a plugin value).
	forEnvPrefix = "forEnv("

	// redactedToken stands in for a service-token occurrence inside
	// clipped op diagnostics: the token travels via env and must never
	// surface in an error even if op's own stderr echoed it.
	redactedToken = "[redacted]"
)

// snapshotTTL is the plugin cache TTL for every cached value: one load
// resolves one snapshot of the backend, so the values live for the
// process (the pass plugin's listing/show TTL precedent).
const snapshotTTL = "forever"

// opExecTimeout caps one op CLI invocation (the engine execResolver
// precedent: resolve.DefaultExecTimeout); without WaitDelay a
// pipe-holding grandchild can still extend the wait (the engine
// carries the same residual). An unexported var so tests can shrink
// it.
var opExecTimeout = resolve.DefaultExecTimeout

// Register registers the 1password plugin (identity, @init1password
// init decorator, op resolver) into reg. The resolver reads the load's
// activation through reg — the load wiring records it via
// (*plugin.Registry).SetActivation after instantiation. On error the
// registration may be partial (the steps run in order); a fresh
// registry with this plugin's first-party contribs cannot fail after
// the first step — the error paths are misuse.
func Register(reg *plugin.Registry) error {
	if reg == nil {
		return errors.New("onepassword: nil registry")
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

// validateInitDecorator is the @init1password argument policy: the
// allowed arguments are auth= (app|service-account, the default app),
// token= (the service-account token — sensitive: a $ITEM reference,
// never an inline literal or forEnv(...)) and id= (the E10S2 lifecycle's
// instance id). Anything else is an error; a malformed argument is left to the
// generic init-argument parser (the bitwarden plugin's split of
// responsibilities); the service-account path (or an indirect $ITEM
// auth= that declaration cannot resolve) requires the token — an
// indirect reference cannot be known at declaration time, so such a
// decorator must carry the token too; auth=forEnv(...) is rejected
// outright (auth is not a boolean flag — the gated value is the "true"
// flag, never an auth name, and on the explicit id= path a gated-off
// argument would silently fall back to app).
func validateInitDecorator(d *envspec.Decorator) error {
	var hasAuth, hasToken bool
	auth := ""
	authLiteral := false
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
		case authArgKey:
			if strings.HasPrefix(value, forEnvPrefix) {
				return fmt.Errorf("@%s: auth=forEnv(...) is not supported: auth is not a boolean flag (the gated value is %q, never an auth); pass auth=%s, auth=%s or a $ITEM reference resolving to one",
					initDecoratorName, "true", authApp, authServiceAccount)
			}
			hasAuth = true
			auth = value
			authLiteral = !strings.HasPrefix(value, "$")
		case tokenArgKey:
			if !strings.HasPrefix(value, "$") {
				return fmt.Errorf("@%s: argument %s is sensitive; pass a $ITEM reference, not an inline literal or forEnv(...)", initDecoratorName, tokenArgKey)
			}
			hasToken = true
		case idArgKey:
		default:
			return fmt.Errorf("@%s: unknown argument %q (allowed: %s, %s, %s)",
				initDecoratorName, key, authArgKey, tokenArgKey, idArgKey)
		}
	}
	if malformed {
		return nil
	}
	if authLiteral && auth != authApp && auth != authServiceAccount {
		return fmt.Errorf("@%s: unknown auth %q (allowed: %s, %s)", initDecoratorName, auth, authApp, authServiceAccount)
	}
	if hasAuth && (!authLiteral || auth == authServiceAccount) && !hasToken {
		return fmt.Errorf("@%s: the %s auth path requires the service-account token %s=$ITEM (missing; for the app path — the default — set auth=%s or drop auth=)",
			initDecoratorName, authServiceAccount, tokenArgKey, authApp)
	}
	return nil
}

// resolver is the op resolver contribution:
// op(op://vault/item/field[, id=<instance>]).
type resolver struct {
	reg *plugin.Registry
}

// Process statically validates the call shape (no value access):
// exactly one positional reference argument plus at most one named id=
// argument; a literal reference is checked for the op://vault/item/
// field shape outright (an expansion resolves first, so its shape is
// checked at resolve time). References inside the arguments are
// declared as item dependencies — the engine's graph orders them
// before this call (collectRefs does not walk into call arguments;
// addDep is the contribution seam for exactly this).
func (r resolver) Process(_ string, ex envspec.Expr, addDep func(string)) error {
	if err := validateCallShape(ex); err != nil {
		return err
	}
	for _, arg := range ex.Args {
		if arg.Kind == envspec.ExprLiteral {
			if err := validateRef(arg.Text); err != nil {
				return err
			}
		}
		addExprRefs(arg, addDep)
	}
	return nil
}

// validateCallShape enforces the op(…) call grammar.
func validateCallShape(ex envspec.Expr) error {
	var positional, ids int
	for _, arg := range ex.Args {
		if arg.Kind == envspec.ExprObject {
			// Named arguments are single-entry objects (the parser's
			// representation); a positional single-entry object is
			// indistinguishable from one — the E1S6 parser limitation.
			if len(arg.Entries) != 1 || arg.Entries[0].Key != idArgKey {
				return fmt.Errorf("op: only the named argument %s= is allowed", idArgKey)
			}
			ids++
			if ids > 1 {
				return fmt.Errorf("op: duplicate %s= argument", idArgKey)
			}
			continue
		}
		positional++
		if positional > 1 {
			return errors.New("op: takes exactly one reference argument")
		}
	}
	if positional == 0 {
		return errors.New("op(op://vault/item/field) requires a reference, e.g. op(op://vault/db/password)")
	}
	return nil
}

// addExprRefs declares every $-reference inside ex as an item
// dependency (addDep). The walker mirrors pass's and bitwarden's (the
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

// Resolve produces the reference's secret: instance selection, auth
// path selection, reference evaluation and the cached read.
func (r resolver) Resolve(s *resolve.Scope, ex envspec.Expr, depth int) (string, error) {
	act := r.reg.Activation()
	if act == nil {
		return "", errors.New("op: no activation (the load wiring must instantiate the plugin before resolving)")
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
	auth, err := authOf(inst)
	if err != nil {
		return "", err
	}
	token := ""
	if auth == authServiceAccount {
		token, err = serviceToken(inst)
		if err != nil {
			return "", err
		}
	}
	ref, err := s.Eval(refExpr, depth+1)
	if err != nil {
		return "", err
	}
	if err := validateRef(ref); err != nil {
		return "", err
	}
	value, err := cachedRead(inst, token, ref)
	if err != nil {
		// Every read error names the reference (decision 6); the
		// engine's item key adds the location.
		return "", fmt.Errorf("op: %q: %w", ref, err)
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

// authOf reads the auth= init argument (decision 4): the default is
// app; an unknown value is a loud error naming the allowed ones.
func authOf(inst *plugin.Instance) (string, error) {
	v, _ := inst.Get(authArgKey)
	switch v {
	case "", authApp:
		return authApp, nil
	case authServiceAccount:
		return authServiceAccount, nil
	default:
		return "", fmt.Errorf("op: instance %q: unknown auth %q (allowed: %s, %s)", inst.ID, v, authApp, authServiceAccount)
	}
}

// serviceToken reads the instance's service-account token (decision
// 4): the token= $ITEM reference resolved at instantiation — the
// schema holds the reference, the instance receives the value. An
// empty value at resolve time is a loud error (the declaration
// validator catches the missing argument, this catches the empty
// resolution).
func serviceToken(inst *plugin.Instance) (string, error) {
	tok, _ := inst.Get(tokenArgKey)
	if tok == "" {
		return "", fmt.Errorf("op: instance %q: the %s auth path requires the service-account token %s=$ITEM (the referenced item resolved to an empty value)", inst.ID, authServiceAccount, tokenArgKey)
	}
	return tok, nil
}

// validateRef parses an op reference (decision 3): the op:// scheme
// plus exactly three non-empty components (vault/item/field). A wrong
// scheme, missing components, empty parts or extra components (op's
// optional section form is out of scope — the WP pins the
// vault/item/field syntax) are loud errors naming the reference.
func validateRef(ref string) error {
	rest, ok := strings.CutPrefix(ref, refScheme)
	if !ok {
		return fmt.Errorf("op: %q: expected the %s scheme (syntax op(%svault/item/field))", ref, refScheme, refScheme)
	}
	parts := strings.Split(rest, "/")
	switch {
	case len(parts) < 3:
		return fmt.Errorf("op: %q: missing components (syntax op(%svault/item/field))", ref, refScheme)
	case len(parts) > 3:
		return fmt.Errorf("op: %q: too many components (syntax op(%svault/item/field); op's optional section component is not supported)", ref, refScheme)
	}
	if slices.Contains(parts, "") {
		return fmt.Errorf("op: %q: empty component (vault, item and field must all be non-empty)", ref)
	}
	return nil
}

// cachedRead returns one reference's secret: one cached op read per
// (instance, reference) per resolve pass (decision 5, Option B —
// bounded bulk: N unique references = N invocations, duplicates
// deduped by the scoped cache). op read --no-newline prints the secret
// byte-exact — the value is used as it comes (no trimming: a secret's
// own trailing newline survives).
func cachedRead(inst *plugin.Instance, token, ref string) (string, error) {
	return inst.Cache().GetOrSet(readCacheKey(inst.ID, ref), snapshotTTL, func() (string, error) {
		return runOp(token, "read", noNewlineFlag, ref)
	})
}

func readCacheKey(id, ref string) string { return "read:" + lp(id) + ":" + lp(ref) }

// lp length-prefixes a cache-key component: the plugin cache is shared
// by every instance and component values may contain the separator
// (the bitwarden cache-key precedent — ':' alone cannot separate
// components without a wrong-secret collision).
func lp(s string) string {
	return fmt.Sprintf("%d:%s", len(s), s)
}

// runOp execs the op CLI: exec.LookPath at call time (a missing op is
// a loud located error — decision 4: at RESOLVE time, not load), every
// argument a single argv entry (never shell-interpolated; the
// reference is one argv entry). The child environment is built by
// opEnv — the selected auth path only, the token via env never argv.
// stdin stays closed (Output with nil Stdin reads /dev/null): a prompt
// fails loudly instead of hanging the load. The invocation's process
// is killed at opExecTimeout. The failing command's stderr is redacted
// of any service-token occurrence and clipped into the error (op
// diagnostics; a failing read produces no secret).
func runOp(token string, args ...string) (string, error) {
	bin, err := exec.LookPath(opCLI)
	if err != nil {
		return "", fmt.Errorf("the %q CLI was not found on PATH (install the 1Password CLI or adjust PATH): %w", opCLI, err)
	}
	ctx := context.Background()
	if opExecTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opExecTimeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = opEnv(token)
	out, err := cmd.Output()
	if err != nil {
		desc := opCLI + " " + strings.Join(args, " ")
		if ctx.Err() != nil {
			// The timeout fired (the process was killed); the
			// ExitError branch below would report a misleading
			// "exit -1".
			return "", fmt.Errorf("%q timed out after %s: %w", desc, opExecTimeout, ctx.Err())
		}
		if ee, ok := errors.AsType[*exec.ExitError](err); ok {
			// Redact before clip: the clip boundary can split the token, and a
			// split token escapes the full-token replace.
			return "", fmt.Errorf("%q failed (exit %d): %s", desc, ee.ExitCode(), clipStderr([]byte(redactToken(string(ee.Stderr), token))))
		}
		return "", fmt.Errorf("%q failed: %w", desc, err)
	}
	return string(out), nil
}

// opEnv builds the child environment: the process environment with
// every ambient 1Password auth variable removed (an ambient service
// token would override the desktop-app path, and op documents
// OP_CONNECT_HOST/OP_CONNECT_TOKEN taking precedence over the service
// token), then the service-account token set when that path is
// selected (pre-existing occurrences removed — the child must see
// exactly the selected auth).
func opEnv(token string) []string {
	env := make([]string, 0, len(os.Environ())+1)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, tokenEnv+"=") ||
			strings.HasPrefix(kv, connectHostEnv+"=") ||
			strings.HasPrefix(kv, connectTokenEnv+"=") {
			continue
		}
		env = append(env, kv)
	}
	if token != "" {
		env = append(env, tokenEnv+"="+token)
	}
	return env
}

// redactToken replaces every occurrence of the service token inside
// op diagnostics: the token must never surface in an error even if op's
// own stderr echoed its environment.
func redactToken(s, token string) string {
	if token == "" {
		return s
	}
	return strings.ReplaceAll(s, token, redactedToken)
}

// clipStderr shortens command stderr for error messages: at most ~200
// bytes, cut at a UTF-8 rune boundary, with a trailing ellipsis when
// truncated (the internal/resolve exec precedent — that copy and the
// pass/bitwarden copies are unexported).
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
