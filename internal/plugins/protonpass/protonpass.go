// Package protonpass implements the Proton Pass first-party plugin
// (WP E10S3): protonpass(pass://vault/item/field) references resolve
// from Proton Pass through the official pass-cli — read-only surface,
// stdlib only (T1), clean-room (ADR 0002: varlock's Proton Pass plugin
// is behavioral inspiration only — functional analysis §7.5).
//
// Auth is a personal access token (PAT), handed over as token=$ITEM
// and delivered to the CLI through its documented env mechanism
// (PROTON_PASS_PERSONAL_ACCESS_TOKEN on `pass-cli login`) — never
// argv (argv is world-visible in the process list). pass-cli's PAT
// model is session-based: the PAT env is consumed by `login`, which
// establishes a session; every other command reads that session. The
// plugin therefore runs one cached `pass-cli login` per instance per
// load, then one cached `pass-cli item view` per unique reference.
// Every invocation runs against a scoped session directory
// (PROTON_PASS_SESSION_DIR — the CLI's documented override): without
// it, `login` would collide with any pre-existing session (the CLI
// bails "Already authenticated" — including the plugin's own previous
// run) and the PAT session would persist in the user's default
// session store. The child environment is controlled: ambient PAT and
// session-directory variables are stripped, so the child sees exactly
// the selected auth. stdin stays closed on every invocation: a prompt
// fails loudly, never hangs.
//
// Reads are bounded (decision 6): one cached login per instance plus
// one cached item view per UNIQUE reference — duplicates are deduped
// by the scoped cache, never one spawn per value. pass-cli has no
// batch read form: `item view` takes one secret reference, while
// `run`/`inject` resolve references into a child command's environment
// or a template file (a different shape — they return no values). The
// per-unique-ref shape is the pass decision-7 / 1password Option B
// precedent.
//
// Registration is explicit through the contrib registry (no init()
// magic): [Register] adds the plugin identity ("proton-pass"), the
// @initProtonPass init decorator (token=, id=) and the protonpass
// resolver — not "pass": the unix-pass plugin owns the bare pass
// resolver (WP decision 1). The resolver reads the load's activation
// through the registry — the generic E10S3 activation seam ([(*plugin.Registry).SetActivation] /
// [(*plugin.Registry).Activation]): a protonpass() call without an
// activation fails loudly.
package protonpass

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
	// is protonpass (decision 2).
	pluginName = "proton-pass"

	// initDecoratorName is the @initProtonPass init decorator.
	initDecoratorName = "initProtonPass"

	// resolverName is the protonpass resolver
	// (protonpass(pass://vault/item/field)); the unix-pass plugin owns
	// the bare pass resolver (decision 1).
	resolverName = "protonpass"

	// tokenArgKey names the sensitive init argument.
	tokenArgKey = "token"

	// idArgKey names the instance on a resolver call
	// (protonpass(<ref>, id=<instance>)); the same word the E10S2
	// lifecycle uses for the init decorator's instance id.
	idArgKey = "id"

	// refScheme is the reference scheme (decision 3) — optional sugar:
	// the bare vault/item/field form is accepted and canonicalized.
	refScheme = "pass://"

	// patEnv is the documented PAT auth env var — the only carrier of
	// the token to the pass-cli subprocess, and only on the login
	// invocation (the only command that consumes it; never argv: argv
	// is world-visible in the process list).
	patEnv = "PROTON_PASS_PERSONAL_ACCESS_TOKEN"

	// sessionDirEnv is the CLI's documented session-directory override;
	// every invocation runs against the plugin's scoped session
	// directory (an ambient value would replace the selected auth).
	sessionDirEnv = "PROTON_PASS_SESSION_DIR"

	// sessionDirPattern names the scoped session directories (the
	// random suffix is appended by os.MkdirTemp).
	sessionDirPattern = "golock-protonpass-*"

	// passCLI is the external command this plugin execs.
	passCLI = "pass-cli"

	// pluginVersion is informational (E10S1: no version enforcement).
	pluginVersion = "1.0.0"

	// forEnvPrefix marks the lifecycle's environment-gated argument
	// form (the gated flag value is "true", never a plugin value).
	forEnvPrefix = "forEnv("

	// redactedToken stands in for a PAT occurrence inside clipped
	// pass-cli diagnostics: the token travels via env and must never
	// surface in an error even if the CLI's own stderr echoed it.
	redactedToken = "[redacted]"
)

// snapshotTTL is the plugin cache TTL for every cached value: one load
// resolves one snapshot of the backend, so the values live for the
// process (the pass plugin's listing/show TTL precedent).
const snapshotTTL = "forever"

// ppExecTimeout caps one pass-cli invocation (the engine execResolver
// precedent: resolve.DefaultExecTimeout); without WaitDelay a
// pipe-holding grandchild can still extend the wait (the engine
// carries the same residual). An unexported var so tests can shrink
// it.
var ppExecTimeout = resolve.DefaultExecTimeout

// Register registers the proton-pass plugin (identity, @initProtonPass
// init decorator, protonpass resolver) into reg. The resolver reads the
// load's activation through reg — the load wiring records it via
// (*plugin.Registry).SetActivation after instantiation. On error the
// registration may be partial (the steps run in order); a fresh
// registry with this plugin's first-party contribs cannot fail after
// the first step — the error paths are misuse.
func Register(reg *plugin.Registry) error {
	if reg == nil {
		return errors.New("protonpass: nil registry")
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

// validateInitDecorator is the @initProtonPass argument policy: the
// allowed arguments are token= (the personal access token — sensitive:
// a $ITEM reference, never an inline literal or forEnv(...); required —
// the plugin has a single auth path) and id= (the E10S2 lifecycle's
// instance id). Anything else is an error; a malformed argument is left
// to the generic init-argument parser (the bitwarden/1password
// precedent).
func validateInitDecorator(d *envspec.Decorator) error {
	var hasToken bool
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
		case tokenArgKey:
			if strings.HasPrefix(value, forEnvPrefix) {
				return fmt.Errorf("@%s: argument %s=forEnv(...) is not supported: the gated value is %q, never a personal access token; pass %s=$ITEM",
					initDecoratorName, tokenArgKey, "true", tokenArgKey)
			}
			if !strings.HasPrefix(value, "$") {
				return fmt.Errorf("@%s: argument %s is sensitive; pass a $ITEM reference, not an inline literal", initDecoratorName, tokenArgKey)
			}
			hasToken = true
		case idArgKey:
		default:
			return fmt.Errorf("@%s: unknown argument %q (allowed: %s, %s)",
				initDecoratorName, key, tokenArgKey, idArgKey)
		}
	}
	if malformed {
		return nil
	}
	if !hasToken {
		return fmt.Errorf("@%s: the personal access token %s=$ITEM is required (create it with `pass-cli pat create`; the schema holds the reference, never the literal)", initDecoratorName, tokenArgKey)
	}
	return nil
}

// resolver is the protonpass resolver contribution:
// protonpass(pass://vault/item/field[, id=<instance>]).
type resolver struct {
	reg *plugin.Registry
}

// Process statically validates the call shape (no value access):
// exactly one positional reference argument plus at most one named id=
// argument; a literal reference is checked for the three-component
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
			if _, err := parseRef(arg.Text); err != nil {
				return err
			}
		}
		addExprRefs(arg, addDep)
	}
	return nil
}

// validateCallShape enforces the protonpass(…) call grammar.
func validateCallShape(ex envspec.Expr) error {
	var positional, ids int
	for _, arg := range ex.Args {
		if arg.Kind == envspec.ExprObject {
			// Named arguments are single-entry objects (the parser's
			// representation); a positional single-entry object is
			// indistinguishable from one — the E1S6 parser limitation.
			if len(arg.Entries) != 1 || arg.Entries[0].Key != idArgKey {
				return fmt.Errorf("protonpass: only the named argument %s= is allowed", idArgKey)
			}
			ids++
			if ids > 1 {
				return fmt.Errorf("protonpass: duplicate %s= argument", idArgKey)
			}
			continue
		}
		positional++
		if positional > 1 {
			return errors.New("protonpass: takes exactly one reference argument")
		}
	}
	if positional == 0 {
		return errors.New("protonpass(pass://vault/item/field) requires a reference, e.g. protonpass(pass://vault/db/password)")
	}
	return nil
}

// addExprRefs declares every $-reference inside ex as an item
// dependency (addDep). The walker mirrors pass's and 1password's (the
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

// Resolve produces the reference's secret: instance selection, PAT
// handoff, reference evaluation, the cached session-scoped login and
// the cached read.
func (r resolver) Resolve(s *resolve.Scope, ex envspec.Expr, depth int) (string, error) {
	act := r.reg.Activation()
	if act == nil {
		return "", errors.New("protonpass: no activation (the load wiring must instantiate the plugin before resolving)")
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
	token, err := personalAccessToken(inst)
	if err != nil {
		return "", err
	}
	ref, err := s.Eval(refExpr, depth+1)
	if err != nil {
		return "", err
	}
	ref, err = parseRef(ref)
	if err != nil {
		return "", err
	}
	// Every step past the reference names the reference (decision 6);
	// the engine's item key adds the location.
	sessDir, err := cachedSessionDir(inst)
	if err != nil {
		return "", fmt.Errorf("protonpass: %q: %w", ref, err)
	}
	if _, err := cachedLogin(inst, sessDir, token); err != nil {
		return "", fmt.Errorf("protonpass: %q: %w", ref, err)
	}
	value, err := cachedRead(inst, sessDir, ref)
	if err != nil {
		return "", fmt.Errorf("protonpass: %q: %w", ref, err)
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

// personalAccessToken reads the instance's PAT (decision 4): the
// token= $ITEM reference resolved at instantiation — the schema holds
// the reference, the instance receives the value. An empty value at
// resolve time is a loud error (the declaration validator catches the
// missing argument, this catches the empty resolution).
func personalAccessToken(inst *plugin.Instance) (string, error) {
	tok, _ := inst.Get(tokenArgKey)
	if tok == "" {
		return "", fmt.Errorf("protonpass: instance %q: the personal access token %s=$ITEM resolved to an empty value", inst.ID, tokenArgKey)
	}
	return tok, nil
}

// parseRef validates a reference (decision 3) and returns its
// canonical pass:// form: the optional scheme plus exactly three
// non-empty components (vault/item/field — pass-cli's own
// secret-reference syntax). The bare vault/item/field form is accepted
// sugar (the scheme is prefixed); a wrong component count, an empty
// part or a trailing slash (an empty field) is a loud error naming the
// reference.
func parseRef(ref string) (string, error) {
	rest, hasScheme := strings.CutPrefix(ref, refScheme)
	if !hasScheme {
		rest = ref
	}
	parts := strings.Split(rest, "/")
	syntax := "syntax protonpass(pass://vault/item/field); the pass:// scheme is optional"
	switch {
	case len(parts) < 3:
		return "", fmt.Errorf("protonpass: %q: missing components (%s)", ref, syntax)
	case len(parts) > 3:
		return "", fmt.Errorf("protonpass: %q: too many components (%s)", ref, syntax)
	}
	if slices.Contains(parts, "") {
		return "", fmt.Errorf("protonpass: %q: empty component (vault, item and field must all be non-empty)", ref)
	}
	if hasScheme {
		return ref, nil
	}
	return refScheme + ref, nil
}

// cachedSessionDir returns the instance's scoped session directory:
// one per instance per load (the cache dedupes the creation). The
// directory isolates the PAT session from the user's default session
// store — `pass-cli login` bails against any pre-existing session, and
// the PAT session must not persist beyond the load's use of it.
func cachedSessionDir(inst *plugin.Instance) (string, error) {
	return inst.Cache().GetOrSet(sessionCacheKey(inst.ID), snapshotTTL, func() (string, error) {
		dir, err := os.MkdirTemp("", sessionDirPattern)
		if err != nil {
			return "", fmt.Errorf("the scoped session directory could not be created: %w", err)
		}
		return dir, nil
	})
}

// cachedLogin establishes the instance's PAT session: one cached
// `pass-cli login` per instance per load (the PAT env is consumed by
// login alone; the reads reuse the session). Errors are not cached (the
// cache contract) — the next reference retries.
func cachedLogin(inst *plugin.Instance, sessDir, token string) (string, error) {
	return inst.Cache().GetOrSet(loginCacheKey(inst.ID), snapshotTTL, func() (string, error) {
		_, err := runPassCLI(sessDir, token, "login")
		return "", err
	})
}

// cachedRead returns one reference's secret: one cached `pass-cli item
// view` per (instance, reference) per resolve pass (decision 6 —
// bounded bulk: N unique references = N reads + the one login,
// duplicates deduped by the scoped cache). item view prints the field
// value with a single trailing newline (the CLI's println! shape);
// exactly one trailing newline is trimmed, so a secret's own trailing
// newline survives byte-exact.
func cachedRead(inst *plugin.Instance, sessDir, ref string) (string, error) {
	return inst.Cache().GetOrSet(readCacheKey(inst.ID, ref), snapshotTTL, func() (string, error) {
		out, err := runPassCLI(sessDir, "", "item", "view", ref)
		if err != nil {
			return "", err
		}
		return strings.TrimSuffix(out, "\n"), nil
	})
}

func sessionCacheKey(id string) string { return "session:" + lp(id) }

func loginCacheKey(id string) string { return "login:" + lp(id) }

func readCacheKey(id, ref string) string { return "read:" + lp(id) + ":" + lp(ref) }

// lp length-prefixes a cache-key component: the plugin cache is shared
// by every instance and component values may contain the separator
// (the bitwarden cache-key precedent — ':' alone cannot separate
// components without a wrong-secret collision).
func lp(s string) string {
	return fmt.Sprintf("%d:%s", len(s), s)
}

// runPassCLI execs the pass-cli CLI: exec.LookPath at call time (a
// missing pass-cli is a loud located error — decision 4: at RESOLVE
// time, not load), every argument a single argv entry (never
// shell-interpolated; the reference is one argv entry). The child
// environment is built by passEnv — the scoped session directory on
// every invocation, the PAT on the login invocation only, never argv.
// stdin stays closed (Output with nil Stdin reads /dev/null): a prompt
// fails loudly instead of hanging the load. The invocation's process
// is killed at ppExecTimeout. The failing command's stderr is redacted
// of any PAT occurrence and clipped into the error (the CLI
// diagnostics; a failing read produces no secret).
func runPassCLI(sessDir, token string, args ...string) (string, error) {
	bin, err := exec.LookPath(passCLI)
	if err != nil {
		return "", fmt.Errorf("the %q CLI was not found on PATH (install the Proton Pass CLI or adjust PATH): %w", passCLI, err)
	}
	ctx := context.Background()
	if ppExecTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, ppExecTimeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = passEnv(sessDir, token)
	out, err := cmd.Output()
	if err != nil {
		desc := passCLI + " " + strings.Join(args, " ")
		if ctx.Err() != nil {
			// The timeout fired (the process was killed); the
			// ExitError branch below would report a misleading
			// "exit -1".
			return "", fmt.Errorf("%q timed out after %s: %w", desc, ppExecTimeout, ctx.Err())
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

// passEnv builds the child environment: the process environment with
// every ambient Proton Pass auth variable removed (an ambient PAT or
// session directory would replace the selected auth), then the scoped
// session directory set on every invocation and the PAT set on the
// login invocation only — login is the only command that consumes it.
func passEnv(sessDir, token string) []string {
	env := make([]string, 0, len(os.Environ())+2)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, patEnv+"=") || strings.HasPrefix(kv, sessionDirEnv+"=") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, sessionDirEnv+"="+sessDir)
	if token != "" {
		env = append(env, patEnv+"="+token)
	}
	return env
}

// redactToken replaces every occurrence of the PAT inside pass-cli
// diagnostics: the token must never surface in an error even if the
// CLI's own stderr echoed its environment.
func redactToken(s, token string) string {
	if token == "" {
		return s
	}
	return strings.ReplaceAll(s, token, redactedToken)
}

// clipStderr shortens command stderr for error messages: at most ~200
// bytes, cut at a UTF-8 rune boundary, with a trailing ellipsis when
// truncated (the internal/resolve exec precedent — that copy and the
// pass/bitwarden/1password copies are unexported).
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
