// Package pass implements the pass first-party plugin (WP E10S3):
// pass(<entry>) references resolve from the unix pass password store
// (GPG-encrypted files, typically ~/.password-store) by executing the
// pass CLI — read-only surface (show/ls only), the entry as a single
// argv entry (never shell-interpolated), stdlib only (T1).
//
// Auto-inference is on by default (WP E10S3 decision 6): an exact
// entry match wins; otherwise the reference is matched against the
// store entries by substring — a unique match resolves, zero or
// several matches are loud errors (never guess silently). Bulk reads
// are bounded (decision 7): one cached `pass ls` per store feeds
// inference for many entries; one cached `pass show` per resolved
// entry — never one inference lookup per value.
//
// Registration is explicit through the contrib registry (decision 3,
// no init() magic): [Register] adds the plugin identity, the
// @initPass init decorator (the store= argument; id= segmentation is
// the E10S2 lifecycle's job) and the pass resolver. The resolver reads
// the load's activation through the registry — the generic E10S3
// activation seam ([(*plugin.Registry).SetActivation] /
// [(*plugin.Registry).Activation]): registered before any activation
// exists, the wiring records it after instantiation; a pass() call
// without an activation fails loudly.
//
// Clean-room (ADR 0002): varlock's pass plugin is behavioral
// inspiration only (functional analysis §7.5) — no varlock code.
package pass

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/plugin"
	"github.com/ripmav/golock/internal/resolve"
)

const (
	// pluginName is the plugin's registry name. Decision 1: the bare
	// pass resolver name belongs to this plugin (Proton Pass, a
	// separate plugin, uses protonpass).
	pluginName = "pass"

	// initDecoratorName is the @initPass init decorator.
	initDecoratorName = "initPass"

	// storeArgKey is the init decorator's only argument: the store
	// directory (optional — decision 5 resolution order).
	storeArgKey = "store"

	// idArgKey names the instance on a resolver call
	// (pass(<entry>, id=<instance>)); the same word the E10S2
	// lifecycle uses for the init decorator's instance id.
	idArgKey = "id"

	// passCLI is the external command this plugin execs (decision 8).
	passCLI = "pass"

	// storeDirEnv is the environment variable the pass CLI reads for
	// the store directory (decision 5).
	storeDirEnv = "PASSWORD_STORE_DIR"

	// pluginVersion is informational (E10S1: no version enforcement).
	pluginVersion = "1.0.0"
)

// Cache TTLs (cache.ParseTTL specs, decision 7): one load resolves one
// snapshot of the store, so the listing and the per-entry values live
// for the process.
const (
	listingTTL = "forever"
	showTTL    = "forever"
)

// passExecTimeout caps one pass CLI invocation (the engine execResolver
// precedent: resolve.DefaultExecTimeout): the deadline kills the
// stalled process; without WaitDelay a pipe-holding grandchild can
// still extend the wait (the engine carries the same residual). An
// unexported var so tests can shrink it; no new public config surface.
var passExecTimeout = resolve.DefaultExecTimeout

// Register registers the pass plugin (identity, @initPass init
// decorator, pass resolver) into reg. The resolver reads the load's
// activation through reg — the load wiring records it via
// (*plugin.Registry).SetActivation after instantiation. On error the
// registration may be partial (the steps run in order); a fresh
// registry with this plugin's first-party contribs cannot fail after
// the first step — the error paths are misuse.
func Register(reg *plugin.Registry) error {
	if reg == nil {
		return errors.New("pass: nil registry")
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

// validateInitDecorator is the @initPass argument policy: the allowed
// arguments are store= (the store directory — literal or $ITEM
// reference; the GPG keyring is the auth, so there is no secret input)
// and id= (the E10S2 lifecycle's instance id). Anything else is an
// error.
func validateInitDecorator(d *envspec.Decorator) error {
	for part := range strings.SplitSeq(d.Raw, ",") {
		key, _, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue // the generic init-argument parser reports the malformed argument
		}
		switch key {
		case storeArgKey, idArgKey:
		default:
			return fmt.Errorf("@%s: unknown argument %q (allowed: %s, %s)", initDecoratorName, key, storeArgKey, idArgKey)
		}
	}
	return nil
}

// resolver is the pass resolver contribution:
// pass(<entry>[, id=<instance>]).
type resolver struct {
	reg *plugin.Registry
}

// Process statically validates the call shape (no value access):
// exactly one positional entry argument plus at most one named id=
// argument. References inside the arguments are declared as item
// dependencies — the engine's graph orders them before this call
// (collectRefs does not walk into call arguments; addDep is the
// contribution seam for exactly this).
func (r resolver) Process(_ string, ex envspec.Expr, addDep func(string)) error {
	if err := validateCallShape(ex); err != nil {
		return err
	}
	for _, arg := range ex.Args {
		addExprRefs(arg, addDep)
	}
	return nil
}

// validateCallShape enforces the pass(…) call grammar.
func validateCallShape(ex envspec.Expr) error {
	var positional, ids int
	for _, arg := range ex.Args {
		if arg.Kind == envspec.ExprObject {
			// Named arguments are single-entry objects (the parser's
			// representation); a positional single-entry object is
			// indistinguishable from one — the E1S6 parser limitation.
			if len(arg.Entries) != 1 || arg.Entries[0].Key != idArgKey {
				return fmt.Errorf("pass: only the named argument %s= is allowed", idArgKey)
			}
			ids++
			if ids > 1 {
				return fmt.Errorf("pass: duplicate %s= argument", idArgKey)
			}
			continue
		}
		positional++
		if positional > 1 {
			return errors.New("pass: takes exactly one entry argument")
		}
	}
	if positional == 0 {
		return errors.New("pass(<entry>) requires an entry path, e.g. pass(work/email)")
	}
	return nil
}

// addExprRefs declares every $-reference inside ex as an item
// dependency (addDep).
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

// Resolve produces the entry's secret: instance selection, store
// directory resolution, entry evaluation, the cached listing (inference)
// and the cached show.
func (r resolver) Resolve(s *resolve.Scope, ex envspec.Expr, depth int) (string, error) {
	act := r.reg.Activation()
	if act == nil {
		return "", errors.New("pass: no activation (the load wiring must instantiate the plugin before resolving)")
	}
	id := ""
	var entryExpr envspec.Expr
	for _, arg := range ex.Args {
		if arg.Kind == envspec.ExprObject {
			v, err := s.Eval(arg.Entries[0].Value, depth+1)
			if err != nil {
				return "", err
			}
			id = v
			continue
		}
		entryExpr = arg
	}
	// validateCallShape ran in Process: exactly one positional argument.
	inst, err := instanceFor(act, id)
	if err != nil {
		return "", err
	}
	storeArg, _ := inst.Get(storeArgKey)
	store, err := storeDir(storeArg)
	if err != nil {
		return "", err
	}
	entry, err := s.Eval(entryExpr, depth+1)
	if err != nil {
		return "", err
	}
	if entry == "" {
		return "", errors.New("pass: the entry reference is empty")
	}
	entries, err := listing(inst, store)
	if err != nil {
		return "", err
	}
	resolved, err := infer(entry, store, entries)
	if err != nil {
		return "", err
	}
	return show(inst, store, resolved)
}

// instanceFor selects the plugin instance: by id (explicit) or by the
// deterministic current-environment default (the E10S2 lifecycle).
func instanceFor(act *plugin.Activation, id string) (*plugin.Instance, error) {
	if id != "" {
		return act.Instance(pluginName, id)
	}
	return act.DefaultInstance(pluginName)
}

// storeDir resolves the store directory (decision 5): the store= init
// argument, then PASSWORD_STORE_DIR, then ~/.password-store.
func storeDir(configured string) (string, error) {
	if configured != "" {
		return configured, nil
	}
	if v, ok := os.LookupEnv(storeDirEnv); ok && v != "" {
		return v, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("pass: no %s= argument, %s is not set and the home directory is unknown: %w", initDecoratorName, storeDirEnv, err)
	}
	return filepath.Join(home, ".password-store"), nil
}

// listing returns the store's entry paths from one cached `pass ls`
// invocation per store (decision 7: bounded bulk — one listing feeds
// inference for many entries).
func listing(inst *plugin.Instance, store string) ([]string, error) {
	raw, err := inst.Cache().GetOrSet("ls:"+store, listingTTL, func() (string, error) {
		return runPass(store, "ls")
	})
	if err != nil {
		return nil, fmt.Errorf("pass: listing the store %s failed: %w", store, err)
	}
	return parseEntries(raw), nil
}

// parseEntries splits `pass ls` output into entry paths.
func parseEntries(raw string) []string {
	var entries []string
	for line := range strings.SplitSeq(raw, "\n") {
		if e := strings.TrimSpace(line); e != "" {
			entries = append(entries, e)
		}
	}
	return entries
}

// infer maps a reference to a store entry (decision 6): an exact entry
// match wins; otherwise every entry containing the reference as a
// substring is a candidate — a unique match resolves, zero or several
// matches are loud errors (never guess silently). Matching is
// case-sensitive (pass paths are).
func infer(ref, store string, entries []string) (string, error) {
	if slices.Contains(entries, ref) {
		return ref, nil
	}
	var matches []string
	for _, e := range entries {
		if strings.Contains(e, ref) {
			matches = append(matches, e)
		}
	}
	switch len(matches) {
	case 1:
		return matches[0], nil
	case 0:
		return "", fmt.Errorf("pass: no entry in store %s matches %q", store, ref)
	default:
		slices.Sort(matches)
		return "", fmt.Errorf("pass: %q matches multiple entries in store %s (%s); use the full entry path", ref, store, strings.Join(matches, ", "))
	}
}

// show returns the entry's secret from one cached `pass show`
// invocation per (store, entry) (decision 7: one show per resolved
// entry).
func show(inst *plugin.Instance, store, entry string) (string, error) {
	return inst.Cache().GetOrSet(showKey(store, entry), showTTL, func() (string, error) {
		out, err := runPass(store, "show", entry)
		if err != nil {
			return "", err
		}
		return strings.TrimRight(out, "\r\n"), nil
	})
}

// showKey builds the show cache key with length-prefixed components:
// the plugin cache is shared by every instance, and ':' alone cannot
// separate the components (store "/s" + entry "a:b" would collide with
// store "/s:a" + entry "b" — wrong-secret delivery).
func showKey(store, entry string) string {
	return fmt.Sprintf("show:%d:%s:%d:%s", len(store), store, len(entry), entry)
}

// runPass execs the pass CLI (decision 8): exec.LookPath at call time
// (a missing pass is a loud located error), every argument a single
// argv entry (never shell-interpolated), PASSWORD_STORE_DIR set to the
// resolved store. stdin stays closed (Output with nil Stdin reads
// /dev/null): a locked store fails loudly instead of prompting. The
// invocation's process is killed at passExecTimeout: a timeout fails
// loudly naming the operation and the store. The failing command's
// stderr is clipped into the error (GPG diagnostics; a failing show
// produces no secret).
func runPass(store string, args ...string) (string, error) {
	bin, err := exec.LookPath(passCLI)
	if err != nil {
		return "", fmt.Errorf("pass: the %q CLI was not found on PATH (install pass or adjust PATH): %w", passCLI, err)
	}
	ctx := context.Background()
	if passExecTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, passExecTimeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = storeEnv(store)
	out, err := cmd.Output()
	if err != nil {
		desc := passCLI + " " + strings.Join(args, " ")
		if ctx.Err() != nil {
			// The timeout fired (the process was killed); the
			// ExitError branch below would report a misleading
			// "exit -1".
			return "", fmt.Errorf("pass: %q timed out after %s (store %s): %w", desc, passExecTimeout, store, ctx.Err())
		}
		if ee, ok := errors.AsType[*exec.ExitError](err); ok {
			return "", fmt.Errorf("pass: %q failed (store %s, exit %d): %s", desc, store, ee.ExitCode(), clipStderr(ee.Stderr))
		}
		return "", fmt.Errorf("pass: %q failed (store %s): %w", desc, store, err)
	}
	return string(out), nil
}

// storeEnv builds the command environment: the process environment
// with PASSWORD_STORE_DIR set to the resolved store (pre-existing
// occurrences removed — the child must see exactly one value).
func storeEnv(store string) []string {
	env := make([]string, 0, len(os.Environ())+1)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, storeDirEnv+"=") {
			continue
		}
		env = append(env, kv)
	}
	return append(env, storeDirEnv+"="+store)
}

// clipStderr shortens command stderr for error messages: at most ~200
// bytes, cut at a UTF-8 rune boundary, with a trailing ellipsis when
// truncated (the internal/resolve exec precedent — that copy is
// unexported).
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
