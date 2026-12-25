package load

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/platform"
)

// WP E2S3: currentEnv handling — `@currentEnv=$FLAG` detection (root
// decorators of the base files), early resolve BEFORE imports (§5.2
// step 2), `.env.<env>` + `.env.<env>.local` loading when an env is
// selected (§5.2 step 3), the `--env` fallback (LoadOptions.Env),
// two-pass propagation through imports (§5.2 step 5) and the
// `GOLOCK_ENV` auto-detect hook (§4.9/§5.4 — E12S3: the detection core
// lives in internal/platform, the full §4.9 matrix + priority chain).
//
// Clean-room per docs/adr/0002-clean-room-formate.md; the
// functional analysis (§5.2/§5.4/§4.9) is inspiration, docs/tasks/E2S3.md
// and docs/tasks/E12S3.md are binding.

const (
	// currentEnvDecorator is the (case-insensitive) decorator name that
	// selects the current environment: `@currentEnv=$FLAG`. The
	// deprecated `@envFlag` alias (§4.8 table) is NOT handled (out of
	// E2S3 scope).
	currentEnvDecorator = "currentenv"
	// golockEnvBuiltIn is the built-in env variable whose value
	// auto-detects the CI/deploy platform when referenced as the
	// currentEnv flag (§4.9/§5.4).
	golockEnvBuiltIn = "GOLOCK_ENV"
)

// currentEnvResolver carries the state of the two-pass currentEnv step
// of one directory load.
type currentEnvResolver struct {
	dir    string // directory data source
	cfg    *Config
	envOpt string // trimmed --env fallback from LoadOptions
	// hasDecorator reports whether a @currentEnv decorator was found in
	// the base files' root decorators (pass 1).
	hasDecorator bool
	flagKey      string // flag key of `@currentEnv=$FLAG`
	loadedEnv    string // env whose files were loaded last ("" = none)
}

func newCurrentEnvResolver(dir string, cfg *Config, opts LoadOptions) *currentEnvResolver {
	return &currentEnvResolver{
		dir:    dir,
		cfg:    cfg,
		envOpt: strings.TrimSpace(opts.Env),
	}
}

// applyCurrentEnvStep is the currentEnv step, PASS 1 (WP E2S3; §5.2
// steps 2–3): detect `@currentEnv=$FLAG` in the base files' root
// decorators, resolve the flag EARLY — before imports — and load
// `.env.<env>` + `.env.<env>.local` when an env is selected. Without a
// decorator the `--env` fallback applies; with a decorator
// `@currentEnv` OVERRIDES `--env` (§5.4). A flag that cannot be
// resolved yet is NOT an error here: imports may deliver the flag item
// (recheckAfterImports, §5.2 step 5).
func (st *currentEnvResolver) applyCurrentEnvStep() error {
	key, ok, err := st.findCurrentEnvFlag()
	if err != nil {
		return err
	}
	if ok {
		st.hasDecorator = true
		st.flagKey = key
	}
	if st.hasDecorator {
		if env, found := st.resolveFlagValue(); found {
			return st.loadEnvFiles(env)
		}
		// Unresolved: wait for the imports (pass 2).
		return nil
	}
	// --env fallback (WP E2S3 scope item 5).
	if st.envOpt != "" {
		return st.loadEnvFiles(st.envOpt)
	}
	return nil
}

// recheckAfterImports is the currentEnv step, PASS 2 (§5.2 step 5):
// after imports the flag is checked AGAIN (an import may deliver or set
// it); the `.env.<env>` files are loaded only when the resolved env
// CHANGED. A flag still unresolved everywhere (schema, base files,
// imports, process.env) is an error.
//
// If the env changed between passes, the new env's files are merged ON
// TOP of the previously loaded ones; keys that only existed in the old
// env's files are not removed (shortcut: unloading is a follow-up;
// varlock's precedence keeps the later merge dominant).
func (st *currentEnvResolver) recheckAfterImports() error {
	if !st.hasDecorator {
		return nil
	}
	env, found := st.resolveFlagValue()
	if !found {
		return fmt.Errorf("load: @currentEnv=$%s: flag item not defined (neither in the schema, an import nor process.env)", st.flagKey)
	}
	if env == st.loadedEnv {
		return nil
	}
	return st.loadEnvFiles(env)
}

// findCurrentEnvFlag scans the loaded files' root decorators in merge
// order (deterministic) for `@currentEnv=$FLAG`; the LAST decorator
// wins (later files have higher precedence).
//
// shortcut: detection accepts the decorator in ANY base file; the
// "nur in .env.schema" restriction (§4.7 decorator table) is not
// enforced — a warning is E2S6 (Fehlermodell) territory.
func (st *currentEnvResolver) findCurrentEnvFlag() (string, bool, error) {
	var (
		key string
		ok  bool
	)
	for _, f := range st.cfg.Files {
		for _, d := range st.cfg.RootDecorators[f] {
			if !strings.EqualFold(d.Name, currentEnvDecorator) {
				continue
			}
			k, err := parseCurrentEnvFlag(d)
			if err != nil {
				return "", false, fmt.Errorf("load: %s:%d: %w", f, d.Position.Line, err)
			}
			key, ok = k, true
		}
	}
	return key, ok, nil
}

// parseCurrentEnvFlag parses the simple `@currentEnv=$FLAG` form: the
// value must be a simple item reference (`$FLAG`; a bare `FLAG` is
// accepted too, consistent with the enabled= simple form); call and
// bare decorator forms are rejected.
func parseCurrentEnvFlag(d *envspec.Decorator) (string, error) {
	if d.Kind != envspec.DecoratorValue {
		return "", fmt.Errorf("@currentEnv: requires the value form @currentEnv=$FLAG")
	}
	v := strings.TrimSpace(unquote(strings.TrimSpace(d.Raw)))
	v = strings.TrimPrefix(v, "$")
	v = strings.TrimSpace(v)
	if !isKeyToken(v) {
		return "", fmt.Errorf("@currentEnv: %q: want a simple item reference ($FLAG)", strings.TrimSpace(d.Raw))
	}
	return v, nil
}

// resolveFlagValue resolves the current env from the flag, in
// precedence order (§5.3/§5.8):
//
//  1. process.env[FLAG] — process.env overrides are always highest;
//  2. the merged flag item (schema/base file or imported; §5.4 flag
//     propagation via imports);
//  3. the GOLOCK_ENV built-in auto-detect, but ONLY when the flag
//     references the built-in (§4.9/§5.4).
//
// An item/variable with an empty value does not count (empty/undefined
// → short-circuit, §5.5).
func (st *currentEnvResolver) resolveFlagValue() (string, bool) {
	if v := strings.TrimSpace(os.Getenv(st.flagKey)); v != "" {
		return v, true
	}
	if it := st.cfg.Get(st.flagKey); it != nil {
		if v := strings.TrimSpace(unquote(strings.TrimSpace(it.RawValue))); v != "" {
			return v, true
		}
	}
	if st.flagKey == golockEnvBuiltIn {
		// E12S3: the auto-detect core moved to internal/platform (the
		// full §4.9 chain: platform env → branch inference in CI → CI
		// fallback preview → local development; the explicit
		// process.env/item layers above stay the top precedence).
		if env := platform.Detect(os.LookupEnv).Env; env != "" {
			return env, true
		}
	}
	return "", false
}

// loadEnvFiles loads `.env.<env>` + `.env.<env>.local` from the
// directory (when present) and records the selection in the config;
// the files are merged in that order (env file < env local file, §5.3).
func (st *currentEnvResolver) loadEnvFiles(env string) error {
	if err := validateEnvName(env); err != nil {
		return err
	}
	for _, name := range []string{".env." + env, ".env." + env + ".local"} {
		p := filepath.Join(st.dir, name)
		if !fileExists(p) {
			continue
		}
		if err := loadFile(st.cfg, p); err != nil {
			return err
		}
	}
	st.loadedEnv = env
	st.cfg.CurrentEnv = env
	st.cfg.CurrentEnvFlag = st.flagKey
	return nil
}

// validateEnvName reports whether env is usable as a single filename
// segment in `.env.<env>` (no path separators, no dot segments).
func validateEnvName(env string) error {
	if env == "" || env == "." || env == ".." || strings.ContainsAny(env, `/\`) {
		return fmt.Errorf("load: invalid current env %q", env)
	}
	return nil
}
