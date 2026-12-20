package load

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ripmav/golock/internal/envspec"
)

// WP E2S3: currentEnv handling — `@currentEnv=$FLAG` detection (root
// decorators of the base files), early resolve BEFORE imports (§5.2
// step 2), `.env.<env>` + `.env.<env>.local` loading when an env is
// selected (§5.2 step 3), the `--env` fallback (LoadOptions.Env),
// two-pass propagation through imports (§5.2 step 5) and the
// `VARLOCK_ENV` auto-detect core (§4.9/§5.4).
//
// Clean-room per docs/adr/0002-clean-room-formate.md; the
// funktionsanalyse (§5.2/§5.4/§4.9) is inspiration, docs/tasks/E2S3.md
// is binding.

const (
	// currentEnvDecorator is the (case-insensitive) decorator name that
	// selects the current environment: `@currentEnv=$FLAG`. The
	// deprecated `@envFlag` alias (§4.8 table) is NOT handled (out of
	// E2S3 scope).
	currentEnvDecorator = "currentenv"
	// varlockEnvBuiltIn is the built-in env variable whose value
	// auto-detects the CI/deploy platform when referenced as the
	// currentEnv flag (§4.9/§5.4).
	varlockEnvBuiltIn = "VARLOCK_ENV"
)

// currentEnvResolver carries the state of the two-pass currentEnv step
// of one directory load.
type currentEnvResolver struct {
	// dir is the directory data source the env files are loaded from.
	dir string
	// cfg is the config being loaded.
	cfg *Config
	// envOpt is the trimmed --env fallback from LoadOptions.
	envOpt string
	// hasDecorator reports whether a @currentEnv decorator was found
	// in the base files' root decorators (pass 1).
	hasDecorator bool
	// flagKey is the flag key of `@currentEnv=$FLAG`.
	flagKey string
	// loadedEnv is the env whose files were loaded last ("" = none).
	loadedEnv string
}

// newCurrentEnvResolver creates the resolver for a directory load.
func newCurrentEnvResolver(dir string, cfg *Config, opts LoadOptions) *currentEnvResolver {
	return &currentEnvResolver{
		dir:    dir,
		cfg:    cfg,
		envOpt: strings.TrimSpace(opts.Env),
	}
}

// applyCurrentEnvStep is the currentEnv step, PASS 1 (WP E2S3; §5.2
// steps 2–3): detect `@currentEnv=$FLAG` in the root decorators of the
// loaded (base) files, resolve the flag EARLY — before imports — and
// load `.env.<env>` + `.env.<env>.local` when an env is selected.
// Without a decorator the `--env` fallback (LoadOptions.Env) is used;
// with a decorator `@currentEnv` OVERRIDES `--env` (§5.4). A flag that
// cannot be resolved yet is NOT an error here: imports may deliver the
// flag item (recheckAfterImports, §5.2 step 5).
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
		// Unresolved: wait for the imports (pass 2). --env does NOT
		// apply while a @currentEnv decorator exists (§5.4).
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
// CHANGED. A flag that is still unresolved everywhere (schema, base
// files, imports, process.env) is an error.
//
// If the env changed between passes, the new env's files are merged ON
// TOP of the previously loaded ones; keys that only existed in the
// old env's files are not removed (shortcut: unloading is a
// follow-up; varlock's precedence keeps the later merge dominant).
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

// findCurrentEnvFlag scans the root decorators of the loaded files in
// merge order (deterministic) for `@currentEnv=$FLAG`; the LAST
// decorator wins (later files have higher precedence).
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
// accepted too, consistent with the enabled= simple form). Call and
// bare forms are rejected.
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
//     propagation via imports — imported items are visible in cfg.Items);
//  3. the VARLOCK_ENV built-in auto-detect, but ONLY when the flag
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
	if st.flagKey == varlockEnvBuiltIn {
		if env, _ := detectVarlockEnv(); env != "" {
			return env, true
		}
	}
	return "", false
}

// loadEnvFiles loads `.env.<env>` + `.env.<env>.local` from the
// directory (when present) and records the selection in the config.
// The env names follow the E2S1 classification pattern
// (`.env[.<env>][.<suffix>]`, §5.2); the files are merged in that
// order (env file < env local file, §5.3).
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

// platformInfo is the result of the CI platform detection (WP E2S3
// scope item 6, simple core).
type platformInfo struct {
	// platform is the canonical platform name ("" when local/unknown).
	platform string
	// isCI reports whether the detected platform is a CI system. Dev
	// sandboxes are reported as platforms but are NOT CI (§4.9).
	isCI bool
}

// ciPlatformMarkers maps environment variables that mark a CI platform
// to the canonical platform name.
//
// shortcut: simple core — one representative marker variable per
// platform from the §4.9 list; the full platform matrix (additional
// markers, platform-specific env values, Cloud Run/Deno Deploy
// variants) is a follow-up thread.
var ciPlatformMarkers = []struct{ env, platform string }{
	{"GITHUB_ACTIONS", "github-actions"},
	{"GITLAB_CI", "gitlab-ci"},
	{"CIRCLECI", "circleci"},
	{"TRAVIS", "travis"},
	{"JENKINS_URL", "jenkins"},
	{"JENKINS_HOME", "jenkins"},
	{"BUILDKITE", "buildkite"},
	{"BITBUCKET_BUILD_NUMBER", "bitbucket"},
	{"TF_BUILD", "azure-pipelines"},
	{"CODEBUILD_BUILD_ID", "aws-codebuild"},
	{"RAILWAY_ENVIRONMENT", "railway"},
	{"RENDER", "render"},
	{"K_SERVICE", "google-cloud-run"},
	{"DENO_DEPLOYMENT_ID", "deno-deploy"},
	{"FLY_APP_NAME", "fly"},
	{"VERCEL", "vercel"},
	{"NETLIFY", "netlify"},
	{"CF_PAGES", "cloudflare-pages"},
}

// devSandboxMarkers maps environment variables that mark a dev sandbox
// (reported as platform, but VARLOCK_IS_CI=false, §4.9). Same
// shortcut: representative markers only.
var devSandboxMarkers = []struct{ env, platform string }{
	{"CODESPACES", "codespaces"},
	{"GITPOD_WORKSPACE_ID", "gitpod"},
	{"REPL_ID", "replit"},
	{"CODESANDBOX_SSE", "codesandbox"},
}

// detectPlatform detects the CI/deploy platform from the process
// environment (simple core, WP E2S3 scope item 6). The first matching
// marker wins; CI markers are checked before dev sandboxes.
func detectPlatform() platformInfo {
	for _, m := range ciPlatformMarkers {
		if os.Getenv(m.env) != "" {
			return platformInfo{platform: m.platform, isCI: true}
		}
	}
	for _, m := range devSandboxMarkers {
		if os.Getenv(m.env) != "" {
			return platformInfo{platform: m.platform, isCI: false}
		}
	}
	return platformInfo{}
}

// detectVarlockEnv returns the auto-detected VARLOCK_ENV value
// (§4.9/§5.4, simple core): a CI platform → "preview", otherwise
// "development".
//
// shortcut: the full §4.9 priority chain (test tier first, branch
// inference in CI, CI fallback nuances) is a follow-up thread; an
// explicit VARLOCK_ENV (process.env or schema item) is checked BEFORE
// this auto-detect by resolveFlagValue.
func detectVarlockEnv() (string, platformInfo) {
	info := detectPlatform()
	if info.isCI {
		return "preview", info
	}
	return "development", info
}
