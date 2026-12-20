package load

import (
	"path/filepath"
	"strings"
	"testing"
)

// WP E2S3 tests: @currentEnv detection + early resolve, .env.<env>
// loading, --env fallback/override, process.env override, two-pass
// propagation through imports, error when the flag is nowhere defined,
// and the VARLOCK_ENV auto-detect core (platform recognition).

// clearPlatformMarkers clears every marker variable used by the
// platform detection so tests are independent of the host environment.
func clearPlatformMarkers(t *testing.T) {
	t.Helper()
	for _, group := range [][]struct{ env, platform string }{ciPlatformMarkers, devSandboxMarkers} {
		for _, m := range group {
			t.Setenv(m.env, "")
		}
	}
}

func TestCurrentEnvFromSchema(t *testing.T) {
	dir := t.TempDir()
	schemaPath := writeFile(t, dir, ".env.schema",
		"# @currentEnv=$ENV_NAME\n\nENV_NAME=staging\nSHARED=schema\n")
	writeFile(t, dir, ".env", "SHARED=base\n")
	writeFile(t, dir, ".env.local", "SHARED=local\n")
	stagingPath := writeFile(t, dir, ".env.staging", "SHARED=staging\nSTAGING_ONLY=s\n")
	stagingLocalPath := writeFile(t, dir, ".env.staging.local", "SHARED=staging-local\n")
	writeFile(t, dir, ".env.production", "SENTINEL=wrong-env\n")

	cfg, err := Load(dir, LoadOptions{})
	if err != nil {
		t.Fatalf("Load(%q) error = %v", dir, err)
	}

	if cfg.CurrentEnv != "staging" {
		t.Errorf("CurrentEnv = %q, want %q", cfg.CurrentEnv, "staging")
	}
	if cfg.CurrentEnvFlag != "ENV_NAME" {
		t.Errorf("CurrentEnvFlag = %q, want %q", cfg.CurrentEnvFlag, "ENV_NAME")
	}

	// §5.3 precedence within the directory:
	// .env.schema < .env < .env.local < .env.staging < .env.staging.local.
	wantFiles := []string{
		schemaPath,
		filepath.Join(dir, ".env"),
		filepath.Join(dir, ".env.local"),
		stagingPath,
		stagingLocalPath,
	}
	if len(cfg.Files) != len(wantFiles) {
		t.Fatalf("cfg.Files = %v, want %v", cfg.Files, wantFiles)
	}
	for i := range wantFiles {
		if cfg.Files[i] != wantFiles[i] {
			t.Errorf("cfg.Files[%d] = %q, want %q", i, cfg.Files[i], wantFiles[i])
		}
	}

	tests := []struct {
		key     string
		wantNil bool
		wantRaw string
	}{
		{key: "SHARED", wantRaw: "staging-local"},
		{key: "STAGING_ONLY", wantRaw: "s"},
		{key: "SENTINEL", wantNil: true}, // .env.production not loaded
	}
	for _, tt := range tests {
		item := cfg.Get(tt.key)
		if tt.wantNil {
			if item != nil {
				t.Errorf("Get(%q) = %+v, want nil", tt.key, item)
			}
			continue
		}
		if item == nil {
			t.Errorf("Get(%q) = nil, want item", tt.key)
			continue
		}
		if item.RawValue != tt.wantRaw {
			t.Errorf("Get(%q).RawValue = %q, want %q", tt.key, item.RawValue, tt.wantRaw)
		}
	}
}

func TestCurrentEnvFlagFromImport(t *testing.T) {
	dir := t.TempDir()
	// The flag item is NOT in the schema — only in an imported file.
	// Pass 1 cannot resolve it; pass 2 (after imports) must load the
	// env files (§5.2 step 5).
	writeFile(t, dir, "flags.env", "APP_ENV=dev\n")
	writeFile(t, dir, ".env.schema",
		"# @import(\"./flags.env\")\n# @currentEnv=$APP_ENV\n")
	devPath := writeFile(t, dir, ".env.dev", "FROM_DEV=1\nSHARED=dev\n")
	writeFile(t, dir, ".env.prod", "SENTINEL=wrong-env\n")

	cfg, err := Load(dir, LoadOptions{})
	if err != nil {
		t.Fatalf("Load(%q) error = %v", dir, err)
	}
	if cfg.CurrentEnv != "dev" {
		t.Errorf("CurrentEnv = %q, want %q", cfg.CurrentEnv, "dev")
	}
	if cfg.CurrentEnvFlag != "APP_ENV" {
		t.Errorf("CurrentEnvFlag = %q, want %q", cfg.CurrentEnvFlag, "APP_ENV")
	}
	item := cfg.Get("FROM_DEV")
	if item == nil || item.RawValue != "1" {
		t.Errorf("Get(FROM_DEV) = %+v, want item from .env.dev", item)
	}
	if item != nil && item.Source != devPath {
		t.Errorf("Get(FROM_DEV).Source = %q, want %q", item.Source, devPath)
	}
	if cfg.Get("SENTINEL") != nil {
		t.Error("Get(SENTINEL) != nil, .env.prod must not load")
	}
	// The env file is merged AFTER the imported files (pass 2), so it
	// appears last in the merge order.
	if len(cfg.Files) == 0 || cfg.Files[len(cfg.Files)-1] != devPath {
		t.Errorf("cfg.Files = %v, want .env.dev last", cfg.Files)
	}
}

func TestCurrentEnvProcessEnvOverride(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, ".env.schema", "# @currentEnv=$ENV_NAME\n\nENV_NAME=staging\n")
	writeFile(t, dir, ".env.staging", "WHERE=staging\n")
	writeFile(t, dir, ".env.production", "WHERE=production\n")

	// process.env overrides the schema item (§5.3/§5.8).
	t.Setenv("ENV_NAME", "production")

	cfg, err := Load(dir, LoadOptions{})
	if err != nil {
		t.Fatalf("Load(%q) error = %v", dir, err)
	}
	if cfg.CurrentEnv != "production" {
		t.Errorf("CurrentEnv = %q, want %q", cfg.CurrentEnv, "production")
	}
	item := cfg.Get("WHERE")
	if item == nil || item.RawValue != "production" {
		t.Errorf("Get(WHERE) = %+v, want production item", item)
	}
	if cfg.Get("WHERE") != nil && strings.HasSuffix(cfg.Get("WHERE").Source, ".env.staging") {
		t.Error("WHERE came from .env.staging, want .env.production")
	}
}

func TestCurrentEnvOverridesEnvOption(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, ".env.schema", "# @currentEnv=$ENV_NAME\n\nENV_NAME=staging\n")
	writeFile(t, dir, ".env.staging", "WHERE=staging\n")
	writeFile(t, dir, ".env.production", "WHERE=production\n")

	// --env is only a fallback; @currentEnv overrides it (§5.4).
	cfg, err := Load(dir, LoadOptions{Env: "production"})
	if err != nil {
		t.Fatalf("Load(%q) error = %v", dir, err)
	}
	if cfg.CurrentEnv != "staging" {
		t.Errorf("CurrentEnv = %q, want %q (flag overrides --env)", cfg.CurrentEnv, "staging")
	}
	item := cfg.Get("WHERE")
	if item == nil || item.RawValue != "staging" {
		t.Errorf("Get(WHERE) = %+v, want staging item", item)
	}
}

func TestEnvOptionFallback(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, ".env.schema", "SHARED=schema\n")
	testPath := writeFile(t, dir, ".env.test", "SHARED=test\nTEST_ONLY=1\n")
	writeFile(t, dir, ".env.test.local", "SHARED=test-local\n")

	// No @currentEnv decorator → --env selects the env files.
	cfg, err := Load(dir, LoadOptions{Env: "test"})
	if err != nil {
		t.Fatalf("Load(%q) error = %v", dir, err)
	}
	if cfg.CurrentEnv != "test" {
		t.Errorf("CurrentEnv = %q, want %q", cfg.CurrentEnv, "test")
	}
	if cfg.CurrentEnvFlag != "" {
		t.Errorf("CurrentEnvFlag = %q, want empty (no decorator)", cfg.CurrentEnvFlag)
	}
	item := cfg.Get("SHARED")
	if item == nil || item.RawValue != "test-local" {
		t.Errorf("Get(SHARED) = %+v, want test-local", item)
	}
	if item != nil && item.Source != filepath.Join(dir, ".env.test.local") {
		t.Errorf("Get(SHARED).Source = %q, want .env.test.local", item.Source)
	}
	if cfg.Get("TEST_ONLY") == nil {
		t.Error("Get(TEST_ONLY) = nil, want item from .env.test")
	}
	_ = testPath
}

func TestEnvOptionZeroValueLoadsNoEnvFiles(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, ".env.schema", "SHARED=schema\n")
	writeFile(t, dir, ".env.development", "SENTINEL=wrong-env\n")

	cfg, err := Load(dir, LoadOptions{})
	if err != nil {
		t.Fatalf("Load(%q) error = %v", dir, err)
	}
	if cfg.CurrentEnv != "" {
		t.Errorf("CurrentEnv = %q, want empty", cfg.CurrentEnv)
	}
	if cfg.Get("SENTINEL") != nil {
		t.Error("Get(SENTINEL) != nil, .env.development must not load without env")
	}
}

func TestCurrentEnvFlagMissing(t *testing.T) {
	tests := []struct {
		name    string
		schema  string
		wantErr string
	}{
		{
			name:    "flag item nowhere",
			schema:  "# @currentEnv=$ENV_NAME\n\nOTHER=1\n",
			wantErr: "ENV_NAME",
		},
		{
			name:    "flag item empty",
			schema:  "# @currentEnv=$ENV_NAME\n\nENV_NAME=\n",
			wantErr: "ENV_NAME",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, dir, ".env.schema", tt.schema)
			// --env must NOT rescue an unresolved @currentEnv flag:
			// the decorator overrides it (§5.4).
			_, err := Load(dir, LoadOptions{Env: "production"})
			if err == nil {
				t.Fatal("Load error = nil, want missing-flag error")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Load error = %v, want containing %q", err, tt.wantErr)
			}
			if !strings.Contains(err.Error(), "not defined") {
				t.Errorf("Load error = %v, want 'not defined'", err)
			}
		})
	}
}

func TestCurrentEnvDecoratorForm(t *testing.T) {
	tests := []struct {
		name    string
		header  string
		wantEnv string // "" = expect error
	}{
		{name: "bare form rejected", header: "# @currentEnv\n", wantEnv: ""},
		{name: "call form rejected", header: "# @currentEnv($X)\n", wantEnv: ""},
		{name: "empty reference rejected", header: "# @currentEnv=$\n", wantEnv: ""},
		{name: "non-key reference rejected", header: "# @currentEnv=$a-b\n", wantEnv: ""},
		{name: "dollar reference", header: "# @currentEnv=$ENV_NAME\n\nENV_NAME=dev\n", wantEnv: "dev"},
		{name: "bare key reference accepted", header: "# @currentEnv=ENV_NAME\n\nENV_NAME=dev\n", wantEnv: "dev"},
		{name: "quoted reference accepted", header: "# @currentEnv=\"$ENV_NAME\"\n\nENV_NAME=dev\n", wantEnv: "dev"},
		{name: "lowercase name accepted", header: "# @currentenv=$ENV_NAME\n\nENV_NAME=dev\n", wantEnv: "dev"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, dir, ".env.schema", tt.header)
			if tt.wantEnv != "" {
				writeFile(t, dir, ".env."+tt.wantEnv, "FROM_ENV=1\n")
			}
			cfg, err := Load(dir, LoadOptions{})
			if tt.wantEnv == "" {
				if err == nil {
					t.Fatalf("Load error = nil, want decorator-form error")
				}
				if !strings.Contains(err.Error(), "@currentEnv") {
					t.Errorf("Load error = %v, want @currentEnv mention", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load(%q) error = %v", tt.header, err)
			}
			if cfg.CurrentEnv != tt.wantEnv {
				t.Errorf("CurrentEnv = %q, want %q", cfg.CurrentEnv, tt.wantEnv)
			}
		})
	}
}

func TestCurrentEnvInNonSchemaBaseFile(t *testing.T) {
	// shortcut: detection accepts the decorator in ANY base file (the
	// §4.7 "nur in .env.schema" restriction is not enforced; see
	// currentenv.go findCurrentEnvFlag).
	dir := t.TempDir()
	writeFile(t, dir, ".env", "# @currentEnv=$ENV_NAME\n\nENV_NAME=dev\n")
	writeFile(t, dir, ".env.dev", "FROM_DEV=1\n")

	cfg, err := Load(dir, LoadOptions{})
	if err != nil {
		t.Fatalf("Load(%q) error = %v", dir, err)
	}
	if cfg.CurrentEnv != "dev" {
		t.Errorf("CurrentEnv = %q, want %q", cfg.CurrentEnv, "dev")
	}
}

func TestCurrentEnvFileSourceIgnored(t *testing.T) {
	// Explicit file roots are never env-specific (§5.2): no .env.<env>
	// loading happens for file data sources.
	dir := t.TempDir()
	filePath := writeFile(t, dir, "main.env",
		"# @currentEnv=$ENV_NAME\n\nENV_NAME=dev\n")
	writeFile(t, dir, ".env.dev", "SENTINEL=wrong\n")

	cfg, err := Load(filePath, LoadOptions{})
	if err != nil {
		t.Fatalf("Load(%q) error = %v", filePath, err)
	}
	if cfg.CurrentEnv != "" {
		t.Errorf("CurrentEnv = %q, want empty for file source", cfg.CurrentEnv)
	}
	if cfg.Get("SENTINEL") != nil {
		t.Error("Get(SENTINEL) != nil, env files must not load for file sources")
	}
}

func TestCurrentEnvBeatsImportedItem(t *testing.T) {
	// Pass 1 env files load BEFORE imports, but imported items never
	// override own (non-imported) items — the env file keeps winning.
	dir := t.TempDir()
	writeFile(t, dir, "inc.env", "SHARED=imported\n")
	writeFile(t, dir, ".env.schema",
		"# @import(\"./inc.env\")\n# @currentEnv=$ENV_NAME\n\nENV_NAME=staging\n")
	writeFile(t, dir, ".env.staging", "SHARED=staging\n")

	cfg, err := Load(dir, LoadOptions{})
	if err != nil {
		t.Fatalf("Load(%q) error = %v", dir, err)
	}
	item := cfg.Get("SHARED")
	if item == nil || item.RawValue != "staging" {
		t.Errorf("Get(SHARED) = %+v, want staging (env file > imported)", item)
	}
}

func TestEnvNameValidation(t *testing.T) {
	tests := []string{"../evil", "a/b", `a\b`, ".", ".."}
	for _, env := range tests {
		t.Run(env, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, dir, ".env.schema", "X=1\n")
			_, err := Load(dir, LoadOptions{Env: env})
			if err == nil {
				t.Fatalf("Load(Env=%q) error = nil, want invalid-env error", env)
			}
			if !strings.Contains(err.Error(), "invalid current env") {
				t.Errorf("Load error = %v, want 'invalid current env'", err)
			}
		})
	}
}

func TestDetectPlatform(t *testing.T) {
	tests := []struct {
		name         string
		setEnv       string
		wantPlatform string
		wantIsCI     bool
	}{
		{name: "local", setEnv: "", wantPlatform: "", wantIsCI: false},
		{name: "github actions", setEnv: "GITHUB_ACTIONS=true", wantPlatform: "github-actions", wantIsCI: true},
		{name: "gitlab ci", setEnv: "GITLAB_CI=true", wantPlatform: "gitlab-ci", wantIsCI: true},
		{name: "circleci", setEnv: "CIRCLECI=true", wantPlatform: "circleci", wantIsCI: true},
		{name: "vercel", setEnv: "VERCEL=1", wantPlatform: "vercel", wantIsCI: true},
		{name: "codespaces sandbox", setEnv: "CODESPACES=true", wantPlatform: "codespaces", wantIsCI: false},
		{name: "replit sandbox", setEnv: "REPL_ID=x", wantPlatform: "replit", wantIsCI: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clearPlatformMarkers(t)
			if tt.setEnv != "" {
				k, v, _ := strings.Cut(tt.setEnv, "=")
				t.Setenv(k, v)
			}
			info := detectPlatform()
			if info.platform != tt.wantPlatform || info.isCI != tt.wantIsCI {
				t.Errorf("detectPlatform() = %+v, want {platform:%q isCI:%v}",
					info, tt.wantPlatform, tt.wantIsCI)
			}
		})
	}
}

func TestDetectVarlockEnv(t *testing.T) {
	tests := []struct {
		name    string
		setEnv  string
		wantEnv string
	}{
		{name: "local is development", setEnv: "", wantEnv: "development"},
		{name: "CI is preview", setEnv: "TRAVIS=true", wantEnv: "preview"},
		{name: "sandbox is development", setEnv: "GITPOD_WORKSPACE_ID=x", wantEnv: "development"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clearPlatformMarkers(t)
			if tt.setEnv != "" {
				k, v, _ := strings.Cut(tt.setEnv, "=")
				t.Setenv(k, v)
			}
			env, info := detectVarlockEnv()
			if env != tt.wantEnv {
				t.Errorf("detectVarlockEnv() env = %q, want %q", env, tt.wantEnv)
			}
			if info.isCI != (tt.wantEnv == "preview") {
				t.Errorf("detectVarlockEnv() info = %+v, inconsistent with env %q", info, tt.wantEnv)
			}
		})
	}
}

func TestVarlockEnvFlagEndToEnd(t *testing.T) {
	newDir := func(t *testing.T) string {
		t.Helper()
		dir := t.TempDir()
		writeFile(t, dir, ".env.schema", "# @currentEnv=$VARLOCK_ENV\n")
		writeFile(t, dir, ".env.development", "WHERE=dev\n")
		writeFile(t, dir, ".env.preview", "WHERE=preview\n")
		return dir
	}

	t.Run("local auto-detects development", func(t *testing.T) {
		clearPlatformMarkers(t)
		cfg, err := Load(newDir(t), LoadOptions{})
		if err != nil {
			t.Fatalf("Load error = %v", err)
		}
		if cfg.CurrentEnv != "development" {
			t.Errorf("CurrentEnv = %q, want %q", cfg.CurrentEnv, "development")
		}
		item := cfg.Get("WHERE")
		if item == nil || item.RawValue != "dev" {
			t.Errorf("Get(WHERE) = %+v, want dev item", item)
		}
	})

	t.Run("CI auto-detects preview", func(t *testing.T) {
		clearPlatformMarkers(t)
		t.Setenv("CIRCLECI", "true")
		cfg, err := Load(newDir(t), LoadOptions{})
		if err != nil {
			t.Fatalf("Load error = %v", err)
		}
		if cfg.CurrentEnv != "preview" {
			t.Errorf("CurrentEnv = %q, want %q", cfg.CurrentEnv, "preview")
		}
		if cfg.Get("WHERE") == nil || cfg.Get("WHERE").RawValue != "preview" {
			t.Errorf("Get(WHERE) = %+v, want preview item", cfg.Get("WHERE"))
		}
	})

	t.Run("explicit process env beats auto-detect", func(t *testing.T) {
		clearPlatformMarkers(t)
		t.Setenv("CIRCLECI", "true")
		t.Setenv("VARLOCK_ENV", "test")
		cfg, err := Load(newDir(t), LoadOptions{})
		if err != nil {
			t.Fatalf("Load error = %v", err)
		}
		if cfg.CurrentEnv != "test" {
			t.Errorf("CurrentEnv = %q, want %q", cfg.CurrentEnv, "test")
		}
	})

	t.Run("schema item beats auto-detect", func(t *testing.T) {
		clearPlatformMarkers(t)
		t.Setenv("CIRCLECI", "true")
		dir := t.TempDir()
		writeFile(t, dir, ".env.schema", "# @currentEnv=$VARLOCK_ENV\n\nVARLOCK_ENV=staging\n")
		writeFile(t, dir, ".env.staging", "WHERE=staging\n")
		cfg, err := Load(dir, LoadOptions{})
		if err != nil {
			t.Fatalf("Load error = %v", err)
		}
		if cfg.CurrentEnv != "staging" {
			t.Errorf("CurrentEnv = %q, want %q", cfg.CurrentEnv, "staging")
		}
	})
}

func TestCurrentEnvNoEnvFilesIsFine(t *testing.T) {
	// A resolvable flag without matching .env.<env> files loads nothing
	// extra but records the selection.
	dir := t.TempDir()
	writeFile(t, dir, ".env.schema", "# @currentEnv=$ENV_NAME\n\nENV_NAME=nope\n")

	cfg, err := Load(dir, LoadOptions{})
	if err != nil {
		t.Fatalf("Load(%q) error = %v", dir, err)
	}
	if cfg.CurrentEnv != "nope" {
		t.Errorf("CurrentEnv = %q, want %q", cfg.CurrentEnv, "nope")
	}
	if len(cfg.Files) != 1 {
		t.Errorf("cfg.Files = %v, want only the schema file", cfg.Files)
	}
}

func TestCurrentEnvDecoratorPositionInError(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, ".env.schema", "# header\n\n# @currentEnv\n")
	_, err := Load(dir, LoadOptions{})
	if err == nil {
		t.Fatal("Load error = nil, want decorator-form error")
	}
	if !strings.Contains(err.Error(), ".env.schema") {
		t.Errorf("Load error = %v, want file path in error", err)
	}
	// Sanity: the wrapped error carries the line of the decorator.
	if !strings.Contains(err.Error(), ":3") {
		t.Errorf("Load error = %v, want line 3 in error", err)
	}
}
