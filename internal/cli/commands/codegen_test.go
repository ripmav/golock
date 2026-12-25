package commands

import (
	"bytes"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/cli"
)

// The codegen command tests (WP E8S2) run the command through the
// full CLI stack (registry + kong + command) against temp dirs with
// fixture schemas. Fixture keys are prefixed so ambient environment
// variables cannot interfere (the generated Load() is only exercised
// as text here; the emitter contract is pinned by the internal/codegen
// golden tests).

// runCodegenCLI executes the codegen command through the CLI stack and
// returns exit code, stdout and stderr.
func runCodegenCLI(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(NewCodegenCommand(&outBuf, &errBuf))
	code = cli.New(reg).Run(append([]string{"codegen"}, args...), &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String()
}

// writeCodegenFixture writes name/content pairs into a fresh temp dir
// and returns the dir.
func writeCodegenFixture(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	return dir
}

// codegenGoldenSchema is the acceptance fixture: a root
// @generateGoEnv decorator, one sensitive key (explicit @sensitive),
// one plain key (root @defaultSensitive=false), one tagged key and one
// @internal key (excluded from generated types).
const codegenGoldenSchema = `# @defaultSensitive=false
# @generateGoEnv(path="gen/env.go", package="env")

# @sensitive
API_KEY=placeholder
PUBLIC_URL=https://example.com
# @tag(api)
API_VERSION=1
# @internal
INTERNAL_KEY=hidden
`

func TestCodegenGolden(t *testing.T) {
	dir := writeCodegenFixture(t, map[string]string{".env.schema": codegenGoldenSchema})
	code, stdout, stderr := runCodegenCLI(t, "--path", dir)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stdout, "codegen: wrote ") || !strings.Contains(stdout, "gen/env.go") {
		t.Errorf("stdout = %q, want a wrote line", stdout)
	}
	if !strings.Contains(stderr, "codegen: generated 1 file(s)") {
		t.Errorf("stderr = %q, want the summary", stderr)
	}
	data, err := os.ReadFile(filepath.Join(dir, "gen", "env.go"))
	if err != nil {
		t.Fatalf("read generated file: %v", err)
	}
	want, err := os.ReadFile(filepath.Join("testdata", "codegen-goenv.golden"))
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	if string(data) != string(want) {
		t.Errorf("generated file does not match golden:\ngot:\n%s\nwant:\n%s", data, want)
	}
	// Contract spot checks: the internal key is absent, the sensitive
	// key is in SensitiveKeys, the plain key is not.
	src := string(data)
	if strings.Contains(src, "INTERNAL_KEY") {
		t.Error("@internal key leaked into the generated file")
	}
	if !strings.Contains(src, `"API_KEY": true`) {
		t.Error("API_KEY missing from SensitiveKeys")
	}
	if strings.Contains(src, `"PUBLIC_URL": true`) {
		t.Error("PUBLIC_URL must not be sensitive (root @defaultSensitive=false)")
	}
}

func TestCodegenDigitLeadingKeys(t *testing.T) {
	// Regression (bug review 1, Bug 1): keys like _123 and
	// _2FA_SECRET are valid in the schema grammar
	// ([A-Za-z_][A-Za-z0-9_]*, env-spec §2) but used to Go-ify to
	// digit-leading names (123, 2faSecret) — not valid Go field
	// names — so format.Source rejected the output and the whole
	// command aborted with a misleading "internal" error. The D-4
	// guarantee: every schema-grammar key Go-ifies to a valid
	// exported identifier (collisions deduped), so the command must
	// succeed and the generated file must parse; the env: tag keeps
	// the original key name.
	dir := writeCodegenFixture(t, map[string]string{
		".env.schema": "# @defaultSensitive=false\n" +
			"# @generateGoEnv(path=\"env.go\", package=\"env\")\n" +
			"\n_123=x\n_2FA_SECRET=y\n",
	})
	code, _, stderr := runCodegenCLI(t, "--path", dir)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	data, err := os.ReadFile(filepath.Join(dir, "env.go"))
	if err != nil {
		t.Fatalf("read generated file: %v", err)
	}
	if _, err := parser.ParseFile(token.NewFileSet(), "env.go", data, 0); err != nil {
		t.Fatalf("generated code does not parse: %v\n%s", err, data)
	}
	src := string(data)
	for _, key := range []string{"_123", "_2FA_SECRET"} {
		if !strings.Contains(src, `env:"`+key+`"`) {
			t.Errorf("generated file misses the mapping for %s:\n%s", key, src)
		}
	}
}

func TestCodegenDeterminism(t *testing.T) {
	// The same schema produces byte-identical output across runs
	// (acceptance: determinism).
	dir := writeCodegenFixture(t, map[string]string{".env.schema": codegenGoldenSchema})
	if code, _, stderr := runCodegenCLI(t, "--path", dir); code != 0 {
		t.Fatalf("first run: exit %d (stderr: %s)", code, stderr)
	}
	first, err := os.ReadFile(filepath.Join(dir, "gen", "env.go"))
	if err != nil {
		t.Fatalf("read generated file: %v", err)
	}
	for i := range 3 {
		if code, _, stderr := runCodegenCLI(t, "--path", dir); code != 0 {
			t.Fatalf("run %d: exit %d (stderr: %s)", i, code, stderr)
		}
		again, err := os.ReadFile(filepath.Join(dir, "gen", "env.go"))
		if err != nil {
			t.Fatalf("read generated file: %v", err)
		}
		if !bytes.Equal(again, first) {
			t.Fatalf("run %d is not byte-identical:\n%s\n---\n%s", i, again, first)
		}
	}
}

func TestCodegenEnvOnlyKeysIgnoredAndReported(t *testing.T) {
	// Acceptance: keys that exist only in .env/.env.local are
	// ignored + reported. A key defined in BOTH the schema and .env
	// is a schema key (the override does not make it env-only).
	dir := writeCodegenFixture(t, map[string]string{
		".env.schema": "# @defaultSensitive=false\n# @generateGoEnv(path=\"env.go\", package=\"env\")\n\nSCHEMA_KEY=a\n",
		".env":        "SCHEMA_KEY=overridden\nENV_ONLY_KEY=secret-value\n",
		".env.local":  "LOCAL_ONLY_KEY=other\n",
	})
	code, _, stderr := runCodegenCLI(t, "--path", dir)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	for _, key := range []string{"ENV_ONLY_KEY", "LOCAL_ONLY_KEY"} {
		if !strings.Contains(stderr, key) {
			t.Errorf("stderr = %q, want the ignored key %s reported", stderr, key)
		}
	}
	if !strings.Contains(stderr, "schema definitions only") {
		t.Errorf("stderr = %q, want the ignored-keys explanation", stderr)
	}
	data, err := os.ReadFile(filepath.Join(dir, "env.go"))
	if err != nil {
		t.Fatalf("read generated file: %v", err)
	}
	src := string(data)
	if !strings.Contains(src, "SchemaKey") || !strings.Contains(src, `env:"SCHEMA_KEY"`) {
		t.Error("the schema key is missing from the generated file")
	}
	if strings.Contains(src, "ENV_ONLY_KEY") || strings.Contains(src, "LOCAL_ONLY_KEY") {
		t.Error("env-only keys leaked into the generated file")
	}
	if strings.Contains(src, "overridden") || strings.Contains(src, "secret-value") {
		t.Error("values leaked into the generated file (schema definitions only)")
	}
}

func TestCodegenDefaultPathIsCwd(t *testing.T) {
	// Without --path the working directory is the data source.
	dir := writeCodegenFixture(t, map[string]string{
		".env.schema": "# @generateGoEnv(path=\"env.go\", package=\"env\")\n\nA_KEY=v\n",
	})
	t.Chdir(dir)
	code, stdout, stderr := runCodegenCLI(t)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stdout, "env.go") {
		t.Errorf("stdout = %q, want the wrote line", stdout)
	}
	if _, err := os.Stat(filepath.Join(dir, "env.go")); err != nil {
		t.Errorf("generated file missing: %v", err)
	}
}

func TestCodegenFilterSelectsKeys(t *testing.T) {
	dir := writeCodegenFixture(t, map[string]string{
		".env.schema": "# @defaultSensitive=false\n" +
			"# @generateGoEnv(path=\"all.go\", package=\"env\")\n" +
			"# @generateGoEnv(path=\"api.go\", package=\"env\", filter=\"#api\")\n" +
			"\n" +
			"# @tag(api)\nAPI_KEY=k\n" +
			"# @tag(web)\nWEB_URL=u\n",
	})
	code, _, stderr := runCodegenCLI(t, "--path", dir)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	all, err := os.ReadFile(filepath.Join(dir, "all.go"))
	if err != nil {
		t.Fatalf("read all.go: %v", err)
	}
	if !strings.Contains(string(all), "API_KEY") || !strings.Contains(string(all), "WEB_URL") {
		t.Errorf("unfiltered output misses keys:\n%s", all)
	}
	api, err := os.ReadFile(filepath.Join(dir, "api.go"))
	if err != nil {
		t.Fatalf("read api.go: %v", err)
	}
	if !strings.Contains(string(api), "API_KEY") {
		t.Errorf("filtered output misses the tagged key:\n%s", api)
	}
	if strings.Contains(string(api), "WEB_URL") {
		t.Errorf("filtered output contains an untagged key:\n%s", api)
	}
}

func TestCodegenRepeatableDecorators(t *testing.T) {
	// All decorators repeatable, one output file each: two
	// @generateGoEnv decorators produce two files; the same output
	// path twice is an error.
	dir := writeCodegenFixture(t, map[string]string{
		".env.schema": "# @generateGoEnv(path=\"a.go\", package=\"a\")\n" +
			"# @generateGoEnv(path=\"b.go\", package=\"b\")\n" +
			"\nKEY=value\n",
	})
	code, stdout, stderr := runCodegenCLI(t, "--path", dir)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	if n := strings.Count(stdout, "wrote"); n != 2 {
		t.Errorf("stdout = %q, want two wrote lines", stdout)
	}
	for _, name := range []string{"a.go", "b.go"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("%s missing: %v", name, err)
		}
	}
	// Same output path twice → hard error.
	dir2 := writeCodegenFixture(t, map[string]string{
		".env.schema": "# @generateGoEnv(path=\"x.go\", package=\"a\")\n" +
			"# @generateGoEnv(path=\"x.go\", package=\"b\")\n" +
			"\nKEY=value\n",
	})
	code, _, stderr = runCodegenCLI(t, "--path", dir2)
	if code != 1 {
		t.Errorf("exit code = %d, want 1 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stderr, "already targeted") {
		t.Errorf("stderr = %q, want the duplicate-path error", stderr)
	}
}

func TestCodegenSensitiveKeys(t *testing.T) {
	// SensitiveKeys follows the E4S1 model: sensitive by default,
	// @public removes it, explicit @sensitive keeps it.
	dir := writeCodegenFixture(t, map[string]string{
		".env.schema": "# @generateGoEnv(path=\"env.go\", package=\"env\")\n" +
			"\n# @public\nOPEN_URL=u\n" +
			"SECRET_KEY=s\n",
	})
	code, _, stderr := runCodegenCLI(t, "--path", dir)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	data, err := os.ReadFile(filepath.Join(dir, "env.go"))
	if err != nil {
		t.Fatalf("read generated file: %v", err)
	}
	src := string(data)
	if !strings.Contains(src, `"SECRET_KEY": true`) {
		t.Error("SECRET_KEY (sensitive by default) missing from SensitiveKeys")
	}
	if strings.Contains(src, `"OPEN_URL": true`) {
		t.Error("@public key must not appear in SensitiveKeys")
	}
}

func TestCodegenUnknownEmitterWarns(t *testing.T) {
	// Forward compatibility: an @generate* decorator with no emitter
	// in this golock version (@generateKotlinEnv — no such emitter)
	// is reported and skipped, not fatal.
	dir := writeCodegenFixture(t, map[string]string{
		".env.schema": "# @generateKotlinEnv(path=\"env.kt\")\n" +
			"# @generateGoEnv(path=\"env.go\", package=\"env\")\n" +
			"\nKEY=value\n",
	})
	code, stdout, stderr := runCodegenCLI(t, "--path", dir)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stderr, "no emitter for @generateKotlinEnv") {
		t.Errorf("stderr = %q, want the unknown-emitter warning", stderr)
	}
	if !strings.Contains(stdout, "env.go") {
		t.Errorf("stdout = %q, want the Go emitter to still run", stdout)
	}
	if _, err := os.Stat(filepath.Join(dir, "env.go")); err != nil {
		t.Errorf("env.go missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "env.kt")); err == nil {
		t.Error("env.kt must not be written")
	}
}

func TestCodegenErrors(t *testing.T) {
	tests := []struct {
		name       string
		schema     string
		wantStderr string
	}{
		{
			name:       "missing path argument",
			schema:     "# @generateGoEnv(package=\"env\")\n\nKEY=value\n",
			wantStderr: "missing required path",
		},
		{
			name:       "missing package option",
			schema:     "# @generateGoEnv(path=\"env.go\")\n\nKEY=value\n",
			wantStderr: "missing required option package",
		},
		{
			name:       "invalid package",
			schema:     "# @generateGoEnv(path=\"env.go\", package=\"my-env\")\n\nKEY=value\n",
			wantStderr: "not a valid Go identifier",
		},
		{
			name:       "bad filter selector",
			schema:     "# @generateGoEnv(path=\"env.go\", package=\"env\", filter=\"\")\n\nKEY=value\n",
			wantStderr: "filter",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := writeCodegenFixture(t, map[string]string{".env.schema": tt.schema})
			code, stdout, stderr := runCodegenCLI(t, "--path", dir)
			if code != 1 {
				t.Errorf("exit code = %d, want 1 (stdout: %q)", code, stdout)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want empty on error", stdout)
			}
			if !strings.Contains(stderr, tt.wantStderr) {
				t.Errorf("stderr = %q, want substring %q", stderr, tt.wantStderr)
			}
		})
	}
}

func TestCodegenItemLevelDecoratorIgnored(t *testing.T) {
	// Codegen decorators are root decorators; an item-level one is
	// reported and ignored.
	dir := writeCodegenFixture(t, map[string]string{
		".env.schema": "# @defaultSensitive=false\n\n# @generateGoEnv(path=\"env.go\", package=\"env\")\nKEY=value\n",
	})
	code, _, stderr := runCodegenCLI(t, "--path", dir)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stderr, "item-level @generateGoEnv is ignored") {
		t.Errorf("stderr = %q, want the item-level warning", stderr)
	}
	if !strings.Contains(stderr, "no @generate* decorators") {
		t.Errorf("stderr = %q, want the no-decorators note", stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, "env.go")); err == nil {
		t.Error("env.go must not be written")
	}
}

func TestCodegenFilterMatchedNothing(t *testing.T) {
	// A filter that matches nothing skips the emitter with a warning
	// (no empty file is written; the house --filter precedent).
	dir := writeCodegenFixture(t, map[string]string{
		".env.schema": "# @generateGoEnv(path=\"env.go\", package=\"env\", filter=\"NOPE\")\n\nKEY=value\n",
	})
	code, _, stderr := runCodegenCLI(t, "--path", dir)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stderr, "produced no keys") {
		t.Errorf("stderr = %q, want the no-keys warning", stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, "env.go")); err == nil {
		t.Error("env.go must not be written")
	}
}

func TestCodegenFileDataSource(t *testing.T) {
	// An explicit file data source is the definition source itself.
	dir := writeCodegenFixture(t, map[string]string{
		"custom.env": "# @generateGoEnv(path=\"out/env.go\", package=\"env\")\n\nKEY=value\n",
	})
	code, _, stderr := runCodegenCLI(t, "--path", filepath.Join(dir, "custom.env"))
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, "out", "env.go")); err != nil {
		t.Errorf("generated file missing (parent dir created?): %v", err)
	}
}

func TestCodegenNoSchemaNoDecorators(t *testing.T) {
	// A directory without .env.schema defines nothing for codegen:
	// the value-file keys are not generated (the note explains the
	// empty run).
	dir := writeCodegenFixture(t, map[string]string{
		".env": "KEY=value\n",
	})
	code, _, stderr := runCodegenCLI(t, "--path", dir)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stderr, "no @generate* decorators") {
		t.Errorf("stderr = %q, want the no-decorators note", stderr)
	}
}

func TestCodegenMissingPath(t *testing.T) {
	missing := filepath.Join(os.TempDir(), "golock-e8s2-does-not-exist")
	code, stdout, stderr := runCodegenCLI(t, "--path", missing)
	if code != 1 {
		t.Errorf("exit code = %d, want 1 (stdout: %q)", code, stdout)
	}
	if !strings.Contains(stderr, "does not exist") {
		t.Errorf("stderr = %q, want the missing-path error", stderr)
	}
}

func TestCodegenImportsShareDecorators(t *testing.T) {
	// Codegen decorators of @import-ed schema files run too (they
	// are root decorators of loaded files); their output paths
	// resolve against the IMPORTED file's directory. Each decorator
	// generates from the whole schema definition set (the merged
	// graph), not just from its own file's keys.
	dir := writeCodegenFixture(t, map[string]string{
		".env.schema": "# @import(\"./shared.env\")\n# @generateGoEnv(path=\"main.go\", package=\"main\")\n\nMAIN_KEY=a\n",
		"shared.env":  "# @generateGoEnv(path=\"shared.go\", package=\"shared\")\n\nSHARED_KEY=b\n",
	})
	code, _, stderr := runCodegenCLI(t, "--path", dir)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	for name, key := range map[string]string{"main.go": "MAIN_KEY", "shared.go": "SHARED_KEY"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if !strings.Contains(string(data), key) {
			t.Errorf("%s misses its own key %s:\n%s", name, key, data)
		}
		if !strings.Contains(string(data), "package ") {
			t.Errorf("%s is not a Go file:\n%s", name, data)
		}
	}
}

func TestCodegenTsTypesGolden(t *testing.T) {
	// The @generateTsTypes emitter through the command: the TS type
	// definitions are written from the schema keys; the emitter-specific
	// options (exposeEnv) pass through the decorator args.
	dir := writeCodegenFixture(t, map[string]string{
		".env.schema": "# @defaultSensitive=false\n" +
			"# @generateTsTypes(path=\"gen/types.ts\", exposeEnv=\"true\")\n" +
			"\n" +
			"# @sensitive\nAPI_KEY=placeholder\n" +
			"PUBLIC_URL=https://example.com\n" +
			"# @internal\nINTERNAL_KEY=hidden\n",
	})
	code, stdout, stderr := runCodegenCLI(t, "--path", dir)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stdout, "gen/types.ts") {
		t.Errorf("stdout = %q, want the wrote line", stdout)
	}
	data, err := os.ReadFile(filepath.Join(dir, "gen", "types.ts"))
	if err != nil {
		t.Fatalf("read generated file: %v", err)
	}
	src := string(data)
	for _, want := range []string{
		"export interface Env {",
		"readonly API_KEY: string;",
		"readonly PUBLIC_URL: string;",
		"SENSITIVE_KEYS",
		`"API_KEY"`,
		"export function loadEnv(): Env {",
		"process.env.API_KEY",
		"declare global {",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("generated file misses %q:\n%s", want, src)
		}
	}
	if strings.Contains(src, "INTERNAL_KEY") {
		t.Error("@internal key leaked into the generated file")
	}
	if strings.Contains(src, "placeholder") || strings.Contains(src, "example.com") {
		t.Error("values leaked into the generated file (schema definitions only)")
	}
	// The plain key must not be listed as sensitive.
	if strings.Contains(src, `"PUBLIC_URL"`) {
		t.Error("PUBLIC_URL must not be sensitive (root @defaultSensitive=false)")
	}
}

func TestCodegenGenerateTypesAliasWarning(t *testing.T) {
	// Acceptance: @generateTypes is the deprecated TS-only alias of
	// @generateTsTypes — it warns on stderr and generates the TS
	// output unchanged.
	dir := writeCodegenFixture(t, map[string]string{
		".env.schema": "# @defaultSensitive=false\n# @generateTypes(path=\"types.ts\")\n\nAPI_KEY=placeholder\n",
	})
	code, stdout, stderr := runCodegenCLI(t, "--path", dir)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stderr, "@generateTypes is deprecated; use @generateTsTypes instead") {
		t.Errorf("stderr = %q, want the deprecation warning", stderr)
	}
	if !strings.Contains(stdout, "types.ts") {
		t.Errorf("stdout = %q, want the wrote line", stdout)
	}
	data, err := os.ReadFile(filepath.Join(dir, "types.ts"))
	if err != nil {
		t.Fatalf("read generated file: %v", err)
	}
	if !strings.Contains(string(data), "export interface Env {") {
		t.Errorf("generated file is not the TS output:\n%s", data)
	}
}

// runTypegenCLI executes the typegen command through the CLI stack and
// returns exit code, stdout and stderr.
func runTypegenCLI(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(NewTypegenCommand(&outBuf, &errBuf))
	code = cli.New(reg).Run(append([]string{"typegen"}, args...), &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String()
}

func TestTypegenCommandAlias(t *testing.T) {
	// Acceptance: typegen is the deprecated alias of codegen — it
	// warns on stderr and runs the codegen implementation unchanged.
	dir := writeCodegenFixture(t, map[string]string{
		".env.schema": "# @generateGoEnv(path=\"env.go\", package=\"env\")\n\nAPI_KEY=placeholder\n",
	})
	code, stdout, stderr := runTypegenCLI(t, "--path", dir)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stderr, "typegen is deprecated; use codegen instead") {
		t.Errorf("stderr = %q, want the deprecation warning", stderr)
	}
	if !strings.Contains(stdout, "env.go") {
		t.Errorf("stdout = %q, want the codegen wrote line", stdout)
	}
	if !strings.Contains(stderr, "codegen: generated 1 file(s)") {
		t.Errorf("stderr = %q, want the codegen summary", stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, "env.go")); err != nil {
		t.Errorf("generated file missing: %v", err)
	}
}

func TestTypegenCommandAliasErrors(t *testing.T) {
	// The typegen alias propagates the codegen errors unchanged
	// (bad decorator args -> exit 1).
	dir := writeCodegenFixture(t, map[string]string{
		".env.schema": "# @generateGoEnv(package=\"env\")\n\nKEY=value\n",
	})
	code, stdout, stderr := runTypegenCLI(t, "--path", dir)
	if code != 1 {
		t.Errorf("exit code = %d, want 1 (stdout: %q)", code, stdout)
	}
	if !strings.Contains(stderr, "missing required path") {
		t.Errorf("stderr = %q, want the codegen error", stderr)
	}
}
