package freeze

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/errs"
	"github.com/ripmav/golock/internal/load"
)

// writeSource writes name with content into dir (0644) and returns the
// path.
func writeSource(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	return p
}

// runFreezeOn loads the directory and runs the freeze pipeline.
func runFreezeOn(t *testing.T, dir string) (*Result, error) {
	t.Helper()
	return Run(Options{Path: dir, Version: "test"})
}

func TestRunDocumentBasics(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeSource(t, dir, ".env.schema", "APP_NAME=golock\n# @type=string\nPORT=8080\n")
	writeSource(t, dir, ".env", "APP_NAME=myapp\n")

	res, err := runFreezeOn(t, dir)
	if err != nil {
		t.Fatalf("freeze run: %v", err)
	}
	doc := res.Doc
	if doc.BlobFormatVersion != BlobFormatVersion {
		t.Errorf("blobFormatVersion = %d, want %d", doc.BlobFormatVersion, BlobFormatVersion)
	}
	if doc.GolockVersion != "test" {
		t.Errorf("golockVersion = %q, want %q", doc.GolockVersion, "test")
	}
	if !doc.Frozen {
		t.Error("frozen = false, want true")
	}
	if doc.BasePath != filepath.ToSlash(dir) {
		t.Errorf("basePath = %q, want %q", doc.BasePath, filepath.ToSlash(dir))
	}

	// Sources: both loaded files with sha256 content hashes, in merge
	// order (.env.schema before .env).
	if len(doc.Sources) != 2 {
		t.Fatalf("sources = %d, want 2 (%+v)", len(doc.Sources), doc.Sources)
	}
	if doc.Sources[0].Path != ".env.schema" || doc.Sources[1].Path != ".env" {
		t.Errorf("source paths = %q, %q; want .env.schema, .env", doc.Sources[0].Path, doc.Sources[1].Path)
	}
	for _, src := range doc.Sources {
		if !strings.HasPrefix(src.ContentHash, "sha256:") || len(src.ContentHash) != len("sha256:")+64 {
			t.Errorf("contentHash %q = malformed sha256 hex", src.Path)
		}
	}
	if doc.Sources[1].ContentHash == "" {
		t.Error(".env contentHash is empty")
	}

	// Config entries.
	app := doc.Config["APP_NAME"]
	if app == nil {
		t.Fatalf("config missing APP_NAME: %+v", doc.Config)
	}
	if app.Value != "myapp" {
		t.Errorf("APP_NAME value = %q, want myapp", app.Value)
	}
	if app.Source != ".env" {
		t.Errorf("APP_NAME source = %q, want .env", app.Source)
	}
	if !app.IsSensitive {
		t.Error("APP_NAME isSensitive = false, want true (default)")
	}
	if app.IsDynamic || app.Boot != nil {
		t.Errorf("APP_NAME dynamic/boot = %v/%+v, want false/nil", app.IsDynamic, app.Boot)
	}
	port := doc.Config["PORT"]
	if port == nil || port.Value != "8080" {
		t.Errorf("PORT = %+v, want value 8080", port)
	}
	if port.Type != "string" {
		t.Errorf("PORT type = %q, want string", port.Type)
	}
	if port.Source != ".env.schema" {
		t.Errorf("PORT source = %q, want .env.schema", port.Source)
	}

	// Absent candidates: .env.local was not present.
	if len(doc.AbsentSourcePaths) != 1 || doc.AbsentSourcePaths[0] != ".env.local" {
		t.Errorf("absentSourcePaths = %v, want [.env.local]", doc.AbsentSourcePaths)
	}
}

func TestRunDocumentJSONRoundTrip(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeSource(t, dir, ".env", "GREETING=hello\n# @public\nOPEN=1\n")

	res, err := runFreezeOn(t, dir)
	if err != nil {
		t.Fatalf("freeze run: %v", err)
	}
	data, err := Marshal(res.Doc)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var doc2 Document
	if err := json.Unmarshal(data, &doc2); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if doc2.Config["GREETING"].Value != "hello" || !doc2.Config["GREETING"].IsSensitive {
		t.Errorf("GREETING round-trip = %+v", doc2.Config["GREETING"])
	}
	if doc2.Config["OPEN"].IsSensitive {
		t.Errorf("OPEN isSensitive = %v, want false (@public)", doc2.Config["OPEN"].IsSensitive)
	}
}

func TestRunAbsentSourcePaths(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeSource(t, dir, ".env.schema", "A=1\n")
	writeSource(t, dir, ".env", "A=2\n")
	writeSource(t, dir, ".env.local", "A=3\n")

	res, err := runFreezeOn(t, dir)
	if err != nil {
		t.Fatalf("freeze run: %v", err)
	}
	// .env.schema/.env/.env.local all exist → only nothing is absent
	// (no current env selected).
	if len(res.Doc.AbsentSourcePaths) != 0 {
		t.Errorf("absentSourcePaths = %v, want []", res.Doc.AbsentSourcePaths)
	}
	if res.Doc.Config["A"].Value != "3" {
		t.Errorf("A = %q, want 3 (.env.local wins)", res.Doc.Config["A"].Value)
	}
}

func TestRunCurrentEnvRecorded(t *testing.T) {
	dir := t.TempDir()
	writeSource(t, dir, ".env.schema", "# @currentEnv=$DEPLOY_TARGET\n\nDEPLOY_TARGET=\nKEY=v\n")
	writeSource(t, dir, ".env.production", "KEY=prod\n")
	// process.env is the highest flag layer (§5.3): the flag item's
	// empty value does not count, the env variable selects the env.
	t.Setenv("DEPLOY_TARGET", "production")

	res, err := runFreezeOn(t, dir)
	if err != nil {
		t.Fatalf("freeze run: %v", err)
	}
	if res.Doc.Settings.CurrentEnv != "production" {
		t.Errorf("currentEnv = %q, want production", res.Doc.Settings.CurrentEnv)
	}
	if res.Doc.Config["KEY"].Value != "prod" {
		t.Errorf("KEY = %q, want prod (env file wins)", res.Doc.Config["KEY"].Value)
	}
	// Absent candidates include the env files (neither exists …
	// .env.production does exist; .env.production.local does not).
	absent := strings.Join(res.Doc.AbsentSourcePaths, ",")
	if !strings.Contains(absent, ".env.production.local") {
		t.Errorf("absentSourcePaths = %v, want .env.production.local", res.Doc.AbsentSourcePaths)
	}
	if strings.Contains(absent, ".env.production,") || strings.HasPrefix(absent, ".env.production,") {
		t.Errorf("absentSourcePaths = %v, must not list the loaded .env.production", res.Doc.AbsentSourcePaths)
	}
}

func TestBootKeyRecorded(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeSource(t, dir, ".env.schema", `
# @dynamic=boot
# @type=port(1024,65535)
# @required
BOOT_PORT=

# @public
APP=hello
`)

	res, err := runFreezeOn(t, dir)
	if err != nil {
		t.Fatalf("freeze run: %v", err)
	}
	entry := res.Doc.Config["BOOT_PORT"]
	if entry == nil {
		t.Fatalf("BOOT_PORT missing: %+v", res.Doc.Config)
	}
	if entry.Boot == nil {
		t.Fatalf("BOOT_PORT boot = nil, want recorded")
	}
	if entry.Boot.Type != "port" {
		t.Errorf("boot type = %q, want port", entry.Boot.Type)
	}
	if strings.Join(entry.Boot.TypeArgs, ",") != "1024,65535" {
		t.Errorf("boot typeArgs = %v, want [1024 65535]", entry.Boot.TypeArgs)
	}
	if !entry.Boot.Required {
		t.Error("boot required = false, want true (@required)")
	}
	if !entry.IsDynamic {
		t.Error("BOOT_PORT isDynamic = false, want true")
	}
	if res.Doc.Config["APP"].Boot != nil {
		t.Error("APP must not carry boot metadata")
	}
}

func TestBootKeyDefaultTypeString(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeSource(t, dir, ".env", "# @dynamic=boot\nTOKEN=default-token\n")

	res, err := runFreezeOn(t, dir)
	if err != nil {
		t.Fatalf("freeze run: %v", err)
	}
	boot := res.Doc.Config["TOKEN"].Boot
	if boot == nil || boot.Type != "string" || boot.Required {
		t.Errorf("boot = %+v, want {type:string required:false}", boot)
	}
	// The schema default stays recorded (the runtime overrides it).
	if res.Doc.Config["TOKEN"].Value != "default-token" {
		t.Errorf("TOKEN value = %q, want default-token", res.Doc.Config["TOKEN"].Value)
	}
}

// bootViolation runs freeze over a schema that must fail and checks
// that the error is a schema error carrying the expected fragment.
func bootViolation(t *testing.T, schema string, wantFragments ...string) {
	t.Helper()
	dir := t.TempDir()
	writeSource(t, dir, ".env.schema", schema)
	writeSource(t, dir, ".env", "")
	_, err := runFreezeOn(t, dir)
	if err == nil {
		t.Fatalf("freeze succeeded, want schema error (%v)", wantFragments)
	}
	if _, ok := errors.AsType[*errs.SchemaError](err); !ok {
		t.Errorf("error %v is not a schema error", err)
	}
	for _, frag := range wantFragments {
		if !strings.Contains(err.Error(), frag) {
			t.Errorf("error %q missing fragment %q", err.Error(), frag)
		}
	}
}

func TestBootViolationReferenced(t *testing.T) {
	t.Parallel()
	bootViolation(t, `
# @dynamic=boot
SECRET_BOOT=

# @public
DERIVED=x${SECRET_BOOT}y
`, "boot key", "DERIVED", "SECRET_BOOT")
}

func TestBootViolationSelfReference(t *testing.T) {
	t.Parallel()
	bootViolation(t, `
# @dynamic=boot
LOOP=${LOOP}
`, "boot key", "LOOP")
}

func TestBootViolationFallbackReference(t *testing.T) {
	t.Parallel()
	bootViolation(t, `
# @dynamic=boot
BOOTED=1

# @public
USE=${BOOTED:-fallback}
`, "boot key", "USE")
}

func TestBootViolationUnknownType(t *testing.T) {
	t.Parallel()
	bootViolation(t, `
# @dynamic=boot
# @type=notatype
X=1
`, "boot key", "not a builtin type")
}

func TestBootViolationInternal(t *testing.T) {
	t.Parallel()
	bootViolation(t, `
# @dynamic=boot
# @internal
HIDDEN=1
`, "boot key", "@internal")
}

func TestBootViolationCurrentEnvFlag(t *testing.T) {
	// Root-form decorator (blank line after it): the flag is detected
	// by load and CurrentEnvFlag points at the boot key.
	dir := t.TempDir()
	writeSource(t, dir, ".env.schema", "# @currentEnv=$STAGE\n\n# @dynamic=boot\nSTAGE=\n")
	writeSource(t, dir, ".env", "")
	t.Setenv("STAGE", "prod")
	_, err := runFreezeOn(t, dir)
	if err == nil {
		t.Fatal("freeze succeeded, want schema error")
	}
	if !strings.Contains(err.Error(), "currentEnv") {
		t.Errorf("error %q missing currentEnv fragment", err.Error())
	}
}

func TestBootViolationCurrentEnvItemDecorator(t *testing.T) {
	// Item-bound decorator (no blank line): the flag item carries the
	// decorator itself — the freeze-side check catches it too.
	bootViolation(t, "# @currentEnv=$STAGE\n# @dynamic=boot\nSTAGE=\n", "currentEnv", "STAGE")
}

func TestBootViolationInvalidRequired(t *testing.T) {
	t.Parallel()
	bootViolation(t, `
# @dynamic=boot
# @required=maybe
X=1
`, "boot key", "@required")
}

func TestBootViolationEmptyDynamic(t *testing.T) {
	t.Parallel()
	bootViolation(t, `
# @dynamic=
X=1
`, "empty @dynamic value")
}

func TestContentHashMatchesFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	content := "A=hashme\n"
	writeSource(t, dir, ".env", content)
	res, err := runFreezeOn(t, dir)
	if err != nil {
		t.Fatalf("freeze run: %v", err)
	}
	if len(res.Doc.Sources) == 0 {
		t.Fatal("no sources recorded")
	}
	// sha256 of the known content, computed independently.
	sum := sha256Hex([]byte(content))
	if res.Doc.Sources[0].ContentHash != sum {
		t.Errorf("contentHash = %q, want %q", res.Doc.Sources[0].ContentHash, sum)
	}
}

func TestWriteFileModeAndAtomicity(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	target := filepath.Join(dir, "frozen")

	// Fresh write: content + mode 0600.
	if err := WriteFile(target, []byte("new")); err != nil {
		t.Fatalf("write: %v", err)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, want 0600", info.Mode().Perm())
	}
	data, _ := os.ReadFile(target)
	if string(data) != "new" {
		t.Errorf("content = %q, want new", data)
	}

	// Overwrite: old content replaced atomically, mode stays 0600.
	if err := WriteFile(target, []byte("newer")); err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	data, _ = os.ReadFile(target)
	if string(data) != "newer" {
		t.Errorf("content = %q, want newer", data)
	}

	// Failure (missing parent dir): error, no file, no temp leftovers.
	missing := filepath.Join(dir, "nope", "frozen")
	if err := WriteFile(missing, []byte("x")); err == nil {
		t.Fatal("write into missing dir succeeded, want error")
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Errorf("temp file left behind: %s", e.Name())
		}
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Errorf("target created despite failure: %v", err)
	}
}

// sha256Hex renders the sha256 hex digest in the document format.
func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// loadConfigForTest is a tiny helper for inspect-level tests.
func loadConfigForTest(t *testing.T, content string) *load.Config {
	t.Helper()
	dir := t.TempDir()
	writeSource(t, dir, ".env", content)
	cfg, err := load.Load(dir, load.LoadOptions{})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	return cfg
}

func TestInspectDynamicNonBoot(t *testing.T) {
	t.Parallel()
	cfg := loadConfigForTest(t, "# @dynamic=exec\ncmd=plain\nplain=1\n")
	insp, err := inspect(cfg)
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if !insp.dynamic["cmd"] {
		t.Error("cmd isDynamic = false, want true (any @dynamic)")
	}
	if insp.boots["cmd"] != nil {
		t.Error("cmd must not be a boot key (value != boot)")
	}
	if insp.dynamic["plain"] {
		t.Error("plain isDynamic = true, want false")
	}
}
