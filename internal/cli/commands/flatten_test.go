package commands

import (
	"bytes"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/load"
)

// flattenFixture writes the fixture files into a fresh project
// directory (proj/) inside a temp dir, chdirs into it and returns the
// project path. The temp dir's parent is available for fixtures that
// live OUTSIDE the project root (filepath.Dir(proj)).
func flattenFixture(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	proj := filepath.Join(dir, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatalf("mkdir project: %v", err)
	}
	for name, content := range files {
		path := filepath.Join(proj, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	t.Chdir(proj)
	return proj
}

// flattenCwd returns the current working directory (the fixture
// project), failing the test when it cannot be determined.
func flattenCwd(t *testing.T) string {
	t.Helper()
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	return cwd
}

// runFlattenCmd runs the flatten command through the full CLI stack;
// it returns exit code, stdout and stderr.
func runFlattenCmd(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(NewFlattenCommand(&outBuf, &errBuf))
	code = cli.New(reg).Run(append([]string{"flatten"}, args...), &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String()
}

// flattenReadTree reads dir recursively and maps every regular file's
// slash-separated path relative to dir to its content.
func flattenReadTree(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		out[filepath.ToSlash(rel)] = string(data)
		return nil
	})
	if err != nil {
		t.Fatalf("read tree %s: %v", dir, err)
	}
	return out
}

// flattenReadDirs lists the directories under dir (slash-separated,
// relative to dir), for the empty-mirror assertions.
func flattenReadDirs(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		if rel != "." {
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatalf("read dirs %s: %v", dir, err)
	}
	return out
}

// assertTree asserts the exact file layout+content of dir.
func assertTree(t *testing.T, dir string, want map[string]string) {
	t.Helper()
	got := flattenReadTree(t, dir)
	if !maps.Equal(got, want) {
		t.Errorf("tree of %s:\n got: %#v\nwant: %#v", dir, got, want)
	}
}

// TestFlattenOutputLayout covers the acceptance criterion "output
// layout": the graph files keep their project-root-relative structure
// under the out dir, and the flattened directory reloads through the
// load pipeline to the same key set.
func TestFlattenOutputLayout(t *testing.T) {
	schema := "# @import(./shared/base.env)\n\nROOT=1\n"
	proj := flattenFixture(t, map[string]string{
		".env.schema":        schema,
		".env":               "ENV=1\n",
		"shared/base.env":    "SHARED=1\n",
		"ignored/not-env.md": "nothing to do with env\n",
	})
	code, stdout, stderr := runFlattenCmd(t)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (reports ride on stderr)", stdout)
	}
	assertTree(t, filepath.Join(proj, ".env-flat"), map[string]string{
		".env.schema":     schema,
		".env":            "ENV=1\n",
		"shared/base.env": "SHARED=1\n",
	})

	// The flattened directory is a valid data source: loading it
	// reproduces the graph (keys from schema + .env + the import).
	cfg, err := load.Load(filepath.Join(proj, ".env-flat"), load.LoadOptions{})
	if err != nil {
		t.Fatalf("load flat dir: %v", err)
	}
	for _, key := range []string{"ROOT", "ENV", "SHARED"} {
		if cfg.Get(key) == nil {
			t.Errorf("flat reload: key %s missing (items: %v)", key, len(cfg.Items))
		}
	}
}

// TestFlattenRewritesExternalImports covers the acceptance criterion
// "import rewriting" for the mirror case: a file outside the project
// root is mirrored under .env-imports/ and the import path is rewritten
// to the mirror, so the graph still resolves within the out dir.
func TestFlattenRewritesExternalImports(t *testing.T) {
	proj := flattenFixture(t, map[string]string{
		".env": "# @import(../outside/.env)\n\nENV=1\n",
	})
	outside := filepath.Join(filepath.Dir(proj), "outside")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatalf("mkdir outside: %v", err)
	}
	if err := os.WriteFile(filepath.Join(outside, ".env"), []byte("OUTSIDE=1\n"), 0o644); err != nil {
		t.Fatalf("write outside .env: %v", err)
	}

	code, _, stderr := runFlattenCmd(t)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	assertTree(t, filepath.Join(proj, ".env-flat"), map[string]string{
		".env":                      "# @import(./.env-imports/outside/.env)\n\nENV=1\n",
		".env-imports/outside/.env": "OUTSIDE=1\n",
	})

	// The rewritten import resolves within the out dir.
	cfg, err := load.Load(filepath.Join(proj, ".env-flat"), load.LoadOptions{})
	if err != nil {
		t.Fatalf("load flat dir: %v", err)
	}
	for _, key := range []string{"ENV", "OUTSIDE"} {
		if cfg.Get(key) == nil {
			t.Errorf("flat reload: key %s missing", key)
		}
	}
}

// TestFlattenRewriteQuotesUnsafePaths pins the quoting rule: a rewritten
// path that is no longer safely bare (a space in the mirrored name) is
// quoted in the artifact, and the quoted form reloads.
func TestFlattenRewriteQuotesUnsafePaths(t *testing.T) {
	proj := flattenFixture(t, map[string]string{
		".env": "# @import(../outside dir/with space.env)\n\nENV=1\n",
	})
	outside := filepath.Join(filepath.Dir(proj), "outside dir")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatalf("mkdir outside: %v", err)
	}
	if err := os.WriteFile(filepath.Join(outside, "with space.env"), []byte("SPACED=1\n"), 0o644); err != nil {
		t.Fatalf("write outside file: %v", err)
	}

	code, _, stderr := runFlattenCmd(t)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	tree := flattenReadTree(t, filepath.Join(proj, ".env-flat"))
	want := "# @import(\"./.env-imports/outside dir/with space.env\")\n\nENV=1\n"
	if got := tree[".env"]; got != want {
		t.Errorf(".env rewrite:\n got: %q\nwant: %q", got, want)
	}
	cfg, err := load.Load(filepath.Join(proj, ".env-flat"), load.LoadOptions{})
	if err != nil {
		t.Fatalf("load flat dir: %v", err)
	}
	if cfg.Get("SPACED") == nil {
		t.Errorf("flat reload: key SPACED missing")
	}
}

// TestFlattenMissingImportWarns covers the acceptance criterion
// "missing files -> warning": a missing imported file is a warning (not
// a hard error, also WITHOUT allowMissing — flatten is deliberately
// more lenient than load), the import is left unchanged and the rest of
// the graph is still flattened.
func TestFlattenMissingImportWarns(t *testing.T) {
	schema := "# @import(./nope.env)\n# @import(./also-missing.env, allowMissing)\n\nROOT=1\n"
	proj := flattenFixture(t, map[string]string{
		".env.schema": schema,
		".env":        "ENV=1\n",
	})
	code, _, stderr := runFlattenCmd(t)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 — a missing import is a warning, not a hard error (stderr: %s)", code, stderr)
	}
	for _, want := range []string{"nope.env", "also-missing.env", "missing"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr missing %q:\n%s", want, stderr)
		}
	}
	// The unchanged schema (dead imports stay as written) and the .env
	// are still in the artifact.
	assertTree(t, filepath.Join(proj, ".env-flat"), map[string]string{
		".env.schema": schema,
		".env":        "ENV=1\n",
	})
}

// TestFlattenGitignoreHint covers the acceptance criterion "gitignoring
// hints": the run points at .gitignore and names the artifact.
func TestFlattenGitignoreHint(t *testing.T) {
	flattenFixture(t, map[string]string{".env": "ENV=1\n"})
	code, _, stderr := runFlattenCmd(t)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stderr, ".gitignore") {
		t.Errorf("stderr missing .gitignore hint:\n%s", stderr)
	}
	if !strings.Contains(stderr, `".env-flat/"`) {
		t.Errorf("stderr missing the artifact name in the hint:\n%s", stderr)
	}
}

// TestFlattenIncludeLocal covers the `.local` skip and its escape
// hatch: `.env.local` stays out of the artifact by default and rides
// along with --include-local.
func TestFlattenIncludeLocal(t *testing.T) {
	proj := flattenFixture(t, map[string]string{
		".env":       "ENV=1\n",
		".env.local": "LOCAL=1\n",
	})

	code, _, stderr := runFlattenCmd(t)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	assertTree(t, filepath.Join(proj, ".env-flat"), map[string]string{".env": "ENV=1\n"})
	cfg, err := load.Load(filepath.Join(proj, ".env-flat"), load.LoadOptions{})
	if err != nil {
		t.Fatalf("load flat dir: %v", err)
	}
	if cfg.Get("LOCAL") != nil {
		t.Errorf("default run included .env.local (LOCAL set)")
	}

	code, _, stderr = runFlattenCmd(t, "--include-local", "--out-dir", "out-with-local")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	assertTree(t, filepath.Join(proj, "out-with-local"), map[string]string{
		".env":       "ENV=1\n",
		".env.local": "LOCAL=1\n",
	})
	cfg, err = load.Load(filepath.Join(proj, "out-with-local"), load.LoadOptions{})
	if err != nil {
		t.Fatalf("load flat dir: %v", err)
	}
	if cfg.Get("LOCAL") == nil {
		t.Errorf("--include-local run dropped .env.local")
	}
}

// TestFlattenOutDir covers --out-dir: the artifact lands in the
// requested directory (created recursively), the default is untouched,
// and a second run into a non-empty directory is refused (stale
// artifacts would silently merge into a reload).
func TestFlattenOutDir(t *testing.T) {
	proj := flattenFixture(t, map[string]string{".env": "ENV=1\n"})

	code, _, stderr := runFlattenCmd(t, "--out-dir", "build/flat")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	assertTree(t, filepath.Join(proj, "build/flat"), map[string]string{".env": "ENV=1\n"})
	if _, err := os.Stat(filepath.Join(proj, ".env-flat")); !os.IsNotExist(err) {
		t.Errorf("default .env-flat was created despite --out-dir (err = %v)", err)
	}

	code, _, stderr = runFlattenCmd(t, "--out-dir", "build/flat")
	if code != 1 {
		t.Errorf("exit code = %d, want 1 (second run into a non-empty dir)", code)
	}
	if !strings.Contains(stderr, "not empty") {
		t.Errorf("stderr missing the non-empty refusal:\n%s", stderr)
	}
}

// TestFlattenDirectoryImport covers directory imports (`@import(dir/)`):
// the directory's base files join the graph, the edge keeps its trailing
// `/`, and `.local` base files follow the --include-local rule.
func TestFlattenDirectoryImport(t *testing.T) {
	env := "# @import(./cfg/)\n\nENV=1\n"
	proj := flattenFixture(t, map[string]string{
		".env":             env,
		"cfg/.env.schema":  "DIR_SCHEMA=1\n",
		"cfg/.env":         "DIR_ENV=1\n",
		"cfg/.env.local":   "DIR_LOCAL=1\n",
		"cfg/not-base.txt": "ignored\n",
	})

	code, _, stderr := runFlattenCmd(t)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	// The internal directory edge is structurally unchanged (the
	// relative layout is preserved), .env.local and non-base files
	// stay out.
	assertTree(t, filepath.Join(proj, ".env-flat"), map[string]string{
		".env":            env,
		"cfg/.env.schema": "DIR_SCHEMA=1\n",
		"cfg/.env":        "DIR_ENV=1\n",
	})
	cfg, err := load.Load(filepath.Join(proj, ".env-flat"), load.LoadOptions{})
	if err != nil {
		t.Fatalf("load flat dir: %v", err)
	}
	if cfg.Get("DIR_SCHEMA") == nil || cfg.Get("DIR_ENV") == nil {
		t.Errorf("flat reload: directory-import keys missing")
	}
	if cfg.Get("DIR_LOCAL") != nil {
		t.Errorf("default run included cfg/.env.local")
	}

	code, _, stderr = runFlattenCmd(t, "--include-local", "--out-dir", "with-local")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	assertTree(t, filepath.Join(proj, "with-local"), map[string]string{
		".env":            env,
		"cfg/.env.schema": "DIR_SCHEMA=1\n",
		"cfg/.env":        "DIR_ENV=1\n",
		"cfg/.env.local":  "DIR_LOCAL=1\n",
	})
}

// TestFlattenNoValueResolution pins the structural contract: values are
// copied verbatim — references, calls, expansions and non-ASCII text
// (German umlauts in the fixture) are neither resolved nor reformatted.
func TestFlattenNoValueResolution(t *testing.T) {
	env := "A=plain\n" +
		"B=$A\n" +
		"C=golock(\"local:abc\")\n" +
		"D=${MISSING:-fallback}\n" +
		"GREETING=\"Hallo öäü Straße\"\n"
	proj := flattenFixture(t, map[string]string{".env": env})

	code, _, stderr := runFlattenCmd(t)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	tree := flattenReadTree(t, filepath.Join(proj, ".env-flat"))
	if got := tree[".env"]; got != env {
		t.Errorf("values were not copied verbatim:\n got: %q\nwant: %q", got, env)
	}
}

// TestFlattenCycleWarns pins the cycle behaviour: a cycle is a warning
// (the walk terminates via the dedup), both files are in the artifact
// and the back edge is rewritten like any other edge.
func TestFlattenCycleWarns(t *testing.T) {
	flattenFixture(t, map[string]string{
		".env":        "# @import(./cycle-b.env)\n\nENV=1\n",
		"cycle-b.env": "# @import(./.env)\n\nB=1\n",
	})
	code, _, stderr := runFlattenCmd(t)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stderr, "cycle") {
		t.Errorf("stderr missing the cycle warning:\n%s", stderr)
	}
	// The tree assertion also proves the walk terminated: both files,
	// each once.
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	assertTree(t, filepath.Join(cwd, ".env-flat"), map[string]string{
		".env":        "# @import(./cycle-b.env)\n\nENV=1\n",
		"cycle-b.env": "# @import(./.env)\n\nB=1\n",
	})
}

// TestFlattenFileSource covers a single-file data source: only that
// file and its import graph are flattened (no base auto-load), rooted
// at the file's directory.
func TestFlattenFileSource(t *testing.T) {
	proj := flattenFixture(t, map[string]string{
		".env.schema":   "# @import(./sub/extra.env)\n\nROOT=1\n",
		".env":          "ENV=1\n",
		"sub/extra.env": "EXTRA=1\n",
	})
	code, _, stderr := runFlattenCmd(t, ".env.schema")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	// .env is NOT a base file of a file source: it stays out.
	assertTree(t, filepath.Join(proj, ".env-flat"), map[string]string{
		".env.schema":   "# @import(./sub/extra.env)\n\nROOT=1\n",
		"sub/extra.env": "EXTRA=1\n",
	})
	cfg, err := load.Load(filepath.Join(proj, ".env-flat"), load.LoadOptions{})
	if err != nil {
		t.Fatalf("load flat dir: %v", err)
	}
	if cfg.Get("ROOT") == nil || cfg.Get("EXTRA") == nil {
		t.Errorf("flat reload: file-source keys missing")
	}
	if cfg.Get("ENV") != nil {
		t.Errorf("flat reload: .env leaked into the file-source artifact")
	}
}

// TestFlattenEnabledFalseSkipsImport pins the structural enabled= gate:
// a literal `enabled=false` import stays out of the artifact (silently,
// like the load pipeline); a plain import rides along.
func TestFlattenEnabledFalseSkipsImport(t *testing.T) {
	proj := flattenFixture(t, map[string]string{
		".env":    "# @import(./off.env, enabled=false)\n# @import(./on.env)\n\nENV=1\n",
		"off.env": "OFF=1\n",
		"on.env":  "ON=1\n",
	})
	code, _, stderr := runFlattenCmd(t)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	assertTree(t, filepath.Join(proj, ".env-flat"), map[string]string{
		".env":   "# @import(./off.env, enabled=false)\n# @import(./on.env)\n\nENV=1\n",
		"on.env": "ON=1\n",
	})
}

// TestFlattenEmptyDirImportsMirrored pins the directory-mirror rule for
// directory imports that contribute no files: the mirror directory is
// created anyway, so the rewritten import still resolves on reload.
func TestFlattenEmptyDirImportsMirrored(t *testing.T) {
	proj := flattenFixture(t, map[string]string{
		".env":                 "# @import(./emptydir/)\n# @import(./onlylocal/)\n\nENV=1\n",
		"onlylocal/.env.local": "L=1\n",
	})
	if err := os.MkdirAll(filepath.Join(proj, "emptydir"), 0o755); err != nil {
		t.Fatalf("mkdir emptydir: %v", err)
	}

	code, _, stderr := runFlattenCmd(t)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	assertTree(t, filepath.Join(proj, ".env-flat"), map[string]string{".env": "# @import(./emptydir/)\n# @import(./onlylocal/)\n\nENV=1\n"})
	dirs := flattenReadDirs(t, filepath.Join(proj, ".env-flat"))
	for _, want := range []string{"emptydir", "onlylocal"} {
		found := slices.Contains(dirs, want)
		if !found {
			t.Errorf("mirror dir %s missing (dirs: %v)", want, dirs)
		}
	}
}

// TestFlattenRefusesRootOutDir pins the safety guard: flattening into
// the project root itself would overwrite the source graph.
func TestFlattenRefusesRootOutDir(t *testing.T) {
	flattenFixture(t, map[string]string{".env": "ENV=1\n"})
	code, _, stderr := runFlattenCmd(t, "--out-dir", ".")
	if code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	if !strings.Contains(stderr, "project root") {
		t.Errorf("stderr missing the root refusal:\n%s", stderr)
	}
}

// TestFlattenLocalViaSymlinkSkipped covers the canonical-name `.local`
// gate: a `.local` file reached through a symlink (base auto-load via
// `.env` -> `.env.local`, or an explicit `@import` alias resolving to
// `secrets.local`) stays out of the artifact without --include-local
// and is warned about; with --include-local it rides along.
func TestFlattenLocalViaSymlinkSkipped(t *testing.T) {
	t.Run("base auto-load", func(t *testing.T) {
		flattenFixture(t, map[string]string{
			".env.local": "LOCAL=1\n",
		})
		if err := os.Symlink(".env.local", filepath.Join(flattenCwd(t), ".env")); err != nil {
			t.Fatalf("symlink .env -> .env.local: %v", err)
		}

		code, _, stderr := runFlattenCmd(t)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
		}
		if !strings.Contains(stderr, ".local file skipped") {
			t.Errorf("stderr missing the .local skip warning:\n%s", stderr)
		}
		tree := flattenReadTree(t, filepath.Join(flattenCwd(t), ".env-flat"))
		if _, ok := tree[".env.local"]; ok {
			t.Errorf("symlink-resolved .env.local leaked into the artifact: %#v", tree)
		}

		code, _, stderr = runFlattenCmd(t, "--include-local", "--out-dir", "with-local")
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
		}
		cfg, err := load.Load(filepath.Join(flattenCwd(t), "with-local"), load.LoadOptions{})
		if err != nil {
			t.Fatalf("load flat dir: %v", err)
		}
		if cfg.Get("LOCAL") == nil {
			t.Errorf("--include-local run dropped the symlinked .local file")
		}
	})

	t.Run("explicit alias", func(t *testing.T) {
		proj := flattenFixture(t, map[string]string{
			".env":          "# @import(./alias)\n\nENV=1\n",
			"secrets.local": "SECRET=1\n",
		})
		if err := os.Symlink("secrets.local", filepath.Join(proj, "alias")); err != nil {
			t.Fatalf("symlink alias -> secrets.local: %v", err)
		}

		code, _, stderr := runFlattenCmd(t)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
		}
		if !strings.Contains(stderr, ".local file skipped") {
			t.Errorf("stderr missing the .local skip warning:\n%s", stderr)
		}
		assertTree(t, filepath.Join(proj, ".env-flat"), map[string]string{
			".env": "# @import(./alias)\n\nENV=1\n",
		})
		// The skipped import is left unchanged (the artifact behaves
		// like the source: the alias target is absent there too), so no
		// reload equivalence is asserted here — the tree proves the
		// symlink-resolved secrets.local did not leak.

		code, _, stderr = runFlattenCmd(t, "--include-local", "--out-dir", "with-local")
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
		}
		cfg, err := load.Load(filepath.Join(proj, "with-local"), load.LoadOptions{})
		if err != nil {
			t.Fatalf("load flat dir: %v", err)
		}
		if cfg.Get("SECRET") == nil {
			t.Errorf("--include-local run dropped the symlinked .local import")
		}
	})
}

// TestFlattenSymlinkedBaseFileKeepsSlot covers the base-file name slot:
// a symlinked base file (`.env` -> an in-root target, or an imported
// directory's `.env` -> an in-root target) keeps its slot name in the
// artifact, so a reload by base-file name finds the same keys.
func TestFlattenSymlinkedBaseFileKeepsSlot(t *testing.T) {
	t.Run("root base file", func(t *testing.T) {
		proj := flattenFixture(t, map[string]string{
			"prod/base.env": "BASE=1\n",
		})
		if err := os.Symlink("prod/base.env", filepath.Join(proj, ".env")); err != nil {
			t.Fatalf("symlink .env -> prod/base.env: %v", err)
		}

		code, _, stderr := runFlattenCmd(t)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
		}
		// The `.env` slot survives; the target's own name is NOT
		// duplicated into the artifact.
		assertTree(t, filepath.Join(proj, ".env-flat"), map[string]string{
			".env": "BASE=1\n",
		})
		cfg, err := load.Load(filepath.Join(proj, ".env-flat"), load.LoadOptions{})
		if err != nil {
			t.Fatalf("load flat dir: %v", err)
		}
		if cfg.Get("BASE") == nil {
			t.Errorf("flat reload: key BASE missing (slot name lost)")
		}
	})

	t.Run("imported dir base file", func(t *testing.T) {
		proj := flattenFixture(t, map[string]string{
			".env":       "# @import(./cfg/)\n\nENV=1\n",
			"prod/d.env": "DIR_BASE=1\n",
		})
		if err := os.MkdirAll(filepath.Join(proj, "cfg"), 0o755); err != nil {
			t.Fatalf("mkdir cfg: %v", err)
		}
		if err := os.Symlink("../prod/d.env", filepath.Join(proj, "cfg", ".env")); err != nil {
			t.Fatalf("symlink cfg/.env -> ../prod/d.env: %v", err)
		}

		code, _, stderr := runFlattenCmd(t)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
		}
		assertTree(t, filepath.Join(proj, ".env-flat"), map[string]string{
			".env":     "# @import(./cfg/)\n\nENV=1\n",
			"cfg/.env": "DIR_BASE=1\n",
		})
		cfg, err := load.Load(filepath.Join(proj, ".env-flat"), load.LoadOptions{})
		if err != nil {
			t.Fatalf("load flat dir: %v", err)
		}
		if cfg.Get("ENV") == nil || cfg.Get("DIR_BASE") == nil {
			t.Errorf("flat reload: imported-dir base file keys missing")
		}
	})
}

// TestFlattenCommonAncestorRootCase pins the root case of the mirror
// mapping: a file whose only common component with the root is the
// empty leading element (e.g. root /x/proj, file /f) mirrors at its
// root-relative path, exactly like the filesystem root "/" ancestor
// would give.
func TestFlattenCommonAncestorRootCase(t *testing.T) {
	for _, tc := range []struct {
		name string
		a, b string
		want string
	}{
		{"root vs top-level file", "/x/proj", "/f", "/"},
		{"shared parent", "/x/proj", "/x/f", "/x"},
		{"disjoint trees", "/x/proj", "/y/f", "/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := flattenCommonAncestor(tc.a, tc.b); got != tc.want {
				t.Errorf("flattenCommonAncestor(%q, %q) = %q, want %q", tc.a, tc.b, got, tc.want)
			}
		})
	}
}

// TestFlattenRefusesSymlinkedRootOutDir pins the canonical root-refusal
// guard: an --out-dir that resolves (through a symlink) to the project
// root is refused as the root, not merely as a non-empty directory.
func TestFlattenRefusesSymlinkedRootOutDir(t *testing.T) {
	proj := flattenFixture(t, map[string]string{".env": "ENV=1\n"})
	if err := os.Symlink(proj, filepath.Join(proj, "flat-link")); err != nil {
		t.Fatalf("symlink flat-link -> project root: %v", err)
	}
	code, _, stderr := runFlattenCmd(t, "--out-dir", "flat-link")
	if code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	if !strings.Contains(stderr, "project root") {
		t.Errorf("stderr missing the root refusal (got the non-empty fallback?):\n%s", stderr)
	}
}
