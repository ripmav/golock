package commands

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// WP E7S2 (scan --install-hook) tests. The acceptance criteria need
// the real git resolution (core.hooksPath, worktrees), so the install
// flows run against hand-built git repositories in t.TempDir() (no
// network); the block rendering and the file handling are unit-tested
// without git.

// hookGitFixture builds a real git repository fixture (init + identity
// + one empty commit, the worktree tests branch off it) and chdirs
// into it. It skips when git is not available.
func hookGitFixture(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not available:", err)
	}
	dir := t.TempDir()
	hookGitCmd(t, dir, "init", "-q", ".")
	hookGitCmd(t, dir, "config", "user.email", "test@example.com")
	hookGitCmd(t, dir, "config", "user.name", "golock-test")
	hookGitCmd(t, dir, "commit", "-q", "--allow-empty", "-m", "init")
	t.Chdir(dir)
	return dir
}

// hookGitCmd runs git in dir and fails the test on error.
func hookGitCmd(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v (%s)", strings.Join(args, " "), err, out)
	}
	return string(out)
}

// hookBuildGolockBin builds the golock binary the end-to-end hook tests
// need on PATH (the installed hook runs the real binary) and puts its
// directory first on PATH. It skips when the go toolchain is
// unavailable: a host without the go binary (a cross-built test binary,
// a runtime-only CI image) cannot run the hook end-to-end — the feature
// is untestable there, not broken (bug round 1, finding 3; same posture
// as the git-missing skips). Call it BEFORE the fixture chdir: the
// build runs in the test's working directory.
func hookBuildGolockBin(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("the go toolchain is not available:", err)
	}
	binDir := t.TempDir()
	bin := filepath.Join(binDir, "golock")
	build := exec.Command("go", "build", "-o", bin, "github.com/ripmav/golock/cmd/golock")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the golock binary for the hook: %v (%s)", err, out)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// hookRealPath resolves symlinks (t.TempDir() may live under a linked
// path) so the expected hook paths compare against what git prints.
func hookRealPath(t *testing.T, path string) string {
	t.Helper()
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatalf("resolve %s: %v", path, err)
	}
	return resolved
}

// hookReadFile reads a file or fails the test.
func hookReadFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

// hookIsExecutable reports whether the file carries an executable bit.
func hookIsExecutable(t *testing.T, path string) bool {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	return info.Mode().Perm()&0o111 != 0
}

func TestWriteHookFile(t *testing.T) {
	block := renderHookBlock(hookPackageManager{})

	t.Run("create: missing file (and directory) get shebang + block", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "hooks", "pre-commit")
		status, err := writeHookFile(path, block)
		if err != nil {
			t.Fatalf("writeHookFile: %v", err)
		}
		if status != hookCreated {
			t.Errorf("status = %q, want %q", status, hookCreated)
		}
		if got := hookReadFile(t, path); got != hookShebang+block {
			t.Errorf("content = %q, want shebang + block", got)
		}
		if !hookIsExecutable(t, path) {
			t.Error("the created hook is not executable")
		}
	})

	t.Run("append: existing content is preserved, exec bit repaired", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "pre-commit")
		original := "#!/bin/sh\necho 'existing hook'\n"
		if err := os.WriteFile(path, []byte(original), 0o644); err != nil {
			t.Fatalf("write original: %v", err)
		}
		status, err := writeHookFile(path, block)
		if err != nil {
			t.Fatalf("writeHookFile: %v", err)
		}
		if status != hookAppended {
			t.Errorf("status = %q, want %q", status, hookAppended)
		}
		got := hookReadFile(t, path)
		if !strings.HasPrefix(got, original+"\n") {
			t.Errorf("the existing content was not preserved as a prefix:\n%q", got)
		}
		if strings.Count(got, hookMarkerBegin) != 1 {
			t.Errorf("marker appears %d times, want 1:\n%s", strings.Count(got, hookMarkerBegin), got)
		}
		if !hookIsExecutable(t, path) {
			t.Error("appending did not repair the missing executable bit")
		}
	})

	t.Run("append: a file without trailing newline keeps its content", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "pre-commit")
		if err := os.WriteFile(path, []byte("abc"), 0o644); err != nil {
			t.Fatalf("write original: %v", err)
		}
		if _, err := writeHookFile(path, block); err != nil {
			t.Fatalf("writeHookFile: %v", err)
		}
		if got := hookReadFile(t, path); !strings.HasPrefix(got, "abc\n\n") {
			t.Errorf("content = %q, want the original plus a newline boundary", got)
		}
	})

	t.Run("append: an empty file gets the block without a blank lead", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "pre-commit")
		if err := os.WriteFile(path, nil, 0o644); err != nil {
			t.Fatalf("write original: %v", err)
		}
		if _, err := writeHookFile(path, block); err != nil {
			t.Fatalf("writeHookFile: %v", err)
		}
		if got := hookReadFile(t, path); got != block {
			t.Errorf("content = %q, want exactly the block", got)
		}
	})

	t.Run("already installed: unchanged, exec bit still repaired", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "pre-commit")
		if _, err := writeHookFile(path, block); err != nil {
			t.Fatalf("first writeHookFile: %v", err)
		}
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatalf("chmod: %v", err)
		}
		first := hookReadFile(t, path)
		status, err := writeHookFile(path, block)
		if err != nil {
			t.Fatalf("second writeHookFile: %v", err)
		}
		if status != hookUnchanged {
			t.Errorf("status = %q, want %q", status, hookUnchanged)
		}
		if got := hookReadFile(t, path); got != first {
			t.Errorf("the hook changed on the idempotent install:\n%q\n%q", first, got)
		}
		if !hookIsExecutable(t, path) {
			t.Error("the idempotent install did not repair the missing executable bit")
		}
	})
}

func TestRenderHookBlock(t *testing.T) {
	block := renderHookBlock(hookPackageManager{})
	if !strings.HasPrefix(block, hookMarkerBegin+"\n") || !strings.HasSuffix(block, hookMarkerEnd+"\n") {
		t.Errorf("block lacks the stable markers:\n%s", block)
	}
	if !strings.Contains(block, hookScanCommand+"\n") {
		t.Errorf("block lacks the scan command:\n%s", block)
	}
	if strings.Contains(block, "managed with") {
		t.Errorf("block carries a package-manager note without a lockfile:\n%s", block)
	}

	pm := hookPackageManager{runner: "pnpm", invocation: "pnpm exec", lockfile: "pnpm-lock.yaml"}
	withNote := renderHookBlock(pm)
	for _, want := range []string{"pnpm exec", "pnpm-lock.yaml", "standalone binary", "npm package"} {
		if !strings.Contains(withNote, want) {
			t.Errorf("block lacks %q:\n%s", want, withNote)
		}
	}
	if !strings.Contains(withNote, hookScanCommand+"\n") {
		t.Errorf("the note displaced the scan command:\n%s", withNote)
	}
}

func TestDetectHookPackageManager(t *testing.T) {
	tests := []struct {
		lockfile   string
		runner     string
		invocation string
	}{
		{lockfile: "pnpm-lock.yaml", runner: "pnpm", invocation: "pnpm exec"},
		{lockfile: "package-lock.json", runner: "npm", invocation: "npx"},
		{lockfile: "yarn.lock", runner: "yarn", invocation: "yarn"},
		{lockfile: "bun.lockb", runner: "bun", invocation: "bun x"},
		{lockfile: "bun.lock", runner: "bun", invocation: "bun x"},
	}
	for _, tt := range tests {
		t.Run(tt.lockfile, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, tt.lockfile), []byte("lock\n"), 0o644); err != nil {
				t.Fatalf("write lockfile: %v", err)
			}
			pm := detectHookPackageManager(root)
			if pm.runner != tt.runner || pm.invocation != tt.invocation || pm.lockfile != tt.lockfile {
				t.Errorf("detect = %+v, want %s/%s/%s", pm, tt.runner, tt.invocation, tt.lockfile)
			}
		})
	}
	t.Run("no lockfile", func(t *testing.T) {
		if pm := detectHookPackageManager(t.TempDir()); pm.detected() {
			t.Errorf("detect = %+v, want none", pm)
		}
	})
}

func TestDetectHookTool(t *testing.T) {
	tests := []struct {
		name string
		// mkdir creates a directory, write creates a file ("" = neither).
		mkdir string
		write string
		want  hookTool
		ok    bool
	}{
		{name: "husky directory", mkdir: ".husky", want: hookTool{name: "husky", evidence: ".husky/"}, ok: true},
		{name: "lefthook.yml", write: "lefthook.yml", want: hookTool{name: "lefthook", evidence: "lefthook.yml"}, ok: true},
		{name: ".lefthook.yml", write: ".lefthook.yml", want: hookTool{name: "lefthook", evidence: ".lefthook.yml"}, ok: true},
		{name: "a .husky FILE is not husky", write: ".husky", ok: false},
		{name: "nothing detected", ok: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			if tt.mkdir != "" {
				if err := os.Mkdir(filepath.Join(root, tt.mkdir), 0o755); err != nil {
					t.Fatalf("mkdir: %v", err)
				}
			}
			if tt.write != "" {
				if err := os.WriteFile(filepath.Join(root, tt.write), []byte("x\n"), 0o644); err != nil {
					t.Fatalf("write: %v", err)
				}
			}
			got, ok := detectHookTool(root)
			if ok != tt.ok || (ok && got != tt.want) {
				t.Errorf("detect = %+v (ok=%v), want %+v (ok=%v)", got, ok, tt.want, tt.ok)
			}
		})
	}
}

func TestIndentHookBlock(t *testing.T) {
	if got := indentHookBlock("a\nb\n"); got != "  a\n  b" {
		t.Errorf("indent = %q, want %q", got, "  a\n  b")
	}
}

func TestScanInstallHookCreatesHook(t *testing.T) {
	dir := hookGitFixture(t)
	code, stdout, stderr, _ := runScanCmd(t, scanTestEnv(), "scan", "--install-hook")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	path := filepath.Join(dir, ".git", "hooks", "pre-commit")
	content := hookReadFile(t, path)
	if !strings.HasPrefix(content, hookShebang) {
		t.Errorf("hook lacks the shebang:\n%s", content)
	}
	if strings.Count(content, hookMarkerBegin) != 1 || strings.Count(content, hookMarkerEnd) != 1 {
		t.Errorf("hook markers not exactly once:\n%s", content)
	}
	if !strings.Contains(content, hookScanCommand) {
		t.Errorf("hook lacks %q:\n%s", hookScanCommand, content)
	}
	if !hookIsExecutable(t, path) {
		t.Error("the installed hook is not executable")
	}
	if !strings.Contains(stdout, "created pre-commit hook") {
		t.Errorf("stdout = %q, want the creation report", stdout)
	}
	if !strings.Contains(stdout, hookScanCommand) {
		t.Errorf("stdout = %q, want the hook command hint", stdout)
	}
}

func TestScanInstallHookIdempotent(t *testing.T) {
	dir := hookGitFixture(t)
	path := filepath.Join(dir, ".git", "hooks", "pre-commit")

	code, _, stderr, _ := runScanCmd(t, scanTestEnv(), "scan", "--install-hook")
	if code != 0 {
		t.Fatalf("first install: exit code = %d (stderr: %s)", code, stderr)
	}
	first := hookReadFile(t, path)

	code, stdout, stderr, _ := runScanCmd(t, scanTestEnv(), "scan", "--install-hook")
	if code != 0 {
		t.Fatalf("second install: exit code = %d (stderr: %s)", code, stderr)
	}
	if strings.Count(first, hookMarkerBegin) != 1 {
		t.Fatalf("first install wrote %d golock blocks, want 1:\n%s", strings.Count(first, hookMarkerBegin), first)
	}
	if got := hookReadFile(t, path); got != first {
		t.Errorf("the second install changed the hook:\n%s\n%s", first, got)
	}
	if !strings.Contains(stdout, "already installed") {
		t.Errorf("stdout = %q, want the already-installed report", stdout)
	}
}

func TestScanInstallHookAppendsToExistingHook(t *testing.T) {
	dir := hookGitFixture(t)
	path := filepath.Join(dir, ".git", "hooks", "pre-commit")
	original := "#!/bin/sh\necho 'existing hook ran'\n"
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatalf("write original hook: %v", err)
	}

	code, stdout, stderr, _ := runScanCmd(t, scanTestEnv(), "scan", "--install-hook")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	got := hookReadFile(t, path)
	if !strings.HasPrefix(got, original) {
		t.Errorf("the existing hook was clobbered:\n%s", got)
	}
	if strings.Count(got, hookMarkerBegin) != 1 {
		t.Errorf("the golock block is not exactly once:\n%s", got)
	}
	if !hookIsExecutable(t, path) {
		t.Error("the appended hook is not executable")
	}
	if !strings.Contains(stdout, "appended the golock block") {
		t.Errorf("stdout = %q, want the append report", stdout)
	}

	// Installing again on top of the appended block stays idempotent.
	code, _, _, _ = runScanCmd(t, scanTestEnv(), "scan", "--install-hook")
	if code != 0 {
		t.Fatalf("third install: exit code = %d", code)
	}
	if got2 := hookReadFile(t, path); got2 != got {
		t.Errorf("the third install changed the hook:\n%s\n%s", got, got2)
	}
}

func TestScanInstallHookPackageManagerNote(t *testing.T) {
	t.Run("a Node lockfile adds the invocation note to hook and report", func(t *testing.T) {
		dir := hookGitFixture(t)
		if err := os.WriteFile(filepath.Join(dir, "pnpm-lock.yaml"), []byte("lockfileVersion: '9.0'\n"), 0o644); err != nil {
			t.Fatalf("write lockfile: %v", err)
		}
		code, stdout, stderr, _ := runScanCmd(t, scanTestEnv(), "scan", "--install-hook")
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
		}
		content := hookReadFile(t, filepath.Join(dir, ".git", "hooks", "pre-commit"))
		for _, want := range []string{"pnpm exec", "pnpm-lock.yaml", "standalone binary"} {
			if !strings.Contains(content, want) {
				t.Errorf("hook lacks %q:\n%s", want, content)
			}
		}
		if !strings.Contains(stdout, "note:") || !strings.Contains(stdout, "pnpm exec") {
			t.Errorf("stdout = %q, want the package-manager note", stdout)
		}
	})

	t.Run("no lockfile: no note", func(t *testing.T) {
		dir := hookGitFixture(t)
		code, stdout, stderr, _ := runScanCmd(t, scanTestEnv(), "scan", "--install-hook")
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
		}
		content := hookReadFile(t, filepath.Join(dir, ".git", "hooks", "pre-commit"))
		if strings.Contains(content, "managed with") || strings.Contains(stdout, "note:") {
			t.Errorf("hook/report carries a package-manager note without a lockfile:\n%s\n%s", content, stdout)
		}
	})
}

func TestScanInstallHookHonorsHooksPath(t *testing.T) {
	dir := hookGitFixture(t)
	// A RELATIVE core.hooksPath (git resolves it against the repo
	// top-level); the directory does not exist yet — the install
	// creates it.
	hookGitCmd(t, dir, "config", "core.hooksPath", "githooks")
	code, stdout, stderr, _ := runScanCmd(t, scanTestEnv(), "scan", "--install-hook")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	custom := filepath.Join(hookRealPath(t, dir), "githooks", "pre-commit")
	content := hookReadFile(t, custom)
	if strings.Count(content, hookMarkerBegin) != 1 || !strings.Contains(content, hookScanCommand) {
		t.Errorf("hook at core.hooksPath lacks the golock block:\n%s", content)
	}
	if _, err := os.Lstat(filepath.Join(dir, ".git", "hooks", "pre-commit")); err == nil {
		t.Error("a hook was written into .git/hooks despite core.hooksPath")
	}
	if !strings.Contains(stdout, filepath.Join("githooks", "pre-commit")) {
		t.Errorf("stdout = %q, want the custom hooks path", stdout)
	}
}

func TestScanInstallHookWorktree(t *testing.T) {
	dir := hookGitFixture(t)
	// A linked worktree: .git is a FILE with a `gitdir:` pointer; the
	// hooks live in the COMMON dir (git resolves this itself).
	wtParent := t.TempDir()
	wt := filepath.Join(wtParent, "linked")
	hookGitCmd(t, dir, "worktree", "add", "-q", wt, "-b", "hook-wt")
	t.Chdir(wt)

	gitInfo, err := os.Stat(filepath.Join(wt, ".git"))
	if err != nil {
		t.Fatalf("stat worktree .git: %v", err)
	}
	if gitInfo.IsDir() {
		t.Fatal("fixture broken: the worktree .git is a directory")
	}

	code, stdout, stderr, _ := runScanCmd(t, scanTestEnv(), "scan", "--install-hook")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	common := filepath.Join(hookRealPath(t, dir), ".git", "hooks", "pre-commit")
	content := hookReadFile(t, common)
	if strings.Count(content, hookMarkerBegin) != 1 || !strings.Contains(content, hookScanCommand) {
		t.Errorf("the common-dir hook lacks the golock block:\n%s", content)
	}
	if _, err := os.Lstat(filepath.Join(wt, ".git", "hooks", "pre-commit")); err == nil {
		t.Error("a hook was written under the worktree .git pointer path")
	}
	if !strings.Contains(stdout, filepath.Join(".git", "hooks", "pre-commit")) {
		t.Errorf("stdout = %q, want the common-dir hooks path", stdout)
	}
}

func TestScanInstallHookHuskyLefthook(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, dir string)
		want  []string // stdout fragments
	}{
		{
			name: "husky: instructions, no hook written",
			setup: func(t *testing.T, dir string) {
				if err := os.Mkdir(filepath.Join(dir, ".husky"), 0o755); err != nil {
					t.Fatalf("mkdir .husky: %v", err)
				}
			},
			want: []string{"husky detected", ".husky/pre-commit", hookMarkerBegin, hookScanCommand},
		},
		{
			name: "lefthook.yml: instructions, no hook written",
			setup: func(t *testing.T, dir string) {
				if err := os.WriteFile(filepath.Join(dir, "lefthook.yml"), []byte("pre-commit:\n  commands: {}\n"), 0o644); err != nil {
					t.Fatalf("write lefthook.yml: %v", err)
				}
			},
			want: []string{"lefthook detected", "lefthook.yml", "pre-commit:", "run: " + hookScanCommand},
		},
		{
			name: ".lefthook.yml: instructions, no hook written",
			setup: func(t *testing.T, dir string) {
				if err := os.WriteFile(filepath.Join(dir, ".lefthook.yml"), []byte("pre-commit: {}\n"), 0o644); err != nil {
					t.Fatalf("write .lefthook.yml: %v", err)
				}
			},
			want: []string{"lefthook detected", ".lefthook.yml", "run: " + hookScanCommand},
		},
		{
			name: "husky + pnpm lockfile: the instructions carry the note",
			setup: func(t *testing.T, dir string) {
				if err := os.Mkdir(filepath.Join(dir, ".husky"), 0o755); err != nil {
					t.Fatalf("mkdir .husky: %v", err)
				}
				if err := os.WriteFile(filepath.Join(dir, "pnpm-lock.yaml"), []byte("lock\n"), 0o644); err != nil {
					t.Fatalf("write lockfile: %v", err)
				}
			},
			want: []string{"husky detected", "pnpm exec", "pnpm-lock.yaml"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := hookGitFixture(t)
			tt.setup(t, dir)
			code, stdout, stderr, _ := runScanCmd(t, scanTestEnv(), "scan", "--install-hook")
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (instructions are a success) (stderr: %s)", code, stderr)
			}
			for _, want := range tt.want {
				if !strings.Contains(stdout, want) {
					t.Errorf("stdout lacks %q:\n%s", want, stdout)
				}
			}
			if _, err := os.Lstat(filepath.Join(dir, ".git", "hooks", "pre-commit")); err == nil {
				t.Error("a hook was written despite the detected hook tool")
			}
		})
	}
}

func TestScanInstallHookMutuallyExclusive(t *testing.T) {
	// --install-hook is a distinct action: the selection flags would be
	// silently ignored — the combination is rejected (same posture as
	// the E7S1 selection conflicts). The rejection happens before any
	// git call, so the fixture needs no repository.
	tests := []struct {
		name string
		args []string
	}{
		{name: "with --staged", args: []string{"scan", "--install-hook", "--staged"}},
		{name: "with --include-ignored", args: []string{"scan", "--install-hook", "--include-ignored"}},
		{name: "with a PATH argument", args: []string{"scan", "--install-hook", "src"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scanProject(t, "API_TOKEN="+scanSecretValue+"\n", nil)
			code, _, stderr, _ := runScanCmd(t, scanTestEnv(), tt.args...)
			if code != 1 {
				t.Errorf("exit code = %d, want 1", code)
			}
			if !strings.Contains(stderr, "cannot be combined") {
				t.Errorf("stderr = %q, want the mutual-exclusion error", stderr)
			}
		})
	}
}

func TestScanInstallHookNotARepo(t *testing.T) {
	// Without a repository there is nothing to install into: a hard
	// error naming the way out (no silent fallback).
	dir := t.TempDir()
	t.Chdir(dir)
	code, _, stderr, _ := runScanCmd(t, scanTestEnv(), "scan", "--install-hook")
	if code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	if !strings.Contains(stderr, "git repository") {
		t.Errorf("stderr = %q, want the not-a-repository hint", stderr)
	}
}

func TestScanInstallHookBlocksCommitEndToEnd(t *testing.T) {
	// The whole promise in one run: with the hook installed, a commit
	// whose staged files leak a resolved sensitive value is BLOCKED
	// (the hook runs `golock scan --staged`, exit 1 => commit fails);
	// a clean staged set commits. The hook needs the real binary on
	// PATH, so the test builds it once (skipped without the go
	// toolchain — see hookBuildGolockBin).
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not available:", err)
	}
	hookBuildGolockBin(t)

	dir := hookGitFixture(t)
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("API_TOKEN="+scanSecretValue+"\n"), 0o644); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	code, _, stderr, _ := runScanCmd(t, scanTestEnv(), "scan", "--install-hook")
	if code != 0 {
		t.Fatalf("install: exit code = %d (stderr: %s)", code, stderr)
	}

	head := hookGitCmd(t, dir, "rev-parse", "HEAD")

	// A staged leak blocks the commit.
	if err := os.WriteFile(filepath.Join(dir, "leak.txt"), []byte("leak "+scanSecretValue+"\n"), 0o644); err != nil {
		t.Fatalf("write leak.txt: %v", err)
	}
	hookGitCmd(t, dir, "add", "leak.txt")
	cmd := exec.Command("git", "commit", "-m", "leaky commit")
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("the leaky commit was NOT blocked:\n%s", out)
	}
	for _, want := range []string{"API_TOKEN", "leak.txt"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("the commit output lacks %q:\n%s", want, out)
		}
	}
	if got := hookGitCmd(t, dir, "rev-parse", "HEAD"); got != head {
		t.Errorf("HEAD moved (%s -> %s) despite the blocked commit", head, got)
	}

	// The same file cleaned up commits (the hook does not block clean
	// staged sets).
	if err := os.WriteFile(filepath.Join(dir, "leak.txt"), []byte("clean content\n"), 0o644); err != nil {
		t.Fatalf("rewrite leak.txt: %v", err)
	}
	hookGitCmd(t, dir, "add", "leak.txt")
	cmd = exec.Command("git", "commit", "-m", "clean commit")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the clean commit was blocked: %v (%s)", err, out)
	}
	if got := hookGitCmd(t, dir, "rev-parse", "HEAD"); got == head {
		t.Error("HEAD did not move on the clean commit")
	}
}

func TestScanInstallHookBlocksCommitWithWorkingTreeDrift(t *testing.T) {
	// Bug round 1, finding 1 (MED), end to end: the hook's promise —
	// "exit 1 blocks the commit" — must hold when the working tree
	// DIVERGES from the index after `git add`. The gate scans the
	// staged bytes, so a secret staged and then cleaned or removed
	// WITHOUT re-staging still blocks the commit (the old working-tree
	// read let the staged secret land).
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not available:", err)
	}
	hookBuildGolockBin(t)

	dir := hookGitFixture(t)
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	write(".env", "API_TOKEN="+scanSecretValue+"\n")
	code, _, stderr, _ := runScanCmd(t, scanTestEnv(), "scan", "--install-hook")
	if code != 0 {
		t.Fatalf("install: exit code = %d (stderr: %s)", code, stderr)
	}

	head := hookGitCmd(t, dir, "rev-parse", "HEAD")
	commit := func(msg string) (string, error) {
		cmd := exec.Command("git", "commit", "-m", msg)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	// (a) Stage a secret, then clean the working-tree copy WITHOUT
	// re-staging: the commit would record the staged secret.
	write("leak.txt", "leak "+scanSecretValue+"\n")
	hookGitCmd(t, dir, "add", "leak.txt")
	write("leak.txt", "clean content\n")
	out, err := commit("drifted secret")
	if err == nil {
		t.Fatalf("the drifted staged secret was NOT blocked:\n%s", out)
	}
	for _, want := range []string{"API_TOKEN", "leak.txt"} {
		if !strings.Contains(out, want) {
			t.Errorf("the commit output lacks %q:\n%s", want, out)
		}
	}
	if got := hookGitCmd(t, dir, "rev-parse", "HEAD"); got != head {
		t.Errorf("HEAD moved (%s -> %s) despite the blocked commit", head, got)
	}

	// (b) `git add secret.txt && rm secret.txt`: the staged-added file
	// is gone from the working tree, but the commit creates it from the
	// index — with the secret.
	write("secret.txt", "secret "+scanSecretValue+"\n")
	hookGitCmd(t, dir, "add", "secret.txt")
	if err := os.Remove(filepath.Join(dir, "secret.txt")); err != nil {
		t.Fatalf("remove secret.txt: %v", err)
	}
	out, err = commit("added-then-removed secret")
	if err == nil {
		t.Fatalf("the added-then-removed staged secret was NOT blocked:\n%s", out)
	}
	if !strings.Contains(out, "secret.txt") {
		t.Errorf("the commit output lacks %q:\n%s", "secret.txt", out)
	}
	if got := hookGitCmd(t, dir, "rev-parse", "HEAD"); got != head {
		t.Errorf("HEAD moved (%s -> %s) despite the blocked commit", head, got)
	}

	// Control: with the staged content itself clean, the commit lands —
	// the gate scans the staged bytes, it does not over-block legitimate
	// partial staging (the reviewer's `git add -p` concern).
	if err := os.WriteFile(filepath.Join(dir, "leak.txt"), []byte("clean content\n"), 0o644); err != nil {
		t.Fatalf("rewrite leak.txt: %v", err)
	}
	hookGitCmd(t, dir, "add", "leak.txt")
	hookGitCmd(t, dir, "rm", "--cached", "-q", "secret.txt")
	out, err = commit("clean staged set")
	if err != nil {
		t.Fatalf("the clean staged commit was blocked: %v (%s)", err, out)
	}
	if got := hookGitCmd(t, dir, "rev-parse", "HEAD"); got == head {
		t.Error("HEAD did not move on the clean commit")
	}
}

func TestWriteHookFileAppendIsAtomic(t *testing.T) {
	// Bug round 1, finding 2 (LOW): the append must not rewrite the
	// existing hook in place (truncate+write). The rewrite goes through
	// a temp file + rename (the freeze.WriteFile pattern), so a reader
	// never observes a half-written hook and a failed write leaves the
	// existing hook untouched — .git/hooks is not versioned, a
	// destroyed hook is unrecoverable.
	block := renderHookBlock(hookPackageManager{})

	t.Run("readers never observe a half-written hook", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "pre-commit")
		// A wide-enough existing hook to make a non-atomic truncate+write
		// observable: every reader observation must be the complete old
		// or the complete new content, never a partial one.
		original := "#!/bin/sh\necho 'existing hook'\n" + strings.Repeat("# padding line keeps the write window wide\n", 12000)
		expected := original + "\n" + block
		if err := os.WriteFile(path, []byte(original), 0o644); err != nil {
			t.Fatalf("write original: %v", err)
		}
		origInfo, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat original: %v", err)
		}
		origPerm := origInfo.Mode().Perm()

		for i := range 15 {
			if err := os.WriteFile(path, []byte(original), 0o644); err != nil {
				t.Fatalf("iteration %d: reset hook: %v", i, err)
			}
			var (
				wg   sync.WaitGroup
				mu   sync.Mutex
				bad  int
				done = make(chan struct{})
			)
			for range 2 {
				wg.Go(func() {
					for {
						select {
						case <-done:
							return
						default:
						}
						data, err := os.ReadFile(path)
						if err != nil || (!bytes.Equal(data, []byte(original)) && !bytes.Equal(data, []byte(expected))) {
							mu.Lock()
							bad++
							mu.Unlock()
							if err != nil {
								return
							}
						}
					}
				})
			}
			status, err := writeHookFile(path, block)
			close(done)
			wg.Wait()
			if err != nil || status != hookAppended {
				t.Fatalf("iteration %d: writeHookFile = %q, %v; want %q, nil", i, status, err, hookAppended)
			}
			if bad != 0 {
				t.Fatalf("iteration %d: %d reader observations were neither the old nor the new hook (a half-written hook was observable)", i, bad)
			}
		}

		got := hookReadFile(t, path)
		if got != expected {
			t.Errorf("the appended hook is not the original plus the block (len %d, want %d)", len(got), len(expected))
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat: %v", err)
		}
		// The append keeps the hook's own mode bits and repairs the exec
		// bit — the temp+rename rewrite must not reset the mode.
		if perm := info.Mode().Perm(); perm != origPerm|0o111 {
			t.Errorf("mode = %o, want %o (the existing bits + the exec bit)", perm, origPerm|0o111)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("readdir: %v", err)
		}
		if len(entries) != 1 {
			t.Errorf("temp files left behind: %d entries in the hooks dir, want 1", len(entries))
		}
	})

	t.Run("a failed append leaves the existing hook untouched", func(t *testing.T) {
		// Failure injection: the hooks directory is not writable, so the
		// temp file cannot be created — the append must fail WITHOUT
		// touching the existing hook (a truncate+write rewrite would
		// have mutated the target in place). Root bypasses the permission
		// bits — skip there.
		if os.Geteuid() == 0 {
			t.Skip("permission-based failure injection does not work as root")
		}
		dir := t.TempDir()
		path := filepath.Join(dir, "pre-commit")
		original := "#!/bin/sh\necho 'existing hook'\n"
		if err := os.WriteFile(path, []byte(original), 0o644); err != nil {
			t.Fatalf("write original: %v", err)
		}
		if err := os.Chmod(dir, 0o555); err != nil {
			t.Fatalf("chmod dir: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o755) }) // t.TempDir must be able to remove it
		status, err := writeHookFile(path, block)
		if err == nil {
			t.Fatalf("the append succeeded although the temp file cannot be created (status %q)", status)
		}
		if got := hookReadFile(t, path); got != original {
			t.Errorf("the failed append changed the existing hook:\n%q\nwant:\n%q", got, original)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("readdir: %v", err)
		}
		if len(entries) != 1 {
			t.Errorf("leftover files in the hooks dir: %d entries, want 1", len(entries))
		}
	})
}
