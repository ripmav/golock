package commands

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// The --install-hook action of the scan command (WP E7S2, functional
// analysis §7.4) installs the leak gate as a git pre-commit hook: a
// marked block running `golock scan --staged` — the staged set is
// exactly what is about to be committed — whose exit 1 blocks the
// commit. The hooks directory is resolved by git itself
// (core.hooksPath and linked worktrees included); husky/lefthook
// projects get integration instructions instead of a written hook.

// hookMarkerBegin and hookMarkerEnd are the stable marker comments
// wrapping the generated golock hook block (design contract of WP
// E7S2): the begin marker identifies an installed block (idempotency —
// installing twice never duplicates it), the end marker closes it.
const (
	hookMarkerBegin = "# >>> golock scan (installed by golock) >>>"
	hookMarkerEnd   = "# <<< golock scan <<<"
)

const (
	// hookFileName is the hook the block is installed into.
	hookFileName = "pre-commit"
	// hookShebang heads a newly created hook file.
	hookShebang = "#!/bin/sh\n"
	// hookScanCommand is what the installed hook runs: the E7S1
	// staged-file scan, so the gate checks exactly what is about to be
	// committed — the staged (index) bytes, not the working-tree copies
	// (bug round 1, finding 1: a staged secret must block even when the
	// working tree diverged after `git add`). golock is a standalone
	// binary (no npm distribution), so the bare command is the
	// invocation; a missing binary makes the hook exit non-zero (127),
	// which blocks the commit (fail-closed — a leak gate that silently
	// never fires is the worse failure).
	hookScanCommand = "golock scan --staged"
)

// hookPackageManager is the detected Node-ecosystem invocation context
// of the repo (the "package-manager prefixes in git hooks" of
// functional analysis §8); the zero value means no lockfile was
// detected (the common case for a Go project).
type hookPackageManager struct {
	// runner is the package manager ("npm", "pnpm", "yarn", "bun").
	runner string
	// invocation is how the project runs its local binaries
	// ("npx", "pnpm exec", "yarn", "bun x").
	invocation string
	// lockfile is the lockfile the detection came from.
	lockfile string
}

// hookLockfileRunner maps a root lockfile to its package manager and
// the binary invocation the project uses (§8). bun.lock is the text
// lockfile of newer bun versions beside the binary bun.lockb.
var hookLockfileRunner = []struct {
	lockfile   string
	runner     string
	invocation string
}{
	{"pnpm-lock.yaml", "pnpm", "pnpm exec"},
	{"package-lock.json", "npm", "npx"},
	{"yarn.lock", "yarn", "yarn"},
	{"bun.lockb", "bun", "bun x"},
	{"bun.lock", "bun", "bun x"},
}

// detected reports whether a Node-ecosystem lockfile was found.
func (pm hookPackageManager) detected() bool { return pm.runner != "" }

// detectHookPackageManager reports the project's binary invocation
// context from the lockfile at the repo root. golock itself is never
// routed through the package manager (it is a standalone binary, not
// an npm package — an npx/pnpm-exec prefix would resolve an unrelated
// npm package); the context only adds the note emitted with the hook
// and the instructions (see hookPackageManagerNote).
func detectHookPackageManager(root string) hookPackageManager {
	for _, e := range hookLockfileRunner {
		if _, err := os.Stat(filepath.Join(root, e.lockfile)); err == nil {
			return hookPackageManager{runner: e.runner, invocation: e.invocation, lockfile: e.lockfile}
		}
	}
	return hookPackageManager{}
}

// hookPackageManagerNote is the hint for a Node-ecosystem repo: the
// hook calls the plain `golock` binary, so the binary must be on the
// hook's PATH — the package-manager prefix that works for project
// binaries does not work for golock.
func hookPackageManagerNote(pm hookPackageManager) string {
	return fmt.Sprintf("this project is managed with %s (%s) and runs local binaries via `%s`; "+
		"golock is a standalone binary, not an npm package — keep it on the hook's PATH "+
		"(an npm-style prefix would resolve an unrelated npm package)",
		pm.runner, pm.lockfile, pm.invocation)
}

// hookTool is a hook-manager integration detected at the repo root.
type hookTool struct {
	// name is the tool's name ("husky", "lefthook").
	name string
	// evidence names what was found (".husky/", "lefthook.yml", …).
	evidence string
}

// detectHookTool reports a husky/lefthook installation at the repo
// root: such projects manage their own hooks, so golock prints the
// integration instructions instead of writing (§7.4).
func detectHookTool(root string) (hookTool, bool) {
	if info, err := os.Stat(filepath.Join(root, ".husky")); err == nil && info.IsDir() {
		return hookTool{name: "husky", evidence: ".husky/"}, true
	}
	for _, name := range []string{"lefthook.yml", ".lefthook.yml"} {
		if _, err := os.Stat(filepath.Join(root, name)); err == nil {
			return hookTool{name: "lefthook", evidence: name}, true
		}
	}
	return hookTool{}, false
}

// renderHookBlock renders the marked golock hook block. The package-
// manager context (pm) adds a note inside the block: in a Node-
// ecosystem project the common hook invocation carries a
// package-manager prefix (§8), so the block says what actually works
// for this project instead of leaving the PATH assumption implicit.
func renderHookBlock(pm hookPackageManager) string {
	var b strings.Builder
	b.WriteString(hookMarkerBegin)
	b.WriteString("\n# Pre-commit leak gate: the scan below exits 1 when a resolved\n")
	b.WriteString("# sensitive value leaked into the staged files, which blocks the commit.\n")
	if pm.detected() {
		_, _ = fmt.Fprintf(&b, "# Note: this project is managed with %s (%s) and runs local binaries\n", pm.runner, pm.lockfile)
		_, _ = fmt.Fprintf(&b, "# via `%s`; golock is a standalone binary, not an npm package — keep it\n", pm.invocation)
		b.WriteString("# on the hook's PATH (an npm-style prefix would resolve an unrelated package).\n")
	}
	b.WriteString(hookScanCommand)
	b.WriteString("\n")
	b.WriteString(hookMarkerEnd)
	b.WriteString("\n")
	return b.String()
}

// hookWriteStatus describes what writeHookFile did to the hook file.
type hookWriteStatus string

const (
	// hookCreated: the hook file did not exist and was created.
	hookCreated hookWriteStatus = "created"
	// hookAppended: the marked block was appended to an existing hook.
	hookAppended hookWriteStatus = "appended"
	// hookUnchanged: the block was already installed (idempotent).
	hookUnchanged hookWriteStatus = "unchanged"
)

// installScanHook is the --install-hook action (WP E7S2): install the
// marked golock block as the repo's pre-commit hook, or print the
// husky/lefthook integration instructions. It is a distinct action
// from scanning: it runs no scan and exits 0 on success (a non-zero
// exit only on a real failure).
func installScanHook(stdout io.Writer) error {
	root, err := gitRevParse("--show-toplevel")
	if err != nil {
		return fmt.Errorf("scan --install-hook: %w (run inside a git repository)", err)
	}
	pm := detectHookPackageManager(root)
	if tool, ok := detectHookTool(root); ok {
		printHookToolInstructions(stdout, tool, pm)
		return nil
	}
	hooksDir, err := gitRevParse("--path-format=absolute", "--git-path", "hooks")
	if err != nil {
		return fmt.Errorf("scan --install-hook: %w", err)
	}
	path := filepath.Join(hooksDir, hookFileName)
	status, err := writeHookFile(path, renderHookBlock(pm))
	if err != nil {
		return fmt.Errorf("scan --install-hook: %w", err)
	}
	switch status {
	case hookCreated:
		_, _ = fmt.Fprintf(stdout, "scan --install-hook: created pre-commit hook %s\n", path)
	case hookAppended:
		_, _ = fmt.Fprintf(stdout, "scan --install-hook: appended the golock block to the existing pre-commit hook %s\n", path)
	case hookUnchanged:
		_, _ = fmt.Fprintf(stdout, "scan --install-hook: pre-commit hook %s already installed (no change)\n", path)
	}
	_, _ = fmt.Fprintf(stdout, "scan --install-hook: the hook runs '%s'; exit 1 blocks the commit\n", hookScanCommand)
	if pm.detected() {
		_, _ = fmt.Fprintf(stdout, "note: %s\n", hookPackageManagerNote(pm))
	}
	return nil
}

// printHookToolInstructions prints the integration instructions of a
// detected husky/lefthook project (§7.4: "detects husky/lefthook and
// gives instructions instead of writing itself") — the hook file is
// NOT written.
func printHookToolInstructions(w io.Writer, tool hookTool, pm hookPackageManager) {
	_, _ = fmt.Fprintf(w, "scan --install-hook: %s detected (%s) — not writing the hook.\n", tool.name, tool.evidence)
	if tool.name == "lefthook" {
		_, _ = fmt.Fprintf(w, "Add the golock leak gate to %s instead, e.g.:\n\n", tool.evidence)
		_, _ = fmt.Fprintf(w, "  pre-commit:\n    commands:\n      golock:\n        run: %s\n\n", hookScanCommand)
	} else {
		_, _ = fmt.Fprintf(w, "Add the golock leak gate to .husky/pre-commit instead (and keep it executable), e.g. append:\n\n")
		_, _ = fmt.Fprintf(w, "%s\n\n", indentHookBlock(renderHookBlock(pm)))
	}
	if pm.detected() && tool.name != "husky" {
		// For husky the note is already inside the rendered block.
		_, _ = fmt.Fprintf(w, "note: %s\n", hookPackageManagerNote(pm))
	}
}

// indentHookBlock indents every block line by two spaces (the
// instructions show the block inside a sentence).
func indentHookBlock(block string) string {
	lines := strings.Split(strings.TrimSuffix(block, "\n"), "\n")
	for i, line := range lines {
		lines[i] = "  " + line
	}
	return strings.Join(lines, "\n")
}

// writeHookFile installs block into the hook file at path and reports
// what happened:
//
//   - the file does not exist: it is created (the hooks directory is
//     created too — a custom core.hooksPath need not exist yet) as
//     shebang + block;
//   - the file exists and already carries the begin marker: nothing
//     changes (idempotency — installing twice never duplicates the
//     block);
//   - the file exists without the marker: the block is APPENDED, the
//     existing bytes are preserved (never clobber). The rewrite goes
//     through a temp file + rename (writeHookFileAtomic), so a failed
//     or interrupted write never leaves a half-written hook: the hook
//     is not versioned (.git/hooks), a destroyed one is unrecoverable
//     (bug round 1, finding 2).
//
// A hook without the executable bit never runs, so a missing bit is
// repaired in every case; an appended hook keeps its own mode bits
// (the temp file is re-asserted to them before the rename).
func writeHookFile(path, block string) (hookWriteStatus, error) {
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return "", fmt.Errorf("create hooks directory: %w", err)
		}
		if err := os.WriteFile(path, []byte(hookShebang+block), 0o755); err != nil {
			return "", err
		}
		return hookCreated, nil
	}
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	if strings.Contains(string(data), hookMarkerBegin) {
		return hookUnchanged, ensureHookExecutable(path)
	}
	appended := data
	if len(appended) > 0 && appended[len(appended)-1] != '\n' {
		appended = append(appended, '\n')
	}
	if len(appended) > 0 {
		appended = append(appended, '\n') // blank line between existing content and the block
	}
	appended = append(appended, block...)
	if err := writeHookFileAtomic(path, appended, info.Mode().Perm()); err != nil {
		return "", err
	}
	return hookAppended, ensureHookExecutable(path)
}

// writeHookFileAtomic writes data to the hook at path ATOMICALLY — the
// freeze.WriteFile pattern (temp file in the target's directory, sync,
// rename over the target) minus its 0600 secret mode: the temp file is
// re-asserted to perm (the hook's existing mode bits) before the
// rename, so an appended hook keeps its own permissions. Readers see
// either the old or the new file, never a half-written one; a failed
// write removes the temp file and leaves any existing target untouched
// (bug round 1, finding 2: .git/hooks is not versioned — a destroyed
// hook is unrecoverable).
func writeHookFileAtomic(path string, data []byte, perm fs.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp hook file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("write temp hook file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("sync temp hook file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("close temp hook file: %w", err)
	}
	// Re-assert the hook's own mode bits (os.CreateTemp creates 0600;
	// the rename would otherwise widen/narrow the hook's permissions).
	if err := os.Chmod(tmpName, perm); err != nil {
		cleanup()
		return fmt.Errorf("chmod temp hook file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		cleanup()
		return fmt.Errorf("rename hook into place: %w", err)
	}
	return nil
}

// ensureHookExecutable sets the executable bit when the hook file
// lacks it (git only runs executable hooks).
func ensureHookExecutable(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.Mode().Perm()&0o111 != 0 {
		return nil
	}
	return os.Chmod(path, info.Mode().Perm()|0o111)
}

// gitRevParse runs `git rev-parse <args...>` and returns its trimmed
// output (os/exec, consistent with the E7S1 git usage; T1). The hooks
// directory is delegated to git (`--git-path hooks`): git resolves
// core.hooksPath and linked worktrees — whose .git is a FILE holding a
// `gitdir:` pointer, the hooks live in the common dir — with its own
// semantics, so no .git parsing happens here. --path-format=absolute
// needs git >= 2.21 (2019).
func gitRevParse(args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"rev-parse"}, args...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return "", fmt.Errorf("%w: %s", err, msg)
		}
		return "", err
	}
	return strings.TrimSpace(stdout.String()), nil
}
