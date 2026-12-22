package commands

import (
	"bufio"
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/ripmav/golock/internal/blobcrypto"
	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/encryption"
	"github.com/ripmav/golock/internal/freeze"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/resolve"
	"github.com/ripmav/golock/internal/sensitivity"
)

// The scan command (WP E7S1, Funktionsanalyse §7.4 leak prevention)
// resolves the env graph, collects every resolved sensitive STRING
// value and searches the project files for those values as substrings,
// so a secret is caught before it is committed: exit 0 = clean, exit 1
// = leak found (CI gate). In --staged mode the STAGED (index) bytes are
// searched, not the working-tree files: the commit records the index,
// so the gate must check the index even when the working tree diverged
// from it after `git add` (bug round 1, finding 1).
//
// Every report line carries the offending line REDACTED (the §6.2 mask
// of internal/sensitivity through the existing E4S2 scrubbing route);
// the raw secret never reaches stdout or stderr. Unencrypted frozen env
// artifacts (`.golock-frozen-env`, WP E6S2) are flagged by name, their
// contents are never printed. The scan action is read-only on disk: it
// never modifies project files (the golock() resolver is wired without
// the prompt/write-back flow). The distinct --install-hook action
// (WP E7S2, scan_hook.go) writes the repo's pre-commit hook — never a
// project file — and runs no scan.

// ScanArgs are the flags of the scan command (WP E7S1).
type ScanArgs struct {
	// Paths are explicit files, directories or globs to scan. They
	// replace the git file selection entirely (§7.4: explicit paths
	// bypass all filters) and are mutually exclusive with
	// --staged/--include-ignored.
	Paths []string `arg:"" optional:"" placeholder:"PATH" help:"Explicit files, directories or globs to scan (default: the files git lists)."`
	// Staged restricts the selection to the files staged for the next
	// commit (git diff --cached), the pre-commit-gate mode (E7S2). The
	// STAGED bytes of those files are scanned, not the working-tree
	// copies: the working tree can diverge from the index after
	// `git add` (cleaned or removed without re-staging), and the commit
	// records the index content — reading the working tree would let a
	// staged secret land (bug round 1, finding 1).
	Staged bool `name:"staged" help:"Scan only the files staged for the next commit."`
	// IncludeIgnored adds the git-ignored files to the selection.
	IncludeIgnored bool `name:"include-ignored" help:"Also scan the git-ignored files."`
	// InstallHook installs the git pre-commit hook that runs the leak
	// scan (WP E7S2): write/append the marked block into the repo's
	// hooks directory (core.hooksPath/worktree-aware), or print the
	// husky/lefthook integration instructions. This action runs no
	// scan and is mutually exclusive with the selection flags.
	InstallHook bool `name:"install-hook" help:"Install a git pre-commit hook running 'golock scan --staged' (this action runs no scan)."`
}

// scanEnv carries the injectable dependencies of the scan command
// (tests inject a fake git and a pinned environment); the zero values
// select the production defaults.
type scanEnv struct {
	// gitPaths runs git with args and returns the paths it printed.
	gitPaths func(args []string) ([]string, error)
	// stagedReader opens a STREAM over the STAGED (index) bytes of one
	// repo-relative selection path — exactly the content the next
	// commit records for it. The bytes must be consumed as a stream,
	// never fully buffered (bounded memory, bug round 2, finding 1):
	// the caller reads until it stops (EOF, or the binary-skip probe)
	// and Closes the reader — Close drains the rest of the stream and
	// waits for the producer, so a git failure surfaces as the Close
	// error. --staged scans these bytes instead of the working-tree
	// file (bug round 1, finding 1). The zero value selects the
	// production reader (gitStagedReader).
	stagedReader func(path string) (io.ReadCloser, error)
	// lookupEnv replaces the process-environment lookup used by the
	// resolver (process.env is the highest resolution layer).
	lookupEnv func(string) (string, bool)
}

// NewScanCommand returns the scan command (WP E7S1): it resolves the
// env graph of the current directory, searches the project files for
// every resolved sensitive string value and reports each leak as
// file:line:col plus the redacted line (exit 1 when anything leaked).
func NewScanCommand(stdout, stderr io.Writer) *cli.Command {
	return newScanCommand(stdout, stderr, scanEnv{gitPaths: gitPaths, lookupEnv: os.LookupEnv})
}

// newScanCommand builds the scan command with the given dependencies
// (see scanEnv).
func newScanCommand(stdout, stderr io.Writer, env scanEnv) *cli.Command {
	if env.gitPaths == nil {
		env.gitPaths = gitPaths
	}
	if env.stagedReader == nil {
		env.stagedReader = gitStagedReader
	}
	if env.lookupEnv == nil {
		env.lookupEnv = os.LookupEnv
	}
	return &cli.Command{
		Name: "scan",
		Help: "Search the project files for resolved sensitive values (leak prevention).",
		Args: &ScanArgs{},
		Run: func(args any) error {
			return runScan(args.(*ScanArgs), stdout, stderr, env)
		},
	}
}

// Tuning constants of the file scan.
const (
	// scanReadBuffer is the line-reader buffer per file.
	scanReadBuffer = 64 * 1024
	// binaryProbeLen is the number of leading bytes inspected for a NUL
	// byte: a NUL in the first kilobytes marks a binary file (the
	// git/grep heuristic). Only the probe is read, so binary files are
	// skipped without pulling them into memory.
	binaryProbeLen = 8 * 1024
	// maxScanLineBytes caps the accumulation of a single line; the
	// remainder of an over-long line is discarded (a minified asset
	// must not grow memory without bound).
	maxScanLineBytes = 4 * 1024 * 1024
	// reportRunes is the maximum number of runes of the redacted line
	// one finding shows.
	reportRunes = 200
	// reportContextRunes is the context kept in front of the match when
	// a long line is windowed, so the leak stays visible.
	reportContextRunes = 40
	// scanSkipDirName is the directory skipped when an explicit PATH
	// argument is a directory: §7.4 bypasses the file filters, but the
	// git object database is never a scan target.
	scanSkipDirName = ".git"
)

// runScan is the scan command implementation.
func runScan(sa *ScanArgs, stdout, stderr io.Writer, env scanEnv) error {
	if sa.InstallHook {
		// --install-hook is a distinct action (WP E7S2): it installs
		// the hook and runs no scan, so the selection flags would be
		// silently ignored — reject the combination instead (the same
		// posture as the mutually exclusive selection flags).
		if sa.Staged || sa.IncludeIgnored || len(sa.Paths) > 0 {
			return errors.New("scan: --install-hook installs the hook without scanning; --staged/--include-ignored/PATH arguments cannot be combined with it")
		}
		return installScanHook(stdout)
	}
	if sa.Staged && sa.IncludeIgnored {
		return errors.New("scan: --staged and --include-ignored are mutually exclusive")
	}
	if len(sa.Paths) > 0 && (sa.Staged || sa.IncludeIgnored) {
		return errors.New("scan: PATH arguments replace the file selection; --staged/--include-ignored cannot be combined with them")
	}

	set, err := loadScanSecrets(stderr, env)
	if err != nil {
		return err
	}
	if set.empty() {
		_, _ = fmt.Fprintln(stderr, "warning: no sensitive values to search for (nothing can leak)")
	}
	files, err := selectScanFiles(sa, stderr, env)
	if err != nil {
		return err
	}

	var findings []scanFinding
	scanned, binary := 0, 0
	for _, path := range files {
		flagUnencryptedFrozenFile(path, stderr)
		var bin bool
		var err error
		if sa.Staged {
			// --staged scans the STAGED bytes, not the working tree:
			// the selection lists index entries and the commit records
			// the index content, so reading the working tree would miss
			// a secret whose staged copy diverged after `git add`
			// (cleaned or removed without re-staging) — the gate's core
			// promise is "exit 1 blocks the commit" (bug round 1,
			// finding 1).
			// The blob streams through a reader and is NEVER buffered
			// whole: a huge staged asset must not balloon the hook's
			// memory into an OOM kill (bug round 2, finding 1).
			var staged io.ReadCloser
			staged, err = env.stagedReader(path)
			if err == nil {
				bin, err = scanContentForLeaks(path, staged, &set, &findings)
				// Close drains whatever the scan stopped early (the
				// binary-skip probe) and surfaces a git failure; a
				// mid-stream read error already outranks it.
				if closeErr := staged.Close(); err == nil {
					err = closeErr
				}
			}
		} else {
			bin, err = scanFileForLeaks(path, &set, &findings)
		}
		if err != nil {
			// An unreadable file is a warning, not a scan failure: the
			// gate reports what it could check. (The exit code stays
			// driven by the leaks that were found.)
			_, _ = fmt.Fprintf(stderr, "warning: scan: could not read %s: %v\n", path, err)
			continue
		}
		if bin {
			binary++
			continue
		}
		scanned++
	}

	if len(findings) == 0 {
		_, _ = fmt.Fprintf(stderr, "scan: clean, %d file(s) scanned, %d secret(s) searched%s\n",
			scanned, len(set.secrets), scanExtraStats(binary))
		return nil
	}
	for _, f := range findings {
		_, _ = fmt.Fprintf(stdout, "%s:%d:%d: %s: %s\n", f.file, f.line, f.col, f.key, f.text)
	}
	_, _ = fmt.Fprintf(stderr, "scan: %d leak(s) in %d file(s), %d file(s) scanned, %d secret(s) searched%s\n",
		len(findings), distinctFiles(findings), scanned, len(set.secrets), scanExtraStats(binary))
	// A leak is a RESULT, not a golock failure (cli.ExitError keeps the
	// report on stdout and the summary on stderr without a usage hint).
	return &cli.ExitError{Code: 1}
}

// scanExtraStats renders the optional summary suffix (binary files).
func scanExtraStats(binary int) string {
	if binary > 0 {
		return fmt.Sprintf(", %d binary file(s) skipped", binary)
	}
	return ""
}

// loadScanSecrets runs the load → resolve → sensitivity pipeline (the
// E4S1 model) over the current directory and builds the search set.
func loadScanSecrets(stderr io.Writer, env scanEnv) (scanSet, error) {
	cfg, err := load.Load(".", load.LoadOptions{})
	if err != nil {
		return scanSet{}, fmt.Errorf("scan: %w", err)
	}
	for _, warning := range cfg.Warnings {
		_, _ = fmt.Fprintf(stderr, "warning: %s\n", warning)
	}
	res, err := resolve.NewEngine(newReadOnlyLockOption(stderr), resolve.WithEnvLookup(env.lookupEnv)).Resolve(cfg)
	if err != nil {
		// Resolve errors can quote raw values (§6.2): scrub them like
		// the load command does.
		return scanSet{}, scrubbedError(cfg, nil, err)
	}
	return newScanSet(cfg, res), nil
}

// newReadOnlyLockOption wires the golock() resolver for the read-only
// scan command: encrypted values are decrypted (their plaintext is a
// secret like any other and belongs into the search set), but
// placeholder values are neither prompted nor written back — scan never
// modifies project files and must not block a non-interactive gate.
func newReadOnlyLockOption(stderr io.Writer) resolve.Option {
	store, err := encryption.NewStore()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "warning: key store unavailable (%v); golock() values cannot be resolved\n", err)
	}
	return resolve.WithLock(resolve.LockOptions{
		Store: store,
		Prompt: func(string) (string, error) {
			return "", errors.New("scan: golock() placeholders need the interactive encrypt/write-back flow, which scan refuses (read-only); run 'golock load' first")
		},
	})
}

// selectScanFiles returns the files to scan, deduplicated and sorted:
// the explicit PATH arguments, or the files git lists for the selected
// mode (docs/tasks/E7S1.log.md documents the git vectors).
func selectScanFiles(sa *ScanArgs, stderr io.Writer, env scanEnv) ([]string, error) {
	if len(sa.Paths) > 0 {
		return expandScanPaths(sa.Paths, stderr)
	}
	name, vectors := scanSelectionArgs(sa)
	var paths []string
	for _, args := range vectors {
		listed, err := env.gitPaths(args)
		if err != nil {
			return nil, fmt.Errorf("scan: %s: %w (run inside a git repository, or pass explicit PATH arguments)", name, err)
		}
		paths = append(paths, listed...)
	}
	slices.Sort(paths)
	return slices.Compact(paths), nil
}

// scanSelectionArgs returns the git selection for the flag combination:
// the command name (for error messages) and its argument vectors, whose
// outputs are unioned. Every vector ends in -z so that exotic file names
// survive unquoted.
func scanSelectionArgs(sa *ScanArgs) (string, [][]string) {
	switch {
	case sa.Staged:
		// The files staged for the next commit (deletions excluded);
		// --relative keeps the paths cwd-relative like git ls-files.
		return "git diff", [][]string{{"diff", "--cached", "--name-only", "--diff-filter=ACMR", "--relative", "-z"}}
	case sa.IncludeIgnored:
		// --ignored is RESTRICTIVE (git lists only the ignored files), so
		// the ignored selection is the union of the default vector and
		// the ignored-only one: the default selection is unchanged.
		return "git ls-files", [][]string{
			{"ls-files", "--cached", "--others", "--exclude-standard", "-z"},
			{"ls-files", "--cached", "--others", "--ignored", "--exclude-standard", "-z"},
		}
	default:
		return "git ls-files", [][]string{{"ls-files", "--cached", "--others", "--exclude-standard", "-z"}}
	}
}

// gitStagedReader opens a STREAM over the STAGED (index) bytes of one
// repo-relative selection path: `git cat-file blob :./<path>` returns
// exactly the blob the next commit records for that path — the working
// tree is never consulted (bug round 1, finding 1). The blob is NOT
// buffered: the command's StdoutPipe is handed to the scanner
// directly, so a multi-GB staged asset is scanned with bounded memory
// instead of ballooning into an OOM kill (bug round 2, finding 1).
// The `./` prefix makes the index lookup cwd-relative, matching the
// --relative selection (a plain `:<path>` resolves from the repository
// top-level; probed on git 2.47.3). A path that left the index between
// the selection and this read fails when the producer exits — the
// caller reports that as a warning, like an unreadable file.
func gitStagedReader(path string) (io.ReadCloser, error) {
	cmd := exec.Command("git", "cat-file", "blob", ":./"+path)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &stagedBlobStream{stdout: stdout, cmd: cmd, stderr: &stderr}, nil
}

// stagedBlobStream is the io.ReadCloser over one `git cat-file`
// stdout pipe: Read serves the streamed blob bytes; Close terminates
// the producer safely. The caller MUST Close the reader even when it
// stopped reading early (the binary-skip probe reads only the first
// binaryProbeLen bytes).
type stagedBlobStream struct {
	stdout io.ReadCloser
	cmd    *exec.Cmd
	stderr *bytes.Buffer
}

// Read serves the next bytes of the staged blob from the git pipe.
func (s *stagedBlobStream) Read(p []byte) (int, error) {
	return s.stdout.Read(p)
}

// Close terminates the stream: it drains the pipe to EOF, closes it
// and waits for git. The drain comes first so the producer cannot
// block forever writing into a full pipe when the consumer stopped
// early (Wait must not see an undrained StdoutPipe), and the Wait
// result surfaces a failed `git cat-file` AFTER the stream ended —
// with git's stderr, like the buffered reader it replaced. Close is
// safe on an already fully-read stream (drain is a no-op then).
func (s *stagedBlobStream) Close() error {
	_, _ = io.Copy(io.Discard, s.stdout)
	_ = s.stdout.Close()
	if err := s.cmd.Wait(); err != nil {
		if msg := strings.TrimSpace(s.stderr.String()); msg != "" {
			return fmt.Errorf("%w: %s", err, msg)
		}
		return err
	}
	return nil
}

// gitPaths runs git with args and returns the NUL-separated paths it
// printed.
func gitPaths(args []string) ([]string, error) {
	cmd := exec.Command("git", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return nil, fmt.Errorf("%w: %s", err, msg)
		}
		return nil, err
	}
	fields := strings.Split(stdout.String(), "\x00")
	paths := make([]string, 0, len(fields))
	for _, p := range fields {
		if p != "" {
			paths = append(paths, p)
		}
	}
	return paths, nil
}

// expandScanPaths resolves explicit PATH arguments: globs
// (filepath.Glob patterns), single files and directories (see
// addScanPath). An explicit argument is stat'd and followed; a glob
// that matches nothing falls back to the literal argument first (a
// literal name may contain metacharacters, e.g. `app/[id]/page.tsx`),
// and only a glob without a match and without a literal file warns;
// a missing literal path is an error (a typo must not read as
// "clean").
func expandScanPaths(args []string, stderr io.Writer) ([]string, error) {
	var out []string
	for _, arg := range args {
		matches := []string{arg}
		if strings.ContainsAny(arg, "*?[\\") {
			globbed, err := filepath.Glob(arg)
			if err != nil {
				return nil, fmt.Errorf("scan: bad pattern %q: %w", arg, err)
			}
			switch {
			case len(globbed) > 0:
				matches = globbed
			default:
				// A literal name may contain glob metacharacters
				// (e.g. `app/[id]/page.tsx` in a Next.js project):
				// fall back to the literal path so such a file is
				// never silently dropped.
				if _, err := os.Lstat(arg); err == nil {
					matches = []string{arg}
				} else {
					_, _ = fmt.Fprintf(stderr, "warning: %q matched no files\n", arg)
					continue
				}
			}
		}
		for _, match := range matches {
			if err := addScanPath(match, &out); err != nil {
				return nil, err
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// addScanPath adds one path to the selection: a file is added as it is
// (an explicit PATH argument is followed, symlinks included), a
// directory is walked recursively — the argument itself is resolved
// first (filepath.EvalSymlinks), because WalkDir lstats its root and a
// symlinked directory root would otherwise arrive as a non-directory
// entry and contribute no files at all, silently. Inside a walked
// directory only regular files are added and scanSkipDirName is
// skipped: the walk never follows links, so a tree full of links cannot
// turn into a loop or a surprise.
func addScanPath(path string, out *[]string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("scan: %w", err)
	}
	if !info.IsDir() {
		*out = append(*out, path)
		return nil
	}
	root, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("scan: %w", err)
	}
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != root && d.Name() == scanSkipDirName {
				return fs.SkipDir
			}
			return nil
		}
		if d.Type().IsRegular() {
			*out = append(*out, p)
		}
		return nil
	})
}

// scanFinding is one leak: a sensitive value found in a file. text is
// the REDACTED line (never the raw value).
type scanFinding struct {
	file string
	line int
	// col is the 1-based rune column of the first match in the line.
	col  int
	key  string
	text string
}

// distinctFiles counts the files the findings came from.
func distinctFiles(findings []scanFinding) int {
	names := make([]string, 0, len(findings))
	for _, f := range findings {
		names = append(names, f.file)
	}
	slices.Sort(names)
	return len(slices.Compact(names))
}

// scanFileForLeaks searches one working-tree file for the secrets of
// set and appends one finding per leaking line (the non-staged
// selection modes). It returns whether the file was skipped as binary
// and a read error.
func scanFileForLeaks(path string, set *scanSet, findings *[]scanFinding) (binary bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()
	return scanContentForLeaks(path, f, set, findings)
}

// scanContentForLeaks searches one file's CONTENT for the secrets of
// set and appends one finding per leaking line; path names the file in
// the findings — the repo-relative selection path (never a temp or
// snapshot path; the --staged reader hands over the staged bytes
// directly, bug round 1, finding 1). It returns whether the content was
// skipped as binary; binary detection reads only the first
// binaryProbeLen bytes.
func scanContentForLeaks(path string, content io.Reader, set *scanSet, findings *[]scanFinding) (binary bool, err error) {
	r := bufio.NewReaderSize(content, scanReadBuffer)
	head, peekErr := r.Peek(binaryProbeLen)
	if peekErr != nil && !errors.Is(peekErr, io.EOF) {
		return false, peekErr
	}
	if bytes.IndexByte(head, 0) >= 0 {
		return true, nil
	}
	scanErr := eachScanLine(r, func(lineNo int, line []byte) {
		match, ok := set.find(line)
		if !ok {
			return
		}
		// The report line is redacted BEFORE it is windowed: masking is
		// rune-length preserving, so the match column of the raw line is
		// the match column of the redacted line.
		*findings = append(*findings, scanFinding{
			file: path,
			line: lineNo,
			col:  match.col,
			key:  match.key,
			text: windowLine([]rune(set.scrub(string(line))), match.col-1),
		})
	})
	return false, scanErr
}

// scanMatch is one secret occurrence in a line: the item key the report
// names and the 1-based rune column of the match.
type scanMatch struct {
	key string
	col int
}

// eachScanLine calls fn for every line of r (1-based line numbers,
// trailing newline removed). fn must not retain the line slice (it is
// reused between calls). A line longer than maxScanLineBytes is cut at
// the cap and its remainder discarded, so a minified asset cannot grow
// memory without bound.
func eachScanLine(r *bufio.Reader, fn func(lineNo int, line []byte)) error {
	var line []byte
	lineNo := 0
	for {
		chunk, err := r.ReadBytes('\n')
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, bufio.ErrBufferFull) {
			return err
		}
		ended := err == nil || errors.Is(err, io.EOF)
		if len(chunk) > 0 {
			line = append(line, chunk...)
			if line[len(line)-1] == '\n' {
				line = line[:len(line)-1]
				ended = true
			}
		}
		switch {
		case len(line) > maxScanLineBytes:
			// Over-long line: cut at the cap (bounded memory, bounded
			// report). An open line still needs its remainder discarded,
			// so the next ReadBytes starts at the next line.
			line = line[:maxScanLineBytes]
			if !ended {
				if err := drainScanLine(r); err != nil {
					return err
				}
			}
		case !ended:
			continue // the line continues in the next chunk
		}
		if len(chunk) == 0 && len(line) == 0 {
			return nil // EOF with nothing pending
		}
		lineNo++
		fn(lineNo, line)
		line = line[:0]
		if errors.Is(err, io.EOF) {
			return nil // the last line (without newline) was reported
		}
	}
}

// drainScanLine consumes the remainder of an over-long line so the next
// ReadBytes starts at the next line (the line numbers stay correct).
func drainScanLine(r *bufio.Reader) error {
	for {
		_, err := r.ReadBytes('\n')
		if err == nil || errors.Is(err, io.EOF) {
			return nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return err
		}
	}
}

// windowLine cuts a redacted line down to reportRunes runes around the
// match at matchRune (0-based), marking the cut sides with "...". Short
// lines are returned unchanged.
func windowLine(redacted []rune, matchRune int) string {
	if len(redacted) <= reportRunes {
		return string(redacted)
	}
	start := max(0, matchRune-reportContextRunes)
	start = min(start, len(redacted)-reportRunes)
	var b strings.Builder
	if start > 0 {
		b.WriteString("...")
	}
	b.WriteString(string(redacted[start : start+reportRunes]))
	if start+reportRunes < len(redacted) {
		b.WriteString("...")
	}
	return b.String()
}

// isFrozenArtifact reports whether path names a golock frozen env
// artifact (WP E6S2, D9 file name).
func isFrozenArtifact(path string) bool {
	return filepath.Base(filepath.ToSlash(path)) == freeze.DefaultFileName
}

// frozenFileEncrypted reports whether the file starts with the blob
// envelope magic (WP E6S1). Only the first bytes are read; a file whose
// contents cannot be read is reported as unencrypted (fail-safe: the
// flag is the safe direction).
func frozenFileEncrypted(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	head, _ := io.ReadAll(io.LimitReader(f, frozenMagicProbeBytes))
	return blobcrypto.IsEnvelope(head)
}

// frozenMagicProbeBytes is the number of leading bytes read to detect
// the envelope magic (the magic itself is 16 bytes; the probe leaves
// room for a short file and stays far below any line limit).
const frozenMagicProbeBytes = 64

// flagUnencryptedFrozenFile warns (by name) when path is a frozen env
// artifact that is not encrypted. The contents are never printed.
func flagUnencryptedFrozenFile(path string, stderr io.Writer) {
	if !isFrozenArtifact(path) || frozenFileEncrypted(path) {
		return
	}
	_, _ = fmt.Fprintf(stderr, "warning: unencrypted frozen env file: %s (re-run 'freeze' with %s set)\n",
		path, blobcrypto.KeyEnvVar)
}

// scanSecret is one entry of the scan search set: a resolved sensitive
// value, its §6.2 mask and the item key the report names.
type scanSecret struct {
	value  []byte
	masked string
	key    string
}

// scanSet is the search set of one scan run: the sensitive values to
// look for (sorted longest-first, the scrubMasked contract).
type scanSet struct {
	secrets []scanSecret
}

// empty reports whether nothing can be found in any file.
func (s scanSet) empty() bool { return len(s.secrets) == 0 }

// newScanSet collects the search set from the resolved config: for
// every item the sensitivity model marks SENSITIVE, its resolved
// non-empty string value. Items marked @public/@sensitive=false and
// empty values are not secrets. A resolved value is always a plain
// string (resolve.Result is map[string]string), so a composite-SHAPED
// value — e.g. a JSON blob from the process.env layer — stays in the
// search set: it is fully substring-searchable, only its mask changes
// to the full form (one MaskRune per rune, length preserving like
// every other mask, so the report columns hold). The same value under
// several keys is searched once, under the first key in key order.
func newScanSet(cfg *load.Config, res resolve.Result) scanSet {
	if cfg == nil {
		return scanSet{}
	}
	report := sensitivity.Analyze(cfg, sensitivity.Model{})
	set := scanSet{}
	seen := map[string]bool{}
	for _, key := range sortedItemKeys(cfg.Items) {
		result := report.Results[key]
		if !result.Sensitive {
			continue
		}
		value, ok := res[key]
		if !ok || value == "" || seen[value] {
			continue
		}
		masked := sensitivity.Mask(value, result.Options)
		if masked == sensitivity.RedactedValue {
			// Composite-shaped value (e.g. a JSON blob): the resolved
			// value is a plain string and fully substring-searchable,
			// so it stays in the search set (dropping it would let a
			// real leak read as clean) — only the mask changes, to
			// the full form.
			masked = strings.Repeat(string(sensitivity.MaskRune), len([]rune(value)))
		}
		seen[value] = true
		set.secrets = append(set.secrets, scanSecret{value: []byte(value), masked: masked, key: key})
	}
	slices.SortFunc(set.secrets, func(a, b scanSecret) int {
		if d := cmp.Compare(len(b.value), len(a.value)); d != 0 {
			return d
		}
		return strings.Compare(string(a.value), string(b.value))
	})
	return set
}

// find returns the leftmost secret occurrence in line (the secrets
// are sorted longest-first, so on equal offsets the longer value wins;
// equal-length values cannot start at the same offset — distinct
// values of one length beginning at one offset would be one value).
func (s scanSet) find(line []byte) (scanMatch, bool) {
	bestIdx, bestOff := -1, -1
	for i, secret := range s.secrets {
		off := bytes.Index(line, secret.value)
		if off >= 0 && (bestOff < 0 || off < bestOff) {
			bestIdx, bestOff = i, off
		}
	}
	if bestIdx < 0 {
		return scanMatch{}, false
	}
	return scanMatch{
		key: s.secrets[bestIdx].key,
		col: utf8.RuneCount(line[:bestOff]) + 1,
	}, true
}

// scrub replaces every sensitive value in text with its §6.2 mask,
// reusing the E4S2 output-route scrubbing (same route as --agent,
// explain and the run stream redaction).
func (s scanSet) scrub(text string) string {
	pairs := make([]maskedSecret, len(s.secrets))
	for i, secret := range s.secrets {
		pairs[i] = maskedSecret{secret: string(secret.value), masked: secret.masked}
	}
	return scrubMasked(pairs, text)
}
