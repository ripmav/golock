package commands

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ripmav/golock/internal/blobcrypto"
	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/freeze"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/resolve"
	"github.com/ripmav/golock/internal/sensitivity"
	"github.com/ripmav/golock/testing/cryptotest"
)

// scanSecretValue is the fixture secret of the scan tests; it is
// long enough to keep the §6.2 two-character prefix (>= ShortValueLen).
const scanSecretValue = "supersecretvalue123"

// errGitNotRepo stands in for a failing git selection.
var errGitNotRepo = errors.New("exit status 128: fatal: not a git repository")

// scanTestEnv returns the injectable dependencies of the scan command
// for a fake file selection and a pinned (empty) process environment:
// the resolution is then reproducible on any host.
func scanTestEnv(listed ...string) scanEnv {
	return scanEnv{
		gitPaths:  func([]string) ([]string, error) { return listed, nil },
		lookupEnv: func(string) (string, bool) { return "", false },
	}
}

// runScanCmd runs the scan command through the full CLI stack with an
// injected git and environment; it returns exit code, stdout and
// stderr. The fake selection records the git argument vectors so the
// tests can pin them.
func runScanCmd(t *testing.T, env scanEnv, args ...string) (code int, stdout, stderr string, gitCalls [][]string) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	gitPaths := env.gitPaths
	reg := cli.NewRegistry()
	reg.Register(newScanCommand(&outBuf, &errBuf, scanEnv{
		gitPaths: func(args []string) ([]string, error) {
			gitCalls = append(gitCalls, args)
			return gitPaths(args)
		},
		stagedReader: env.stagedReader,
		lookupEnv:    env.lookupEnv,
	}))
	code = cli.New(reg).Run(args, &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String(), gitCalls
}

// scanProject writes a scan fixture: the .env content defines the
// search set, the other files are the scan targets. It chdirs into the
// project (the scan loads the current directory).
func scanProject(t *testing.T, envContent string, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	if envContent != "" {
		if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(envContent), 0o644); err != nil {
			t.Fatalf("write .env: %v", err)
		}
	}
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	t.Chdir(dir)
	return dir
}

// scanFixtureNames lists the fixture files (sorted) of a scanProject
// call: the fake git selection scans exactly those.
func scanFixtureNames(files map[string]string) []string {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// assertScanClean asserts a leak-free run: exit 0 and none of the
// secrets in either output route (the redaction contract).
func assertScanClean(t *testing.T, code int, stdout, stderr string, secrets ...string) {
	t.Helper()
	if code != 0 {
		t.Errorf("exit code = %d, want 0 (stdout: %s, stderr: %s)", code, stdout, stderr)
	}
	assertNoSecrets(t, secrets, stdout, stderr)
}

// assertNoSecrets asserts that none of the secrets reaches any output
// route (WP E7S1: the report is redacted, always).
func assertNoSecrets(t *testing.T, secrets []string, outputs ...string) {
	t.Helper()
	for _, secret := range secrets {
		for _, out := range outputs {
			if strings.Contains(out, secret) {
				t.Errorf("raw secret %q appears in output:\n%s", secret, out)
			}
		}
	}
}

func TestScanLeakReport(t *testing.T) {
	tests := []struct {
		name string
		env  string
		// files maps the scan targets; the .env fixture is added by
		// scanProject.
		files map[string]string
		// pathArgs are the explicit PATH arguments appended to the
		// command (they replace the file selection).
		pathArgs []string
		// wantFinding is the expected stdout line (file:line:col: KEY: …).
		wantFinding string
		// wantMissing must not appear on stdout.
		wantMissing []string
		// wantSummary is the expected stderr summary fragment.
		wantSummary string
	}{
		{
			name:        "leak on its own line",
			env:         "API_TOKEN=" + scanSecretValue + "\n",
			files:       map[string]string{"config/app.yaml": "token: " + scanSecretValue + "\n"},
			wantFinding: "config/app.yaml:1:8: API_TOKEN: token: " + maskOf(scanSecretValue),
			wantSummary: "1 leak(s) in 1 file(s)",
		},
		{
			name:        "secret embedded mid-line reports the column",
			env:         "API_TOKEN=" + scanSecretValue + "\n",
			files:       map[string]string{"src/app.js": "function f() { return \"" + scanSecretValue + "\"; }\n"},
			wantFinding: "src/app.js:1:24: API_TOKEN:",
			wantSummary: "1 leak(s) in 1 file(s)",
		},
		{
			name:        "the leak on line three keeps its line number",
			env:         "API_TOKEN=" + scanSecretValue + "\n",
			files:       map[string]string{"notes.md": "# title\n\nleaked " + scanSecretValue + "\n"},
			wantFinding: "notes.md:3:8: API_TOKEN:",
		},
		{
			name:        "one finding per line: the leftmost secret wins",
			env:         "FIRST=firstsecretvalueaaa\nSECOND=secondsecretvalu\n",
			files:       map[string]string{"a.txt": "x firstsecretvalueaaa y secondsecretvalu\n"},
			wantFinding: "a.txt:1:3: FIRST:",
			// Both values are masked on the line, but only one finding is
			// reported and the leftmost key names it.
			wantMissing: []string{"SECOND:"},
		},
		{
			name:        "a clean project exits 0",
			env:         "API_TOKEN=" + scanSecretValue + "\n",
			files:       map[string]string{"readme.md": "# nothing to see here\n"},
			wantSummary: "clean",
		},
		{
			name:        "public values are not searched",
			env:         "# @public\nAPP_NAME=golock\nOTHER=" + scanSecretValue + "\n",
			files:       map[string]string{"a.txt": "APP_NAME=golock\n"},
			wantSummary: "clean",
		},
		{
			name:        "an empty value is not searched",
			env:         "EMPTY=\nOTHER=" + scanSecretValue + "\n",
			files:       map[string]string{"a.txt": "EMPTY=\nOTHER=x\n"},
			wantSummary: "clean",
		},
		{
			name:        "a short sensitive value is searched but fully masked",
			env:         "PIN=ab12cd\n",
			files:       map[string]string{"a.txt": "pin=ab12cd\n"},
			wantFinding: "a.txt:1:5: PIN: pin=" + maskOf("ab12cd"),
		},
		{
			name:        "a unicode column counts runes, not bytes",
			env:         "API_TOKEN=" + scanSecretValue + "\n",
			files:       map[string]string{"a.txt": "héllo " + scanSecretValue + "\n"},
			wantFinding: "a.txt:1:7: API_TOKEN:",
		},
		{
			name:        "an explicit path bypasses the selection",
			env:         "API_TOKEN=" + scanSecretValue + "\n",
			files:       map[string]string{"src/app.js": "leak " + scanSecretValue + "\n"},
			pathArgs:    []string{"src"},
			wantFinding: "src/app.js:1:6: API_TOKEN:",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scanProject(t, tt.env, tt.files)
			args := append([]string{"scan"}, tt.pathArgs...)
			code, stdout, stderr, _ := runScanCmd(t, scanTestEnv(scanFixtureNames(tt.files)...), args...)
			if tt.wantFinding != "" {
				if code != 1 {
					t.Errorf("exit code = %d, want 1 (stderr: %s)", code, stderr)
				}
				if !strings.Contains(stdout, tt.wantFinding) {
					t.Errorf("stdout lacks %q:\n%s", tt.wantFinding, stdout)
				}
				for _, missing := range tt.wantMissing {
					if strings.Contains(stdout, missing) {
						t.Errorf("stdout has %q, want it absent:\n%s", missing, stdout)
					}
				}
				assertNoSecrets(t, []string{scanSecretValue}, stdout, stderr)
			} else {
				assertScanClean(t, code, stdout, stderr, scanSecretValue)
			}
			if tt.wantSummary != "" && !strings.Contains(stderr, tt.wantSummary) {
				t.Errorf("stderr lacks %q:\n%s", tt.wantSummary, stderr)
			}
		})
	}
}

// maskOf is the §6.2 mask of a fixture value, taken from the model
// instead of hard-coding the mask rune.
func maskOf(value string) string {
	return sensitivity.Mask(value, sensitivity.DefaultOptions())
}

func TestScanSelectionModes(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want [][]string
	}{
		{
			name: "default: tracked plus untracked, gitignore respected",
			args: []string{"scan"},
			want: [][]string{{"ls-files", "--cached", "--others", "--exclude-standard", "-z"}},
		},
		{
			name: "--staged: the files staged for the next commit",
			args: []string{"scan", "--staged"},
			want: [][]string{{"diff", "--cached", "--name-only", "--diff-filter=ACMR", "--relative", "-z"}},
		},
		{
			name: "--include-ignored: the default selection plus the ignored files",
			args: []string{"scan", "--include-ignored"},
			want: [][]string{
				{"ls-files", "--cached", "--others", "--exclude-standard", "-z"},
				{"ls-files", "--cached", "--others", "--ignored", "--exclude-standard", "-z"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scanProject(t, "API_TOKEN="+scanSecretValue+"\n", nil)
			_, _, _, gitCalls := runScanCmd(t, scanTestEnv(), tt.args...)
			if len(gitCalls) != len(tt.want) {
				t.Fatalf("git calls = %v, want %v", gitCalls, tt.want)
			}
			for i, want := range tt.want {
				if !slices.Equal(gitCalls[i], want) {
					t.Errorf("git call %d = %v, want %v", i, gitCalls[i], want)
				}
			}
		})
	}
}

func TestScanSelectionDeduplicatesAndSorts(t *testing.T) {
	scanProject(t, "API_TOKEN="+scanSecretValue+"\n", map[string]string{
		"b.txt": "b " + scanSecretValue + "\n",
		"a.txt": "a " + scanSecretValue + "\n",
	})
	// The fake selection repeats and unsorts the paths: the report must
	// be deterministic and each file must be scanned once.
	code, stdout, stderr, _ := runScanCmd(t,
		scanEnv{
			gitPaths:  func([]string) ([]string, error) { return []string{"b.txt", "a.txt", "b.txt"}, nil },
			lookupEnv: func(string) (string, bool) { return "", false },
		}, "scan")
	if code != 1 {
		t.Fatalf("exit code = %d, want 1 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stdout, "a.txt:1:3") || !strings.Contains(stdout, "b.txt:1:3") {
		t.Errorf("stdout lacks a finding per file:\n%s", stdout)
	}
	if strings.Count(stdout, "b.txt:") != 1 {
		t.Errorf("b.txt reported %d times, want 1:\n%s", strings.Count(stdout, "b.txt:"), stdout)
	}
	if !strings.Contains(stderr, "2 leak(s) in 2 file(s)") {
		t.Errorf("stderr = %q, want the two-file summary", stderr)
	}
}

func TestScanSelectionConflicts(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{
			name: "staged and include-ignored are mutually exclusive",
			args: []string{"scan", "--staged", "--include-ignored"},
			want: "mutually exclusive",
		},
		{
			name: "explicit paths replace the selection",
			args: []string{"scan", "src", "--staged"},
			want: "replace the file selection",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scanProject(t, "API_TOKEN="+scanSecretValue+"\n", nil)
			code, _, stderr, gitCalls := runScanCmd(t, scanTestEnv(), tt.args...)
			if code != 1 {
				t.Errorf("exit code = %d, want 1", code)
			}
			if !strings.Contains(stderr, tt.want) {
				t.Errorf("stderr = %q, want it to contain %q", stderr, tt.want)
			}
			if len(gitCalls) != 0 {
				t.Errorf("git was called (%v) for a rejected combination", gitCalls)
			}
		})
	}
}

func TestScanGitFailureIsHard(t *testing.T) {
	scanProject(t, "API_TOKEN="+scanSecretValue+"\n", nil)
	env := scanEnv{
		gitPaths: func([]string) ([]string, error) {
			return nil, errGitNotRepo
		},
		lookupEnv: func(string) (string, bool) { return "", false },
	}
	code, _, stderr, _ := runScanCmd(t, env, "scan")
	if code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	for _, want := range []string{"git ls-files", "not a git repository", "git repository", "PATH arguments"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr, want)
		}
	}
}

func TestScanUnreadableFileWarns(t *testing.T) {
	scanProject(t, "API_TOKEN="+scanSecretValue+"\n", map[string]string{
		"a.txt": "leak " + scanSecretValue + "\n",
	})
	env := scanEnv{
		// The selection names a file that is not there (deleted between
		// listing and scanning, an unreadable path, …).
		gitPaths:  func([]string) ([]string, error) { return []string{"gone.txt", "a.txt"}, nil },
		lookupEnv: func(string) (string, bool) { return "", false },
	}
	code, stdout, stderr, _ := runScanCmd(t, env, "scan")
	if code != 1 {
		t.Errorf("exit code = %d, want 1 (the leak is still reported)", code)
	}
	if !strings.Contains(stderr, "could not read gone.txt") {
		t.Errorf("stderr = %q, want the unreadable-file warning", stderr)
	}
	if !strings.Contains(stdout, "a.txt:1:6") {
		t.Errorf("stdout lacks the finding of the readable file:\n%s", stdout)
	}
}

func TestScanSkipsBinaryFiles(t *testing.T) {
	tests := []struct {
		name    string
		content string
		// wantLeak reports whether the secret in the file is found.
		wantLeak bool
	}{
		{
			name:     "a NUL byte in the first kilobytes marks a binary file",
			content:  "\x00\x01\x02 " + scanSecretValue,
			wantLeak: false,
		},
		{
			name:     "a NUL beyond the probe keeps the file a text file",
			content:  strings.Repeat("x", binaryProbeLen+10) + " " + scanSecretValue + " \x00",
			wantLeak: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scanProject(t, "API_TOKEN="+scanSecretValue+"\n", map[string]string{"blob.bin": tt.content})
			code, stdout, stderr, _ := runScanCmd(t, scanTestEnv("blob.bin"), "scan")
			if tt.wantLeak {
				if code != 1 || !strings.Contains(stdout, "blob.bin:") {
					t.Errorf("exit = %d, stdout = %q, want the leak of a text file", code, stdout)
				}
				assertNoSecrets(t, []string{scanSecretValue}, stdout, stderr)
				return
			}
			assertScanClean(t, code, stdout, stderr, scanSecretValue)
			if !strings.Contains(stderr, "1 binary file(s) skipped") {
				t.Errorf("stderr = %q, want the binary-skip count", stderr)
			}
		})
	}
}

func TestScanFlagsUnencryptedFrozenFile(t *testing.T) {
	t.Run("plaintext artifact is flagged by name", func(t *testing.T) {
		// The artifact holds the resolved values in clear text; the
		// flag names the file and the report never prints its content.
		scanProject(t, "API_TOKEN="+scanSecretValue+"\n", map[string]string{
			freeze.DefaultFileName: `{"frozen":true,"config":{"API_TOKEN":{"value":"` + scanSecretValue + `"}}}` + "\n",
		})
		code, stdout, stderr, _ := runScanCmd(t, scanTestEnv(freeze.DefaultFileName), "scan")
		if code != 1 {
			t.Errorf("exit code = %d, want 1 (the secret in the artifact is a leak)", code)
		}
		if !strings.Contains(stderr, "unencrypted frozen env file: "+freeze.DefaultFileName) {
			t.Errorf("stderr = %q, want the frozen-file warning", stderr)
		}
		if !strings.Contains(stderr, blobcrypto.KeyEnvVar) {
			t.Errorf("stderr = %q, want the key env var hint", stderr)
		}
		// The value inside the artifact is reported redacted; the raw
		// secret never is (the flag itself names the file only).
		if !strings.Contains(stdout, `"value":"`+maskOf(scanSecretValue)) {
			t.Errorf("stdout lacks the redacted artifact line:\n%s", stdout)
		}
		assertNoSecrets(t, []string{scanSecretValue}, stdout, stderr)
	})

	t.Run("an encrypted artifact is not flagged", func(t *testing.T) {
		key, err := blobcrypto.ParseKey(testBlobKey)
		if err != nil {
			t.Fatalf("parse blob key: %v", err)
		}
		envelope, err := key.Encrypt([]byte(`{"frozen":true}`))
		if err != nil {
			t.Fatalf("encrypt artifact: %v", err)
		}
		scanProject(t, "API_TOKEN="+scanSecretValue+"\n", map[string]string{
			// The envelope carries no plaintext secret: nothing leaks
			// and nothing is flagged.
			freeze.DefaultFileName: string(envelope) + "\n",
			"clean.txt":            "nothing here\n",
		})
		code, stdout, stderr, _ := runScanCmd(t, scanTestEnv(freeze.DefaultFileName, "clean.txt"), "scan")
		assertScanClean(t, code, stdout, stderr, scanSecretValue)
		if strings.Contains(stderr, "unencrypted frozen env file") {
			t.Errorf("stderr = %q, want no frozen-file warning", stderr)
		}
	})

	t.Run("an unreadable artifact is flagged (fail-safe)", func(t *testing.T) {
		scanProject(t, "API_TOKEN="+scanSecretValue+"\n", nil)
		code, _, stderr, _ := runScanCmd(t,
			scanEnv{
				gitPaths:  func([]string) ([]string, error) { return []string{freeze.DefaultFileName}, nil },
				lookupEnv: func(string) (string, bool) { return "", false },
			}, "scan")
		if code != 0 {
			t.Errorf("exit code = %d, want 0 (no leak, only the flag)", code)
		}
		if !strings.Contains(stderr, "unencrypted frozen env file") {
			t.Errorf("stderr = %q, want the fail-safe frozen-file warning", stderr)
		}
	})
}

func TestScanExplicitPathsAndGlobs(t *testing.T) {
	t.Run("a glob selects the matching files", func(t *testing.T) {
		scanProject(t, "API_TOKEN="+scanSecretValue+"\n", map[string]string{
			"src/a.js":   "leak " + scanSecretValue + "\n",
			"src/b.json": `{}` + "\n",
			"other.txt":  "leak " + scanSecretValue + "\n",
		})
		code, stdout, _, _ := runScanCmd(t, scanTestEnv(), "scan", "src/*.js")
		if code != 1 {
			t.Errorf("exit code = %d, want 1", code)
		}
		if !strings.Contains(stdout, "src/a.js:1:6") {
			t.Errorf("stdout lacks the globbed finding:\n%s", stdout)
		}
		if strings.Contains(stdout, "other.txt") {
			t.Errorf("stdout has a file outside the glob:\n%s", stdout)
		}
		assertNoSecrets(t, []string{scanSecretValue}, stdout)
	})

	t.Run("a directory is walked, .git is skipped", func(t *testing.T) {
		scanProject(t, "API_TOKEN="+scanSecretValue+"\n", map[string]string{
			"src/deep/a.js": "leak " + scanSecretValue + "\n",
			".git/objects":  "leak " + scanSecretValue + "\n",
		})
		code, stdout, _, _ := runScanCmd(t, scanTestEnv(), "scan", ".")
		if code != 1 {
			t.Errorf("exit code = %d, want 1", code)
		}
		if !strings.Contains(stdout, filepath.Join("src", "deep", "a.js")+":1:6") {
			t.Errorf("stdout lacks the nested finding:\n%s", stdout)
		}
		if strings.Contains(stdout, ".git") {
			t.Errorf("stdout scanned the git object database:\n%s", stdout)
		}
	})

	t.Run("a glob matching a directory walks it", func(t *testing.T) {
		scanProject(t, "API_TOKEN="+scanSecretValue+"\n", map[string]string{
			"src/deep/a.js": "leak " + scanSecretValue + "\n",
		})
		code, stdout, _, _ := runScanCmd(t, scanTestEnv(), "scan", "src/*")
		if code != 1 {
			t.Errorf("exit code = %d, want 1", code)
		}
		if !strings.Contains(stdout, filepath.Join("src", "deep", "a.js")+":1:6") {
			t.Errorf("stdout lacks the finding below the globbed directory:\n%s", stdout)
		}
	})

	t.Run("a symlinked directory argument is walked", func(t *testing.T) {
		// The explicit argument is followed, symlinks included (the doc
		// contract): the argument is resolved before the walk, because
		// WalkDir lstats its root — a symlinked root would arrive as a
		// non-directory entry and contribute zero files silently
		// (bug round 1, finding 3: „clean, 0 file(s) scanned", exit 0).
		scanProject(t, "API_TOKEN="+scanSecretValue+"\n", map[string]string{
			"realdir/deep/a.js": "leak " + scanSecretValue + "\n",
		})
		if err := os.Symlink("realdir", "linkdir"); err != nil {
			t.Skipf("symlinks not supported here: %v", err)
		}
		code, stdout, stderr, _ := runScanCmd(t, scanTestEnv(), "scan", "linkdir")
		if code != 1 {
			t.Errorf("exit code = %d, want 1 (the link target leaks) (stderr: %s)", code, stderr)
		}
		if !strings.Contains(stdout, filepath.Join("realdir", "deep", "a.js")+":1:6") {
			t.Errorf("stdout lacks the finding below the symlinked directory:\n%s", stdout)
		}
		assertNoSecrets(t, []string{scanSecretValue}, stdout, stderr)
	})

	t.Run("a glob matching a symlinked directory walks it", func(t *testing.T) {
		// Same silent skip for a glob result that is a symlinked
		// directory (bug round 1, finding 3): the glob match goes
		// through the same resolution.
		scanProject(t, "API_TOKEN="+scanSecretValue+"\n", map[string]string{
			"realdir/deep/a.js": "leak " + scanSecretValue + "\n",
		})
		if err := os.Symlink("realdir", "linkdir"); err != nil {
			t.Skipf("symlinks not supported here: %v", err)
		}
		code, stdout, stderr, _ := runScanCmd(t, scanTestEnv(), "scan", "link*")
		if code != 1 {
			t.Errorf("exit code = %d, want 1 (the globbed link target leaks) (stderr: %s)", code, stderr)
		}
		if !strings.Contains(stdout, filepath.Join("realdir", "deep", "a.js")+":1:6") {
			t.Errorf("stdout lacks the finding below the globbed symlinked directory:\n%s", stdout)
		}
		assertNoSecrets(t, []string{scanSecretValue}, stdout, stderr)
	})

	t.Run("a literal path with glob metacharacters is scanned", func(t *testing.T) {
		// `app/[id]/page.tsx` (Next.js/Remix/SvelteKit): `[id]` is a
		// glob character class, so the empty glob match must fall back
		// to the literal path instead of dropping the file (bug round 1,
		// finding 2 — a dropped path read as "clean", exit 0).
		scanProject(t, "API_TOKEN="+scanSecretValue+"\n", map[string]string{
			"app/[id]/page.tsx": "leak " + scanSecretValue + "\n",
		})
		code, stdout, stderr, _ := runScanCmd(t, scanTestEnv(), "scan", "app/[id]/page.tsx")
		if code != 1 {
			t.Errorf("exit code = %d, want 1 (the literal file leaks) (stderr: %s)", code, stderr)
		}
		if !strings.Contains(stdout, filepath.Join("app", "[id]", "page.tsx")+":1:6") {
			t.Errorf("stdout lacks the finding of the metacharacter path:\n%s", stdout)
		}
		if strings.Contains(stderr, "matched no files") {
			t.Errorf("stderr = %q, want no no-match warning for an existing literal", stderr)
		}
		assertNoSecrets(t, []string{scanSecretValue}, stdout, stderr)
	})

	t.Run("a glob without a match warns and stays clean", func(t *testing.T) {
		scanProject(t, "API_TOKEN="+scanSecretValue+"\n", nil)
		code, _, stderr, _ := runScanCmd(t, scanTestEnv(), "scan", "nope*.zzz")
		assertScanClean(t, code, "", stderr)
		if !strings.Contains(stderr, "matched no files") {
			t.Errorf("stderr = %q, want the no-match warning", stderr)
		}
	})

	t.Run("a missing path is an error", func(t *testing.T) {
		scanProject(t, "API_TOKEN="+scanSecretValue+"\n", nil)
		code, _, stderr, _ := runScanCmd(t, scanTestEnv(), "scan", "nope.txt")
		if code != 1 {
			t.Errorf("exit code = %d, want 1", code)
		}
		if !strings.Contains(stderr, "nope.txt") {
			t.Errorf("stderr = %q, want the missing path", stderr)
		}
	})
}

func TestScanWithoutEnvFilesIsClean(t *testing.T) {
	// A project without any .env* file has an empty search set: scan
	// must not fail (a CI gate on a fresh checkout).
	scanProject(t, "", map[string]string{"a.txt": "anything\n"})
	code, _, stderr, _ := runScanCmd(t, scanTestEnv("a.txt"), "scan")
	assertScanClean(t, code, "", stderr)
	if !strings.Contains(stderr, "no sensitive values to search for") {
		t.Errorf("stderr = %q, want the empty-search-set warning", stderr)
	}
}

func TestScanDoesNotModifyProjectFiles(t *testing.T) {
	// scan is read-only: encrypted values are decrypted for the search
	// set, but no file is rewritten (WP E7S1 design note).
	store := cryptotest.StoreWithDefaultKey(t)
	cryptotest.UseStoreDir(t, store)
	locked := cryptotest.LockValue(t, store, "", scanSecretValue)
	dir := scanProject(t, "API_TOKEN="+locked+"\n", map[string]string{
		"src/app.js": "leak " + scanSecretValue + "\n",
	})
	before, err := os.ReadFile(filepath.Join(dir, ".env"))
	if err != nil {
		t.Fatalf("read .env: %v", err)
	}
	code, stdout, stderr, _ := runScanCmd(t, scanTestEnv("src/app.js"), "scan", "src")
	if code != 1 {
		t.Fatalf("exit code = %d, want 1 (the decrypted value leaked) (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stdout, "src/app.js:1:6: API_TOKEN:") {
		t.Errorf("stdout lacks the finding of the decrypted value:\n%s", stdout)
	}
	after, err := os.ReadFile(filepath.Join(dir, ".env"))
	if err != nil {
		t.Fatalf("read .env: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Errorf("scan modified the data source:\nbefore: %q\nafter:  %q", before, after)
	}
	assertNoSecrets(t, []string{scanSecretValue, locked}, stdout, stderr)
}

func TestScanRefusesGolockPlaceholder(t *testing.T) {
	// A golock(<prompt>) placeholder needs the interactive
	// encrypt/write-back flow; scan refuses it instead of prompting or
	// writing (read-only, non-interactive gate).
	store := cryptotest.StoreWithDefaultKey(t)
	cryptotest.UseStoreDir(t, store)
	dir := scanProject(t, "API_TOKEN=golock(\"enter the token\")\n", map[string]string{
		"a.txt": "nothing\n",
	})
	before, _ := os.ReadFile(filepath.Join(dir, ".env"))
	code, _, stderr, _ := runScanCmd(t, scanTestEnv("a.txt"), "scan")
	if code != 1 {
		t.Errorf("exit code = %d, want 1 (the resolution error is a failure)", code)
	}
	if !strings.Contains(stderr, "read-only") {
		t.Errorf("stderr = %q, want the refusal hint", stderr)
	}
	after, _ := os.ReadFile(filepath.Join(dir, ".env"))
	if !bytes.Equal(before, after) {
		t.Errorf("scan modified the data source: %q -> %q", before, after)
	}
}

func TestScanResolveErrorsAreScrubbed(t *testing.T) {
	// A resolution error can quote a raw value (§6.2): the error route
	// scrubs it like the load command does.
	scanProject(t, "API_TOKEN="+scanSecretValue+"\nBROKEN=${NO_SUCH_ITEM}\n", nil)
	code, _, stderr, _ := runScanCmd(t, scanTestEnv(), "scan")
	if code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	assertNoSecrets(t, []string{scanSecretValue}, stderr)
}

func TestScanGitignoreRespected(t *testing.T) {
	// The acceptance criterion needs the real git: an ignored file must
	// not be scanned (default), --include-ignored must add it, and
	// --staged must select only the staged files.
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not available:", err)
	}
	dir := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", name, err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %s: %v (%s)", strings.Join(args, " "), err, out)
		}
		return string(out)
	}
	git("init", "-q", ".")
	write(".env", "API_TOKEN="+scanSecretValue+"\n")
	write(".gitignore", "node_modules/\nsecrets/\n")
	write("src/app.js", "leak "+scanSecretValue+"\n")
	write("secrets/leaked.txt", "leak "+scanSecretValue+"\n")
	git("add", "-A")
	t.Chdir(dir)
	env := scanEnv{gitPaths: gitPaths, lookupEnv: func(string) (string, bool) { return "", false }}

	tests := []struct {
		name     string
		args     []string
		wantLeak bool
	}{
		{name: "default: the ignored file is not scanned", args: []string{"scan"}, wantLeak: false},
		{name: "--include-ignored: the ignored file is scanned", args: []string{"scan", "--include-ignored"}, wantLeak: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, stdout, stderr, _ := runScanCmd(t, env, tt.args...)
			ignored := strings.Contains(stdout, filepath.Join("secrets", "leaked.txt"))
			if ignored != tt.wantLeak {
				t.Errorf("ignored file scanned = %v, want %v (stdout: %s)", ignored, tt.wantLeak, stdout)
			}
			if !strings.Contains(stdout, filepath.Join("src", "app.js")) {
				t.Errorf("stdout lacks the tracked leak:\n%s", stdout)
			}
			assertNoSecrets(t, []string{scanSecretValue}, stdout, stderr)
		})
	}

	t.Run("--staged selects only the staged files", func(t *testing.T) {
		write("staged.txt", "leak "+scanSecretValue+"\n")
		git("add", "staged.txt")
		write("unstaged.txt", "leak "+scanSecretValue+"\n")
		code, stdout, stderr, _ := runScanCmd(t, env, "scan", "--staged")
		if code != 1 {
			t.Errorf("exit code = %d, want 1 (staged.txt leaks)", code)
		}
		if !strings.Contains(stdout, "staged.txt") {
			t.Errorf("stdout lacks the staged file:\n%s", stdout)
		}
		if strings.Contains(stdout, "unstaged.txt") {
			t.Errorf("stdout scanned the unstaged file:\n%s", stdout)
		}
		assertNoSecrets(t, []string{scanSecretValue}, stdout, stderr)
	})
}

func TestScanStagedScansStagedBytes(t *testing.T) {
	// Bug round 1, finding 1 (MED): --staged must scan the STAGED
	// (index) bytes, not the working-tree copies of the index-listed
	// file names. The working tree can diverge from the index after
	// `git add` (cleaned or removed WITHOUT re-staging), and the commit
	// records the INDEX content — the gate (the pre-commit hook runs
	// `golock scan --staged`) must catch the staged secret in both drift
	// shapes. No-drift behavior is unchanged: staged bytes == working
	// tree ⇒ the same report as the old working-tree read.
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not available:", err)
	}
	// newRepo builds a fresh git fixture (identity + empty init commit)
	// with the secret .env and chdirs into it; each subtest gets its own
	// repo so the staged sets stay independent.
	newRepo := func(t *testing.T) (string, func(args ...string)) {
		t.Helper()
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("API_TOKEN="+scanSecretValue+"\n"), 0o644); err != nil {
			t.Fatalf("write .env: %v", err)
		}
		git := func(args ...string) {
			t.Helper()
			cmd := exec.Command("git", args...)
			cmd.Dir = dir
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %s: %v (%s)", strings.Join(args, " "), err, out)
			}
		}
		git("init", "-q", ".")
		git("config", "user.email", "test@example.com")
		git("config", "user.name", "golock-test")
		git("commit", "-q", "--allow-empty", "-m", "init")
		t.Chdir(dir)
		return dir, git
	}
	write := func(t *testing.T, path, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	// env uses the REAL git selection AND the real staged reader (the
	// zero-value stagedReader default): the drift behavior needs both.
	env := scanEnv{gitPaths: gitPaths, lookupEnv: func(string) (string, bool) { return "", false }}

	t.Run("staged secret with a cleaned working-tree copy blocks", func(t *testing.T) {
		dir, git := newRepo(t)
		write(t, filepath.Join(dir, "leak.txt"), "leak "+scanSecretValue+"\n")
		git("add", "leak.txt")
		// Diverge WITHOUT re-staging: the working-tree copy is clean,
		// the index still holds the secret (the old working-tree read
		// would find nothing and exit 0 here).
		write(t, filepath.Join(dir, "leak.txt"), "clean content\n")
		if got := hookReadFile(t, filepath.Join(dir, "leak.txt")); !strings.Contains(got, "clean") {
			t.Fatalf("fixture broken: the working tree is not clean (%q)", got)
		}
		code, stdout, stderr, _ := runScanCmd(t, env, "scan", "--staged")
		if code != 1 {
			t.Errorf("exit code = %d, want 1 (the STAGED secret must block; stderr: %s)", code, stderr)
		}
		// The finding names the repo-relative path (never a temp path —
		// the report reads the staged blob directly, there is no
		// snapshot to map back from).
		if !strings.Contains(stdout, "leak.txt:1:6") {
			t.Errorf("stdout lacks the staged finding with the repo-relative path:\n%s", stdout)
		}
		if strings.Contains(stdout, dir) {
			t.Errorf("stdout reports a non-repo-relative path:\n%s", stdout)
		}
		if !strings.Contains(stderr, "1 leak(s)") {
			t.Errorf("stderr = %q, want the one-leak summary", stderr)
		}
		assertNoSecrets(t, []string{scanSecretValue}, stdout, stderr)
	})

	t.Run("staged-added file removed from the working tree blocks", func(t *testing.T) {
		dir, git := newRepo(t)
		write(t, filepath.Join(dir, "secret.txt"), "secret "+scanSecretValue+"\n")
		git("add", "secret.txt")
		// `git add secret.txt && rm secret.txt`: the staged-added file is
		// listed, but the working-tree copy is gone — the old os.Open
		// failed, runScan warned and exited 0, and the commit created the
		// file from the index WITH the secret.
		if err := os.Remove(filepath.Join(dir, "secret.txt")); err != nil {
			t.Fatalf("remove secret.txt: %v", err)
		}
		code, stdout, stderr, _ := runScanCmd(t, env, "scan", "--staged")
		if code != 1 {
			t.Errorf("exit code = %d, want 1 (the staged blob is readable even though the working-tree file is gone; stderr: %s)", code, stderr)
		}
		if !strings.Contains(stdout, "secret.txt:1:8") {
			t.Errorf("stdout lacks the staged finding:\n%s", stdout)
		}
		assertNoSecrets(t, []string{scanSecretValue}, stdout, stderr)
	})

	t.Run("no drift: a clean staged set with a dirty untracked file stays clean", func(t *testing.T) {
		// The E7S1 no-drift contract: the selection lists only the staged
		// files, and staged bytes == working tree ⇒ the same result as
		// the old working-tree read.
		dir, git := newRepo(t)
		write(t, filepath.Join(dir, "clean.txt"), "nothing to see\n")
		git("add", "clean.txt")
		write(t, filepath.Join(dir, "unstaged.txt"), "leak "+scanSecretValue+"\n")
		code, stdout, stderr, _ := runScanCmd(t, env, "scan", "--staged")
		assertScanClean(t, code, stdout, stderr, scanSecretValue)
		if strings.Contains(stdout, "unstaged.txt") {
			t.Errorf("stdout scanned the unstaged file:\n%s", stdout)
		}
	})

	t.Run("no drift: a staged secret without divergence is caught as before", func(t *testing.T) {
		dir, git := newRepo(t)
		write(t, filepath.Join(dir, "leak.txt"), "leak "+scanSecretValue+"\n")
		git("add", "leak.txt")
		// No divergence: the staged blob and the working-tree file are
		// identical — the report must be the one E7S1 always produced.
		code, stdout, stderr, _ := runScanCmd(t, env, "scan", "--staged")
		if code != 1 {
			t.Errorf("exit code = %d, want 1 (stderr: %s)", code, stderr)
		}
		if !strings.Contains(stdout, "leak.txt:1:6: API_TOKEN:") {
			t.Errorf("stdout lacks the unchanged no-drift report:\n%s", stdout)
		}
		assertNoSecrets(t, []string{scanSecretValue}, stdout, stderr)
	})
}

func TestGitStagedReaderStreamsBlob(t *testing.T) {
	// Bug round 2, finding 1 (LOW): the staged reader must NOT buffer
	// the whole blob — a multi-GB staged asset must be scanned with
	// bounded memory (E7S1's streaming design), never ballooning the
	// pre-commit hook into an OOM kill. These subtests pin the
	// streaming contract of the production reader against a fake git
	// that produces blobs in a controlled way:
	// (a) the reader is handed over BEFORE the producer finished
	// (the old implementation ran `git cat-file` into a bytes.Buffer
	// and blocked until EOF — full residency before the scan),
	// (b) Close on a partially-read stream drains it without hanging
	// (the binary-skip probe stops after the first 8 KiB; an
	// undrained pipe would block the producer and Wait forever),
	// (c) a failed `git cat-file` surfaces after the stream, with
	// git's stderr (the fail-open warning posture).
	shimDir := t.TempDir()
	marker := filepath.Join(shimDir, "produced.done")
	script := "#!/bin/sh\n" +
		"if [ \"$1\" != \"cat-file\" ]; then exit 1; fi\n" +
		"case \"$3\" in\n" +
		"*fail.txt)\n" +
		"	echo \"fatal: not a valid object name\" >&2\n" +
		"	exit 128\n" +
		"	;;\n" +
		"*fast.txt)\n" +
		"	dd if=/dev/zero bs=1048576 count=16 2>/dev/null\n" +
		"	exit 0\n" +
		"	;;\n" +
		"esac\n" +
		// Fail fast on unknown paths — a mistyped case pattern must
		// not silently stream the slow blob.
		"case \"$3\" in\n" +
		"*big.txt) ;;\n" +
		"*) exit 1 ;;\n" +
		"esac\n" +
		"i=0\n" +
		"while [ \"$i\" -lt 8 ]; do\n" +
		"	dd if=/dev/zero bs=65536 count=16 2>/dev/null\n" +
		"	sleep 0.5\n" +
		"	i=$((i+1))\n" +
		"done\n" +
		"touch '" + marker + "'\n" +
		"exit 0\n"
	shim := filepath.Join(shimDir, "git")
	if err := os.WriteFile(shim, []byte(script), 0o755); err != nil {
		t.Fatalf("write git shim: %v", err)
	}
	t.Setenv("PATH", shimDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	const slowBlobBytes = 8 * 65536 * 16 // 8 MiB, streamed in 8 slow chunks

	t.Run("the reader streams: it returns before the blob is produced", func(t *testing.T) {
		rc, err := gitStagedReader("big.txt")
		if err != nil {
			t.Fatalf("gitStagedReader: %v", err)
		}
		// Deterministic anti-buffering pin: the producer signals only
		// AFTER its last chunk — a whole-blob reader cannot return
		// here at all (it would block until the stream ended).
		if _, err := os.Stat(marker); err == nil {
			t.Fatal("the reader returned only after the whole blob was produced (buffered, not streamed)")
		}
		data, err := io.ReadAll(rc)
		if err != nil {
			t.Fatalf("read blob: %v", err)
		}
		if closeErr := rc.Close(); closeErr != nil {
			t.Fatalf("Close: %v", closeErr)
		}
		if len(data) != slowBlobBytes {
			t.Errorf("blob = %d bytes, want %d (the stream must carry the whole blob)", len(data), slowBlobBytes)
		}
	})

	t.Run("Close drains a partially-read stream without hanging", func(t *testing.T) {
		// The binary-skip shape: the scanner stops after the probe
		// while the producer is still blocked writing the rest into
		// the pipe — Close must drain it so Wait cannot hang.
		rc, err := gitStagedReader("fast.txt") // 16 MiB, produced at once
		if err != nil {
			t.Fatalf("gitStagedReader: %v", err)
		}
		head := make([]byte, binaryProbeLen)
		if _, err := io.ReadFull(rc, head); err != nil {
			t.Fatalf("read probe head: %v", err)
		}
		done := make(chan error, 1)
		go func() { done <- rc.Close() }()
		select {
		case closeErr := <-done:
			if closeErr != nil {
				t.Fatalf("Close: %v", closeErr)
			}
		case <-time.After(60 * time.Second):
			t.Fatal("Close hung: the undrained pipe blocked the producer")
		}
	})

	t.Run("a failed cat-file surfaces from Close with git's stderr", func(t *testing.T) {
		rc, err := gitStagedReader("fail.txt")
		if err != nil {
			t.Fatalf("gitStagedReader: %v", err)
		}
		data, err := io.ReadAll(rc)
		if err != nil {
			t.Fatalf("read blob: %v", err)
		}
		if len(data) != 0 {
			t.Errorf("blob = %q, want empty", data)
		}
		closeErr := rc.Close()
		if closeErr == nil {
			t.Fatal("Close = nil, want the git failure")
		}
		if !strings.Contains(closeErr.Error(), "not a valid object name") {
			t.Errorf("Close error = %q, want git's stderr in it", closeErr)
		}
	})

	t.Run("runScan skips a streamed binary blob without hanging", func(t *testing.T) {
		// The end-to-end drain path: the binary probe stops after the
		// first 8 KiB while the (slow) producer keeps writing — the
		// scan must finish with the binary-skip stat instead of
		// deadlocking on the pipe or buffering the blob.
		scanProject(t, "API_TOKEN="+scanSecretValue+"\n", nil)
		code, stdout, stderr, _ := runScanCmd(t, scanTestEnv("big.txt"), "scan", "--staged")
		if code != 0 {
			t.Errorf("exit code = %d, want 0 (stdout: %s)", code, stdout)
		}
		if !strings.Contains(stderr, "1 binary file(s) skipped") {
			t.Errorf("stderr = %q, want the binary-skip stat", stderr)
		}
		assertNoSecrets(t, []string{scanSecretValue}, stdout, stderr)
	})
}

func TestScanStagedScansLargeStagedBlob(t *testing.T) {
	// Bug round 2, finding 1: the streamed staged reader keeps the
	// E7S1 result contract for blobs far beyond any buffer — an
	// 8 MiB staged file with the secret on its LAST line is found
	// (correct line number, redacted), the scan neither hangs nor
	// needs the blob resident (the streaming pin itself is
	// TestGitStagedReaderStreamsBlob).
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not available:", err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("API_TOKEN="+scanSecretValue+"\n"), 0o644); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %s: %v (%s)", strings.Join(args, " "), err, out)
		}
	}
	git("init", "-q", ".")
	git("config", "user.email", "test@example.com")
	git("config", "user.name", "golock-test")
	git("commit", "-q", "--allow-empty", "-m", "init")
	var blob strings.Builder
	filler := strings.Repeat("x", 1023) + "\n"
	for range 8192 {
		blob.WriteString(filler)
	}
	blob.WriteString("leak " + scanSecretValue + "\n")
	if err := os.WriteFile(filepath.Join(dir, "big.txt"), []byte(blob.String()), 0o644); err != nil {
		t.Fatalf("write big.txt: %v", err)
	}
	git("add", "big.txt")
	t.Chdir(dir)
	env := scanEnv{gitPaths: gitPaths, lookupEnv: func(string) (string, bool) { return "", false }}
	code, stdout, stderr, _ := runScanCmd(t, env, "scan", "--staged")
	if code != 1 {
		t.Fatalf("exit code = %d, want 1 (the secret on the last line of an 8 MiB blob; stderr: %s)", code, stderr)
	}
	if !strings.Contains(stdout, "big.txt:8193:6: API_TOKEN:") {
		t.Errorf("stdout lacks the finding on the blob's last line:\n%s", stdout)
	}
	if !strings.Contains(stderr, "1 leak(s) in 1 file(s)") {
		t.Errorf("stderr = %q, want the one-leak summary", stderr)
	}
	assertNoSecrets(t, []string{scanSecretValue}, stdout, stderr)
}

func TestEachScanLine(t *testing.T) {
	tests := []struct {
		name    string
		content string
		// want lists the lines eachScanLine reported, as
		// "<lineNo>=<content>".
		want []string
	}{
		{name: "empty file", content: "", want: nil},
		{name: "one line with newline", content: "a\n", want: []string{"1=a"}},
		{name: "last line without newline", content: "a\nb", want: []string{"1=a", "2=b"}},
		{name: "blank lines keep their number", content: "\n\na\n", want: []string{"1=", "2=", "3=a"}},
		{name: "carriage return stays in the line", content: "a\r\n", want: []string{"1=a\r"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			r := bufio.NewReaderSize(strings.NewReader(tt.content), scanReadBuffer)
			err := eachScanLine(r, func(lineNo int, line []byte) {
				got = append(got, strconv.Itoa(lineNo)+"="+string(line))
			})
			if err != nil {
				t.Fatalf("eachScanLine: %v", err)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("lines = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestEachScanLineLongLine(t *testing.T) {
	// A line longer than the cap is reported truncated and its
	// remainder discarded: the following lines keep their numbers.
	long := strings.Repeat("x", maxScanLineBytes+1024)
	content := "first\n" + long + "\nthird\n"
	r := bufio.NewReaderSize(strings.NewReader(content), scanReadBuffer)
	var got []string
	err := eachScanLine(r, func(lineNo int, line []byte) {
		got = append(got, strconv.Itoa(lineNo)+":"+strconv.Itoa(len(line)))
	})
	if err != nil {
		t.Fatalf("eachScanLine: %v", err)
	}
	want := []string{"1:5", "2:" + strconv.Itoa(maxScanLineBytes), "3:5"}
	if !slices.Equal(got, want) {
		t.Errorf("lines = %q, want %q", got, want)
	}
}

func TestWindowLine(t *testing.T) {
	tests := []struct {
		name      string
		runes     int
		matchRune int
		// wantLen is the accepted output length: short lines are exact,
		// windowed lines carry the two "..." markers.
		wantExact string
	}{
		{name: "a short line is unchanged", runes: 10, matchRune: 2, wantExact: strings.Repeat("a", 10)},
		{name: "a long line is windowed around the match", runes: reportRunes + 500, matchRune: reportRunes + 200},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := windowLine([]rune(strings.Repeat("a", tt.runes)), tt.matchRune)
			runes := len([]rune(got))
			if tt.wantExact != "" {
				if got != tt.wantExact {
					t.Errorf("windowLine = %q, want %q", got, tt.wantExact)
				}
				return
			}
			if runes != reportRunes+6 {
				t.Errorf("windowed line has %d runes, want %d (the window plus both markers)", runes, reportRunes+6)
			}
			if !strings.HasPrefix(got, "...") || !strings.HasSuffix(got, "...") {
				t.Errorf("windowed line lacks the cut markers: %q", got)
			}
		})
	}
}

// scanSetConfig builds the load.Config of the search-set unit tests:
// SHORT/LONG/TWICE are sensitive by the default rule, PUBLIC is
// explicitly non-sensitive (`@public`).
func scanSetConfig() *load.Config {
	cfg := &load.Config{Items: map[string]*load.Item{}}
	for _, key := range []string{"SHORT", "LONG", "TWICE", "PUBLIC"} {
		item := &load.Item{Key: key, RawValue: "x"}
		if key == "PUBLIC" {
			item.Decorators = []*envspec.Decorator{{
				Name: sensitivity.PublicDecoratorName,
				Kind: envspec.DecoratorBare,
			}}
		}
		cfg.Items[key] = item
	}
	return cfg
}

func TestScanSetSearch(t *testing.T) {
	// The search set is longest-first (the scrubMasked contract), the
	// keys are the item keys and duplicates collapse; non-sensitive
	// items are not searched at all.
	set := newScanSet(scanSetConfig(), resolve.Result{
		"SHORT":  "abcdef",
		"LONG":   scanSecretValue,
		"TWICE":  scanSecretValue,
		"PUBLIC": "golock",
	})
	if len(set.secrets) != 2 {
		t.Fatalf("search set = %+v, want 2 entries (LONG and SHORT; PUBLIC is not sensitive, TWICE duplicates LONG)", set.secrets)
	}
	if string(set.secrets[0].value) != scanSecretValue || set.secrets[0].key != "LONG" {
		t.Errorf("first secret = %+v, want LONG (longest first)", set.secrets[0])
	}
	if set.secrets[1].key != "SHORT" {
		t.Errorf("second secret = %+v, want SHORT", set.secrets[1])
	}
	if set.empty() {
		t.Error("empty() = true for a non-empty search set")
	}
	match, ok := set.find([]byte("x " + scanSecretValue + " y"))
	if !ok || match.key != "LONG" || match.col != 3 {
		t.Errorf("find = %+v (ok=%v), want LONG at column 3", match, ok)
	}
	if _, ok := set.find([]byte("nothing here")); ok {
		t.Error("find reported a match in a clean line")
	}
	scrubbed := set.scrub("token " + scanSecretValue)
	if strings.Contains(scrubbed, scanSecretValue) || scrubbed != "token "+maskOf(scanSecretValue) {
		t.Errorf("scrub = %q, want the masked line", scrubbed)
	}
}

func TestScanSetKeepsCompositeShapedValues(t *testing.T) {
	// resolve.Result carries plain strings, so a brace/bracket-shaped
	// resolved value (e.g. a JSON blob from the process.env layer) IS
	// substring-searchable: it stays in the search set, is found, and
	// its report mask is the full form (one MaskRune per rune —
	// length preserving, so the report columns hold). Dropping it from
	// the search set would let a real leak read as clean.
	tests := []struct {
		name  string
		key   string
		value string
	}{
		{name: "brace-shaped (JSON blob)", key: "SHORT", value: `{"api_key":"abc123"}`},
		{name: "bracket-shaped (array literal)", key: "TWICE", value: "[1, 2, 3]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			set := newScanSet(scanSetConfig(), resolve.Result{
				tt.key: tt.value,
				"LONG": scanSecretValue,
			})
			if len(set.secrets) != 2 {
				t.Fatalf("search set = %+v, want 2 entries (the composite-shaped value must stay)", set.secrets)
			}
			match, ok := set.find([]byte("token " + tt.value + " end"))
			if !ok || match.key != tt.key || match.col != 7 {
				t.Errorf("find = %+v (ok=%v), want %s at column 7", match, ok, tt.key)
			}
			fullMask := strings.Repeat(string(sensitivity.MaskRune), len([]rune(tt.value)))
			scrubbed := set.scrub("token " + tt.value)
			if scrubbed != "token "+fullMask {
				t.Errorf("scrub = %q, want the fully masked line", scrubbed)
			}
			assertNoSecrets(t, []string{tt.value}, scrubbed)
		})
	}
}

func TestScanSearchesCompositeShapedEnvValue(t *testing.T) {
	// The process.env layer (the highest resolution layer) can deliver
	// a JSON-shaped blob; the resolved value is a plain string and
	// must be searched and reported — never dropped from the search
	// set as "composite" (bug round 1, finding 1).
	blob := `{"service-account":"secret-sa-blob-99"}`
	scanProject(t, "API_TOKEN="+scanSecretValue+"\n", map[string]string{
		"src/app.js": "const cfg = " + blob + "\n",
	})
	env := scanEnv{
		gitPaths: func([]string) ([]string, error) { return []string{"src/app.js"}, nil },
		lookupEnv: func(key string) (string, bool) {
			if key == "API_TOKEN" {
				return blob, true
			}
			return "", false
		},
	}
	code, stdout, stderr, _ := runScanCmd(t, env, "scan")
	if code != 1 {
		t.Fatalf("exit code = %d, want 1 (the blob leaked) (stderr: %s)", code, stderr)
	}
	wantMasked := "const cfg = " + strings.Repeat(string(sensitivity.MaskRune), len([]rune(blob)))
	if !strings.Contains(stdout, "src/app.js:1:13: API_TOKEN: "+wantMasked) {
		t.Errorf("stdout lacks the fully masked finding:\n%s", stdout)
	}
	if strings.Contains(stderr, "composite") {
		t.Errorf("stderr = %q, want no composite-skip stat", stderr)
	}
	assertNoSecrets(t, []string{blob, `"service-account"`, "secret-sa-blob-99"}, stdout, stderr)
}

func TestScanSetFindPrefersLongerAtEqualOffset(t *testing.T) {
	// The find tie-break the (corrected) doc comment describes: the
	// secrets are sorted longest-first and the comparison is strict,
	// so on equal offsets the longer value wins; equal-length values
	// cannot start at the same offset (duplicates collapse by value).
	// (Bug round 1, finding 4 — comment-only fix, the behaviour is
	// pinned here.)
	set := newScanSet(scanSetConfig(), resolve.Result{
		"SHORT": "foo",
		"LONG":  "foobar",
	})
	tests := []struct {
		name    string
		line    string
		wantKey string
		wantCol int
	}{
		{name: "equal offsets: the longer value wins", line: "foobar", wantKey: "LONG", wantCol: 1},
		{name: "the shorter value alone is found too", line: "x foo y", wantKey: "SHORT", wantCol: 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			match, ok := set.find([]byte(tt.line))
			if !ok || match.key != tt.wantKey || match.col != tt.wantCol {
				t.Errorf("find(%q) = %+v (ok=%v), want %s at column %d", tt.line, match, ok, tt.wantKey, tt.wantCol)
			}
		})
	}
}

func TestScanSetEmpty(t *testing.T) {
	set := newScanSet(scanSetConfig(), resolve.Result{"PUBLIC": "golock"})
	if !set.empty() {
		t.Errorf("search set = %+v, want empty (only a public item)", set.secrets)
	}
	if !newScanSet(nil, nil).empty() {
		t.Error("a nil config must yield an empty search set")
	}
}
