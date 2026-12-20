package commands

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/typeconv"
)

// runInitCmd executes the init command through the full CLI stack
// (registry + kong + command) and returns exit code, stdout, stderr.
func runInitCmd(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(NewInitCommand(&outBuf, &errBuf))
	code = cli.New(reg).Run(args, &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String()
}

// mustWriteFile writes content to name inside dir, failing the test on error.
func mustWriteFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

// assertSchemaValid checks the WP E3S6 self-validation contract
// independently of the implementation: the content parses as an
// env-spec document (E1S1) and every @type decorator carries a
// builtin type of the typeconv registry (E2S5).
func assertSchemaValid(t *testing.T, content string) {
	t.Helper()
	file, err := envspec.Parse(content)
	if err != nil {
		t.Fatalf("generated schema not parseable: %v", err)
	}
	reg := typeconv.NewRegistry()
	seen := 0
	for _, node := range file.Nodes {
		item, ok := node.(*envspec.ConfigItem)
		if !ok {
			continue
		}
		for _, d := range item.Decorators {
			if d.Name != "type" {
				continue
			}
			seen++
			spec, err := typeconv.ParseSpec(strings.TrimSpace(d.Raw))
			if err != nil {
				t.Fatalf("key %s: bad type spec %q: %v", item.Key, d.Raw, err)
			}
			if !reg.Has(spec.Name) {
				t.Fatalf("key %s: unknown type %q", item.Key, spec.Name)
			}
		}
	}
	if seen == 0 {
		t.Fatal("generated schema carries no @type decorators")
	}
}

const initExampleFixture = `# example file
APP_NAME=golock
APP_PORT=8080
APP_RATIO=1.5
APP_DEBUG=true
APP_DESC="a quoted description"
`

func TestInitGeneratesSchemaFromExample(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	mustWriteFile(t, dir, ".env.example", initExampleFixture)

	code, stdout, stderr := runInitCmd(t, "init", "--path", dir)
	if code != 0 || stderr != "" {
		t.Fatalf("exit=%d stderr=%q stdout=%q", code, stderr, stdout)
	}
	for _, want := range []string{"found .env.example", "created .env.schema from .env.example (5 keys)"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout missing %q: %q", want, stdout)
		}
	}
	data, err := os.ReadFile(filepath.Join(dir, ".env.schema"))
	if err != nil {
		t.Fatalf("read schema: %v", err)
	}
	content := string(data)
	assertSchemaValid(t, content)

	// Type derivation: bool→boolean, int/float→number, rest→string;
	// values are emitted empty; keys sorted deterministically.
	for _, want := range []string{
		"# @type=string\nAPP_DESC=\n",
		"# @type=boolean\nAPP_DEBUG=\n",
		"# @type=number\nAPP_PORT=\n",
		"# @type=number\nAPP_RATIO=\n",
		"# @type=string\nAPP_NAME=\n",
	} {
		if !strings.Contains(content, want) {
			t.Errorf("schema missing %q in:\n%s", want, content)
		}
	}
	// Deterministic sorted key order.
	keys := []string{"APP_DEBUG", "APP_DESC", "APP_NAME", "APP_PORT", "APP_RATIO"}
	prev := -1
	for _, k := range keys {
		i := strings.Index(content, "\n"+k+"=")
		if i <= prev {
			t.Errorf("key %s out of sorted order", k)
		}
		prev = i
	}
}

func TestInitAgentMode(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	mustWriteFile(t, dir, ".env.example", initExampleFixture)

	// --agent runs without any TTY (the test harness has none) and
	// suppresses the human-oriented next-step hints.
	code, stdout, stderr := runInitCmd(t, "init", "--agent", "--path", dir)
	if code != 0 || stderr != "" {
		t.Fatalf("exit=%d stderr=%q stdout=%q", code, stderr, stdout)
	}
	if strings.Contains(stdout, "next:") {
		t.Errorf("--agent output must not contain next-step hints: %q", stdout)
	}
	if !strings.Contains(stdout, "created .env.schema") {
		t.Errorf("stdout missing created message: %q", stdout)
	}
	data, err := os.ReadFile(filepath.Join(dir, ".env.schema"))
	if err != nil {
		t.Fatalf("read schema: %v", err)
	}
	assertSchemaValid(t, string(data))

	// Reproducibility: a second run in a fresh dir yields identical bytes.
	dir2 := t.TempDir()
	mustWriteFile(t, dir2, ".env.example", initExampleFixture)
	if code, _, _ := runInitCmd(t, "init", "--agent", "--path", dir2); code != 0 {
		t.Fatalf("second run exit=%d", code)
	}
	data2, err := os.ReadFile(filepath.Join(dir2, ".env.schema"))
	if err != nil {
		t.Fatalf("read schema2: %v", err)
	}
	// Only the source-name header may differ (same source here: identical).
	if string(data) != string(data2) {
		t.Errorf("init --agent not deterministic:\n%s\n!=\n%s", data, data2)
	}
}

func TestInitFallsBackToSample(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	mustWriteFile(t, dir, ".env.sample", "SAMPLE_KEY=42\n")

	code, stdout, stderr := runInitCmd(t, "init", "--path", dir)
	if code != 0 || stderr != "" {
		t.Fatalf("exit=%d stderr=%q", code, stderr)
	}
	if !strings.Contains(stdout, "created .env.schema from .env.sample") {
		t.Errorf("stdout missing sample message: %q", stdout)
	}
	data, err := os.ReadFile(filepath.Join(dir, ".env.schema"))
	if err != nil {
		t.Fatalf("read schema: %v", err)
	}
	content := string(data)
	assertSchemaValid(t, content)
	if !strings.Contains(content, "# @type=number\nSAMPLE_KEY=\n") {
		t.Errorf("schema missing derived key:\n%s", content)
	}
}

func TestInitNeverOverwrites(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		files   map[string]string
		wantErr string // expected stderr substring
	}{
		{
			name: "existing schema untouched",
			files: map[string]string{
				".env.example": initExampleFixture,
				".env.schema":  "CUSTOM_KEY=custom\n",
			},
			wantErr: "warning: .env.schema already exists; leaving it untouched",
		},
		{
			name: "example alone does not touch .env",
			files: map[string]string{
				".env":         "REAL_KEY=real-value\n",
				".env.example": initExampleFixture,
			},
			wantErr: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			before := map[string]string{}
			for name, content := range tt.files {
				mustWriteFile(t, dir, name, content)
				before[name] = content
			}
			code, _, stderr := runInitCmd(t, "init", "--path", dir)
			if code != 0 {
				t.Fatalf("exit=%d (must be 0)", code)
			}
			if !strings.Contains(stderr, tt.wantErr) {
				t.Errorf("stderr=%q, want substring %q", stderr, tt.wantErr)
			}
			// Every pre-existing file is byte-identical afterwards.
			for name, content := range before {
				data, err := os.ReadFile(filepath.Join(dir, name))
				if err != nil {
					t.Fatalf("read %s: %v", name, err)
				}
				if string(data) != content {
					t.Errorf("%s was modified:\n%s", name, data)
				}
			}
			// In the existing-schema case no schema was written from
			// the example (content still the custom one, checked above).
		})
	}
}

func TestInitNoSource(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{
			name:  "empty dir",
			files: nil,
			want:  "no .env.example or .env.sample found; nothing to generate",
		},
		{
			name:  "only .env present",
			files: map[string]string{".env": "X=1\n"},
			want:  "no .env.example or .env.sample found; nothing to generate",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			for name, content := range tt.files {
				mustWriteFile(t, dir, name, content)
			}
			code, stdout, stderr := runInitCmd(t, "init", "--path", dir)
			if code != 0 || stderr != "" {
				t.Fatalf("exit=%d stderr=%q", code, stderr)
			}
			if !strings.Contains(stdout, tt.want) {
				t.Errorf("stdout=%q missing %q", stdout, tt.want)
			}
			if _, err := os.Stat(filepath.Join(dir, ".env.schema")); err == nil {
				t.Error("schema must not be created without an example source")
			}
		})
	}
}

func TestInitErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		setup func(t *testing.T) string
		want  string
	}{
		{
			name: "missing path",
			setup: func(t *testing.T) string {
				return filepath.Join(t.TempDir(), "nope")
			},
			want: "nope",
		},
		{
			name: "path is a file",
			setup: func(t *testing.T) string {
				dir := t.TempDir()
				mustWriteFile(t, dir, "file", "x")
				return filepath.Join(dir, "file")
			},
			want: "is not a directory",
		},
		{
			name: "malformed example",
			setup: func(t *testing.T) string {
				dir := t.TempDir()
				mustWriteFile(t, dir, ".env.example", "not a valid = line\n")
				return dir
			},
			want: "parse .env.example",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			target := tt.setup(t)
			code, _, stderr := runInitCmd(t, "init", "--path", target)
			if code != 1 {
				t.Fatalf("exit=%d, want 1", code)
			}
			if !strings.Contains(stderr, tt.want) {
				t.Errorf("stderr=%q missing %q", stderr, tt.want)
			}
		})
	}
}

func TestInitScansAllKnownFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	mustWriteFile(t, dir, ".env", "A=1\n")
	mustWriteFile(t, dir, ".env.example", "B=2\n")
	mustWriteFile(t, dir, ".env.sample", "C=3\n")
	mustWriteFile(t, dir, ".env.schema", "D=4\n")

	code, stdout, stderr := runInitCmd(t, "init", "--path", dir)
	if code != 0 {
		t.Fatalf("exit=%d", code)
	}
	for _, want := range []string{"found .env\n", "found .env.example\n", "found .env.sample\n", "found .env.schema\n"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout missing %q: %q", want, stdout)
		}
	}
	if !strings.Contains(stderr, "already exists") {
		t.Errorf("stderr missing overwrite warning: %q", stderr)
	}
}

func TestInitDuplicateKeyWarns(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	mustWriteFile(t, dir, ".env.example", "FOO=abc\nFOO=123\n")

	code, stdout, stderr := runInitCmd(t, "init", "--path", dir)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%q", code, stderr)
	}
	if !strings.Contains(stderr, "duplicate key FOO") {
		t.Errorf("stderr missing duplicate warning: %q", stderr)
	}
	if !strings.Contains(stdout, "created .env.schema from .env.example (1 keys)") {
		t.Errorf("stdout=%q", stdout)
	}
	data, err := os.ReadFile(filepath.Join(dir, ".env.schema"))
	if err != nil {
		t.Fatalf("read schema: %v", err)
	}
	// Last value wins (documented behavior), type derived from it.
	if !strings.Contains(string(data), "# @type=number\nFOO=\n") {
		t.Errorf("schema missing last-wins derivation:\n%s", data)
	}
	if strings.Contains(string(data), "abc") {
		t.Errorf("example values must not leak into schema:\n%s", data)
	}
}

func TestInitEmptyExampleNoSchema(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		content string
	}{
		{name: "empty example", content: ""},
		{name: "comment-only example", content: "# just a comment\n\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			mustWriteFile(t, dir, ".env.example", tt.content)

			code, stdout, stderr := runInitCmd(t, "init", "--path", dir)
			if code != 0 || stderr != "" {
				t.Fatalf("exit=%d stderr=%q", code, stderr)
			}
			if !strings.Contains(stdout, "example contains no keys; nothing to generate") {
				t.Errorf("stdout=%q missing no-keys message", stdout)
			}
			if _, err := os.Stat(filepath.Join(dir, ".env.schema")); err == nil {
				t.Error(".env.schema must not be created for a keyless example")
			}
		})
	}
}

func TestInitScanSkipsDirsAndDanglingSymlinks(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	// .env.example as a directory must not count as a found file and
	// must not be read as a source (previously: ReadFile exit 1).
	if err := os.Mkdir(filepath.Join(dir, ".env.example"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	// .env as a dangling symlink must not count as found.
	if err := os.Symlink(filepath.Join(dir, "nonexistent"), filepath.Join(dir, ".env")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	code, stdout, stderr := runInitCmd(t, "init", "--path", dir)
	if code != 0 || stderr != "" {
		t.Fatalf("exit=%d stderr=%q stdout=%q", code, stderr, stdout)
	}
	for _, name := range []string{".env", ".env.example"} {
		if strings.Contains(stdout, "found "+name) {
			t.Errorf("stdout must not report %q as found: %q", name, stdout)
		}
	}
	if !strings.Contains(stdout, "no .env.example or .env.sample found") {
		t.Errorf("stdout missing no-source message: %q", stdout)
	}
	if _, err := os.Stat(filepath.Join(dir, ".env.schema")); err == nil {
		t.Error(".env.schema must not be created")
	}
}
