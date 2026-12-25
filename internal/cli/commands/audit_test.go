package commands

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/cli"
	"github.com/ripmav/golock/internal/envspec"
)

// auditProject writes an audit fixture: the .env.schema content defines
// the schema keys (an empty string writes no schema file at all), the
// other files are the scan targets. It chdirs into the project (audit
// loads the current directory).
func auditProject(t *testing.T, schema string, files map[string]string) {
	t.Helper()
	dir := t.TempDir()
	if schema != "" {
		if err := os.WriteFile(filepath.Join(dir, ".env.schema"), []byte(schema), 0o644); err != nil {
			t.Fatalf("write .env.schema: %v", err)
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
}

// runAuditCmd runs the audit command through the full CLI stack; it
// returns exit code, stdout and stderr.
func runAuditCmd(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(NewAuditCommand(&outBuf, &errBuf))
	code = cli.New(reg).Run(args, &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String()
}

func TestAuditReferenceForms(t *testing.T) {
	// The acceptance criterion, one case per reference form: a key
	// referenced in code but absent from the schema is "missing in
	// schema" (exit 1), reported with its first site.
	tests := []struct {
		name string
		file string
		code string
	}{
		{name: "JS: process.env.X dot access", file: "app.js", code: "const t = process.env.API_TOKEN;"},
		{name: "JS: process.env optional chaining", file: "app.mjs", code: "const t = process?.env?.API_TOKEN;"},
		{name: "JS: process.env bracket double quotes", file: "app.ts", code: `const t = process.env["API_TOKEN"];`},
		{name: "JS: process.env bracket single quotes", file: "app.jsx", code: "const t = process.env['API_TOKEN'];"},
		{name: "JS: .vue single-file component", file: "app.vue", code: "<script>process.env.API_TOKEN;</script>"},
		{name: "JS: .mdx markup", file: "guide.mdx", code: "Run with process.env.API_TOKEN set."},
		{name: "Python: os.getenv", file: "app.py", code: `t = os.getenv("API_TOKEN")`},
		{name: "Python: os.environ item", file: "app.py", code: `t = os.environ["API_TOKEN"]`},
		{name: "Python: os.environ.get", file: "app.py", code: "t = os.environ.get('API_TOKEN')"},
		{name: "Go: os.Getenv", file: "app.go", code: `t := os.Getenv("API_TOKEN")`},
		{name: "Go: os.LookupEnv", file: "app.go", code: `t, ok := os.LookupEnv("API_TOKEN")`},
		{name: "Ruby: ENV bracket", file: "app.rb", code: `t = ENV["API_TOKEN"]`},
		{name: "Ruby: ENV fetch", file: "app.rb", code: `t = ENV.fetch("API_TOKEN")`},
		{name: "Ruby: ENV symbol", file: "app.rb", code: "t = ENV[:API_TOKEN]"},
		{name: "PHP: getenv", file: "app.php", code: `$t = getenv("API_TOKEN");`},
		{name: "PHP: $_ENV bracket", file: "app.php", code: `$t = $_ENV["API_TOKEN"];`},
		{name: "Rust: env::var", file: "app.rs", code: `let t = env::var("API_TOKEN");`},
		{name: "Rust: std::env::var", file: "app.rs", code: `let t = std::env::var("API_TOKEN");`},
		{name: "Rust: env! macro", file: "app.rs", code: `static T: &str = env!("API_TOKEN");`},
		{name: "Java: System.getenv", file: "App.java", code: `String t = System.getenv("API_TOKEN");`},
		{name: "C#: Environment.GetEnvironmentVariable", file: "App.cs", code: `var t = Environment.GetEnvironmentVariable("API_TOKEN");`},
		{name: "C#: two-argument overload", file: "App.cs", code: `var t = Environment.GetEnvironmentVariable("API_TOKEN", EnvironmentVariableTarget.Process);`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The schema defines another key only: API_TOKEN is missing,
			// the schema key itself is the only unused one.
			auditProject(t, "OTHER_KEY=x\n", map[string]string{tt.file: tt.code + "\n"})
			code, stdout, stderr := runAuditCmd(t, "audit")
			if code != 1 {
				t.Errorf("exit code = %d, want 1 (stderr: %s)", code, stderr)
			}
			if !strings.Contains(stdout, "Missing in schema: API_TOKEN ("+tt.file+":1)") {
				t.Errorf("stdout lacks the missing report:\n%s", stdout)
			}
		})
	}
}

func TestAuditReferenceFormsInSync(t *testing.T) {
	// Every ecosystem reference whose key IS in the schema: no drift,
	// exit 0 (the forms resolve against the schema keys).
	auditProject(t, "API_TOKEN=x\n", map[string]string{
		"app.js":    "process.env.API_TOKEN;\n",
		"app.ts":    `const t = process.env["API_TOKEN"];` + "\n",
		"app.mjs":   "process?.env?.API_TOKEN;\n",
		"app.py":    "os.getenv(\"API_TOKEN\")\nos.environ[\"API_TOKEN\"]\nos.environ.get('API_TOKEN')\n",
		"app.go":    "os.Getenv(\"API_TOKEN\")\nos.LookupEnv(\"API_TOKEN\")\n",
		"app.rb":    "ENV[\"API_TOKEN\"]\nENV[:API_TOKEN]\nENV.fetch(\"API_TOKEN\")\n",
		"app.php":   "getenv(\"API_TOKEN\");\n$_ENV[\"API_TOKEN\"];\n",
		"app.rs":    "env::var(\"API_TOKEN\");\nenv!(\"API_TOKEN\");\n",
		"App.java":  "System.getenv(\"API_TOKEN\");\n",
		"App.cs":    "Environment.GetEnvironmentVariable(\"API_TOKEN\");\n",
		"app.vue":   "process.env.API_TOKEN;\n",
		"guide.mdx": "process.env.API_TOKEN;\n",
	})
	code, stdout, stderr := runAuditCmd(t, "audit")
	if code != 0 {
		t.Errorf("exit code = %d, want 0 (stdout: %s, stderr: %s)", code, stdout, stderr)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want no drift report", stdout)
	}
	if !strings.Contains(stderr, "in sync") {
		t.Errorf("stderr = %q, want the in-sync summary", stderr)
	}
}

func TestAuditPlumbingExempt(t *testing.T) {
	// The acceptance criterion: execution plumbing (PATH, HOME, npm_*
	// and the rest of the documented list) is never reported as
	// missing; an application key in the same project still is.
	auditProject(t, "", map[string]string{
		"app.js": "process.env.PATH;\n" +
			"process.env.HOME;\n" +
			"process.env.npm_lifecycle_event;\n" +
			"process.env.NPM_CONFIG_REGISTRY;\n" +
			"process.env.TMPDIR;\n" +
			"process.env.NODE_OPTIONS;\n" +
			"process.env.APP_SECRET;\n",
		"app.py": "os.getenv(\"PYTHONPATH\")\nos.getenv(\"VIRTUAL_ENV\")\n",
		"app.go": "os.Getenv(\"LANG\")\n",
	})
	code, stdout, stderr := runAuditCmd(t, "audit")
	if code != 1 {
		t.Errorf("exit code = %d, want 1 (APP_SECRET still drifts) (stderr: %s)", code, stderr)
	}
	for _, key := range []string{
		"PATH", "HOME", "npm_lifecycle_event", "NPM_CONFIG_REGISTRY",
		"TMPDIR", "NODE_OPTIONS", "PYTHONPATH", "VIRTUAL_ENV", "LANG",
	} {
		if strings.Contains(stdout, key) {
			t.Errorf("stdout reports plumbing key %q:\n%s", key, stdout)
		}
	}
	if !strings.Contains(stdout, "Missing in schema: APP_SECRET") {
		t.Errorf("stdout lacks the non-plumbing missing report:\n%s", stdout)
	}
}

func TestAuditExtraPatterns(t *testing.T) {
	t.Run("first capture group is the env key", func(t *testing.T) {
		// The pattern captures TWO groups; the FIRST one names the env
		// key (§4.7), the second (the value fragment) is ignored. The
		// fileTypes list pulls the non-source .yaml file into the scan.
		schema := "# @auditExtraPatterns(regex(\"([A-Z_]+)\\s*=\\s*(\\w+)\"), fileTypes=[\".yaml\"])\n" +
			"\nAPI_TOKEN=x\n"
		auditProject(t, schema, map[string]string{
			"app.js":      "process.env.API_TOKEN;\n",
			"config.yaml": "MAILGUN_KEY = smtp://user\n",
		})
		code, stdout, stderr := runAuditCmd(t, "audit")
		if code != 1 {
			t.Errorf("exit code = %d, want 1 (stderr: %s)", code, stderr)
		}
		if !strings.Contains(stdout, "Missing in schema: MAILGUN_KEY (config.yaml:1)") {
			t.Errorf("stdout lacks the custom-pattern missing report:\n%s", stdout)
		}
		if strings.Contains(stdout, "smtp") {
			t.Errorf("stdout reports the second capture group as a key:\n%s", stdout)
		}
	})

	t.Run("fileTypes gates the pattern", func(t *testing.T) {
		// The .yaml file is scanned ONLY for the custom pattern: a
		// JS-style reference inside it is not captured (.yaml has no
		// ecosystem regexes).
		schema := "# @auditExtraPatterns(regex(\"secret:\\s*([A-Z_]+)\"), fileTypes=[\".yaml\"])\n" +
			"\nAPI_TOKEN=x\n"
		auditProject(t, schema, map[string]string{
			"app.js": "process.env.API_TOKEN;\n",
			"config.yaml": "secret: MAILGUN_KEY\n" +
				"process.env.NOT_SCANNED\n",
		})
		code, stdout, stderr := runAuditCmd(t, "audit")
		if code != 1 {
			t.Errorf("exit code = %d, want 1 (stderr: %s)", code, stderr)
		}
		if !strings.Contains(stdout, "Missing in schema: MAILGUN_KEY") {
			t.Errorf("stdout lacks the custom-pattern missing report:\n%s", stdout)
		}
		if strings.Contains(stdout, "NOT_SCANNED") {
			t.Errorf("stdout scanned a non-target reference form inside the .yaml file:\n%s", stdout)
		}
	})

	t.Run("no fileTypes: every recognized extension", func(t *testing.T) {
		// A pattern without fileTypes applies to the recognized
		// extensions only — here a .ts file carries the custom marker.
		schema := "# @auditExtraPatterns(regex(\"TODO_ENV\\(([A-Z_]+)\\)\"))\n" +
			"\nAPI_TOKEN=x\n"
		auditProject(t, schema, map[string]string{
			"app.ts": "// TODO_ENV(CUSTOM_KEY)\nprocess.env.API_TOKEN;\n",
		})
		code, stdout, stderr := runAuditCmd(t, "audit")
		if code != 1 {
			t.Errorf("exit code = %d, want 1 (stderr: %s)", code, stderr)
		}
		if !strings.Contains(stdout, "Missing in schema: CUSTOM_KEY (app.ts:1)") {
			t.Errorf("stdout lacks the custom-pattern missing report:\n%s", stdout)
		}
	})

	t.Run("a custom pattern cannot pull in a non-recognized extension without fileTypes", func(t *testing.T) {
		// Without fileTypes the pattern applies to recognized
		// extensions only: a .yaml file stays out of the scan. The
		// schema carries the decorator alone (no items), so a wrongly
		// scanned .yaml file (CUSTOM_KEY missing) is the only possible
		// drift — exit 0 proves the exclusion.
		schema := "# @auditExtraPatterns(regex(\"TODO_ENV\\(([A-Z_]+)\\)\"))\n"
		auditProject(t, schema, map[string]string{
			"config.yaml": "TODO_ENV(CUSTOM_KEY)\n",
		})
		code, stdout, _ := runAuditCmd(t, "audit")
		if code != 0 {
			t.Errorf("exit code = %d, want 0 (the .yaml file is not a scan target) (stdout: %s)", code, stdout)
		}
	})

	t.Run("an invalid regex is a hard error", func(t *testing.T) {
		// A typo in the schema must not read as "clean": the audit
		// fails with the pattern in the message (exit 1).
		schema := "# @auditExtraPatterns(regex(\"([A-Z_]+\"))\n" +
			"\nAPI_TOKEN=x\n"
		auditProject(t, schema, nil)
		code, _, stderr := runAuditCmd(t, "audit")
		if code != 1 {
			t.Errorf("exit code = %d, want 1", code)
		}
		if !strings.Contains(stderr, "does not compile") {
			t.Errorf("stderr = %q, want the compile-error message", stderr)
		}
	})

	t.Run("a regex without a capture group is a hard error", func(t *testing.T) {
		// The first capture group names the env key (§4.7): a
		// group-less pattern cannot report a key and must fail at
		// parse time (exit 1), not panic at scan time when m[1] is
		// indexed out of range.
		schema := "# @auditExtraPatterns(regex(\"TODO_ENV\\([A-Z_]+\\)\"))\n" +
			"\nAPI_TOKEN=x\n"
		auditProject(t, schema, map[string]string{
			"app.ts": "// TODO_ENV(CUSTOM_KEY)\n",
		})
		code, _, stderr := runAuditCmd(t, "audit")
		if code != 1 {
			t.Errorf("exit code = %d, want 1", code)
		}
		if strings.Contains(stderr, "panicked") {
			t.Errorf("audit panicked instead of failing cleanly: %s", stderr)
		}
		if !strings.Contains(stderr, "capture group") {
			t.Errorf("stderr = %q, want the capture-group error message", stderr)
		}
	})
}

func TestAuditMissingAndUnused(t *testing.T) {
	t.Run("drift: unused reported with its defining file, exit 1", func(t *testing.T) {
		auditProject(t, "USED_KEY=x\nUNUSED_KEY=y\n", map[string]string{
			"app.js": "process.env.USED_KEY;\n",
		})
		code, stdout, stderr := runAuditCmd(t, "audit")
		if code != 1 {
			t.Errorf("exit code = %d, want 1 (stderr: %s)", code, stderr)
		}
		if !strings.Contains(stdout, "Unused in schema: UNUSED_KEY (.env.schema)") {
			t.Errorf("stdout lacks the unused report:\n%s", stdout)
		}
		if strings.Contains(stdout, "Missing in schema") {
			t.Errorf("stdout has a missing report:\n%s", stdout)
		}
		if !strings.Contains(stderr, "0 missing, 1 unused") {
			t.Errorf("stderr = %q, want the drift summary", stderr)
		}
	})

	t.Run("drift: missing reported with its first site, exit 1", func(t *testing.T) {
		// Two reference sites: the report names the first one (the
		// walk is lexical, the lines are read in order).
		auditProject(t, "APP_KEY=x\n", map[string]string{
			"src/a.js": "// first\nconst a = process.env.MISSING_KEY;\n",
			"src/b.js": "process.env.MISSING_KEY;\n",
		})
		code, stdout, stderr := runAuditCmd(t, "audit")
		if code != 1 {
			t.Errorf("exit code = %d, want 1 (stderr: %s)", code, stderr)
		}
		if !strings.Contains(stdout, "Missing in schema: MISSING_KEY (src/a.js:2)") {
			t.Errorf("stdout lacks the first-site missing report:\n%s", stdout)
		}
		if !strings.Contains(stdout, "Unused in schema: APP_KEY") {
			t.Errorf("stdout lacks the unused report of the unreferenced schema key:\n%s", stdout)
		}
		if !strings.Contains(stderr, "1 missing, 1 unused") {
			t.Errorf("stderr = %q, want the drift summary", stderr)
		}
	})

	t.Run("sync: every key referenced, exit 0", func(t *testing.T) {
		auditProject(t, "A_KEY=x\nB_KEY=y\n", map[string]string{
			"app.js": "process.env.A_KEY;\nprocess.env.B_KEY;\n",
		})
		code, stdout, stderr := runAuditCmd(t, "audit")
		if code != 0 {
			t.Errorf("exit code = %d, want 0 (stdout: %s, stderr: %s)", code, stdout, stderr)
		}
		if stdout != "" {
			t.Errorf("stdout = %q, want no drift report", stdout)
		}
	})

	t.Run("no schema at all: every non-plumbing reference is missing", func(t *testing.T) {
		auditProject(t, "", map[string]string{
			"app.js": "process.env.ONLY_KEY;\n",
		})
		code, stdout, stderr := runAuditCmd(t, "audit")
		if code != 1 {
			t.Errorf("exit code = %d, want 1 (stderr: %s)", code, stderr)
		}
		if !strings.Contains(stdout, "Missing in schema: ONLY_KEY") {
			t.Errorf("stdout lacks the missing report:\n%s", stdout)
		}
		if !strings.Contains(stderr, "no schema keys defined") {
			t.Errorf("stderr = %q, want the empty-schema warning", stderr)
		}
	})
}

func TestAuditIgnoreDecorator(t *testing.T) {
	t.Run("@auditIgnore suppresses the unused report", func(t *testing.T) {
		// The decorator sits directly above the item (no blank line):
		// an item decorator (§4.6).
		auditProject(t, "USED=x\n# @auditIgnore\nLEGACY_KEY=y\n", map[string]string{
			"app.js": "process.env.USED;\n",
		})
		code, stdout, stderr := runAuditCmd(t, "audit")
		if code != 0 {
			t.Errorf("exit code = %d, want 0 (stdout: %s, stderr: %s)", code, stdout, stderr)
		}
	})

	t.Run("control: without the decorator the key is unused", func(t *testing.T) {
		auditProject(t, "USED=x\nLEGACY_KEY=y\n", map[string]string{
			"app.js": "process.env.USED;\n",
		})
		code, stdout, _ := runAuditCmd(t, "audit")
		if code != 1 {
			t.Errorf("exit code = %d, want 1", code)
		}
		if !strings.Contains(stdout, "Unused in schema: LEGACY_KEY") {
			t.Errorf("stdout lacks the unused report:\n%s", stdout)
		}
	})
}

func TestAuditIgnorePathsDecorator(t *testing.T) {
	t.Run("references below an ignored path do not count as missing", func(t *testing.T) {
		schema := "# @auditIgnorePaths(\"generated\")\n" +
			"\nAPP_KEY=x\n"
		auditProject(t, schema, map[string]string{
			"src/app.js":       "process.env.APP_KEY;\n",
			"generated/gen.js": "process.env.GEN_KEY;\n",
			"src/deep/x/y2.js": "process.env.DEEP_KEY;\n",
		})
		// GEN_KEY lives only below the ignored path; DEEP_KEY is a
		// genuine missing key (the ignore does not leak sideways).
		code, stdout, _ := runAuditCmd(t, "audit")
		if code != 1 {
			t.Errorf("exit code = %d, want 1 (DEEP_KEY still drifts)", code)
		}
		if strings.Contains(stdout, "GEN_KEY") {
			t.Errorf("stdout reports the ignored path:\n%s", stdout)
		}
		if !strings.Contains(stdout, "Missing in schema: DEEP_KEY") {
			t.Errorf("stdout lacks the non-ignored missing report:\n%s", stdout)
		}
	})

	t.Run("a key referenced only below an ignored path is unused", func(t *testing.T) {
		// The path exclusion affects the reference collection: the
		// schema key loses its only reference and drifts as unused.
		schema := "# @auditIgnorePaths(\"generated\")\n" +
			"\nGEN_KEY=x\n"
		auditProject(t, schema, map[string]string{
			"generated/gen.js": "process.env.GEN_KEY;\n",
		})
		code, stdout, _ := runAuditCmd(t, "audit")
		if code != 1 {
			t.Errorf("exit code = %d, want 1", code)
		}
		if !strings.Contains(stdout, "Unused in schema: GEN_KEY") {
			t.Errorf("stdout lacks the unused report:\n%s", stdout)
		}
	})

	t.Run("** spans path segments", func(t *testing.T) {
		schema := "# @auditIgnorePaths(\"**/generated/**\")\n" +
			"\nAPP_KEY=x\n"
		auditProject(t, schema, map[string]string{
			"src/app.js":          "process.env.APP_KEY;\n",
			"src/generated/g1.js": "process.env.G1_KEY;\n",
			"generated/g2.js":     "process.env.G2_KEY;\n",
		})
		code, stdout, stderr := runAuditCmd(t, "audit")
		if code != 0 {
			t.Errorf("exit code = %d, want 0 (stdout: %s, stderr: %s)", code, stdout, stderr)
		}
	})
}

func TestAuditIgnoreKeysDecorator(t *testing.T) {
	t.Run("@auditIgnoreKeys suppresses missing and unused (globs)", func(t *testing.T) {
		// The decorator block stands alone in the header (blank line
		// before the first item): a root decorator (§4.7).
		schema := "# @auditIgnoreKeys(\"TELEMETRY_*\", \"BOT_TOKEN\")\n" +
			"\nAPP_KEY=x\nBOT_TOKEN=y\n"
		auditProject(t, schema, map[string]string{
			"app.js": "process.env.APP_KEY;\nprocess.env.TELEMETRY_ENDPOINT;\n",
		})
		code, stdout, stderr := runAuditCmd(t, "audit")
		if code != 0 {
			t.Errorf("exit code = %d, want 0 (stdout: %s, stderr: %s)", code, stdout, stderr)
		}
	})

	t.Run("a mismatched quote inside an argument keeps the split", func(t *testing.T) {
		// The first pattern carries an apostrophe: it must not close
		// the quoted region early and merge both arguments into one
		// glob (the merged "NOISEKEY, BOT_TOKEN" ignores nothing and
		// would leave BOT_TOKEN reported unused).
		schema := "# @auditIgnoreKeys(\"NOISE'KEY\", \"BOT_TOKEN\")\n" +
			"\nAPP_KEY=x\nBOT_TOKEN=y\n"
		auditProject(t, schema, map[string]string{
			"app.js": "process.env.APP_KEY;\n",
		})
		code, stdout, stderr := runAuditCmd(t, "audit")
		if code != 0 {
			t.Errorf("exit code = %d, want 0 (the apostrophe swallowed the argument split) (stdout: %s, stderr: %s)", code, stdout, stderr)
		}
	})

	t.Run("control: without the decorator both drift", func(t *testing.T) {
		schema := "APP_KEY=x\nBOT_TOKEN=y\n"
		auditProject(t, schema, map[string]string{
			"app.js": "process.env.APP_KEY;\nprocess.env.TELEMETRY_ENDPOINT;\n",
		})
		code, stdout, _ := runAuditCmd(t, "audit")
		if code != 1 {
			t.Errorf("exit code = %d, want 1", code)
		}
		if !strings.Contains(stdout, "Missing in schema: TELEMETRY_ENDPOINT") {
			t.Errorf("stdout lacks the missing report:\n%s", stdout)
		}
		if !strings.Contains(stdout, "Unused in schema: BOT_TOKEN") {
			t.Errorf("stdout lacks the unused report:\n%s", stdout)
		}
	})
}

func TestAuditIgnoreFlag(t *testing.T) {
	t.Run("a key glob leaves the reports", func(t *testing.T) {
		auditProject(t, "APP_KEY=x\n", map[string]string{
			"app.js": "process.env.APP_KEY;\nprocess.env.TELEMETRY_ENDPOINT;\n",
		})
		code, stdout, stderr := runAuditCmd(t, "audit", "--ignore", "TELEMETRY_*")
		if code != 0 {
			t.Errorf("exit code = %d, want 0 (stdout: %s, stderr: %s)", code, stdout, stderr)
		}
	})

	t.Run("a path glob keeps the files out of the scan", func(t *testing.T) {
		auditProject(t, "APP_KEY=x\n", map[string]string{
			"src/app.js":   "process.env.APP_KEY;\n",
			"tools/gen.js": "process.env.GEN_KEY;\n",
		})
		code, stdout, stderr := runAuditCmd(t, "audit", "--ignore", "tools/*")
		if code != 0 {
			t.Errorf("exit code = %d, want 0 (stdout: %s, stderr: %s)", code, stdout, stderr)
		}
	})

	t.Run("the flag is repeatable", func(t *testing.T) {
		auditProject(t, "APP_KEY=x\n", map[string]string{
			"app.js": "process.env.APP_KEY;\nprocess.env.A_KEY;\nprocess.env.B_KEY;\n",
		})
		code, stdout, stderr := runAuditCmd(t, "audit", "--ignore", "A_*", "--ignore", "B_*")
		if code != 0 {
			t.Errorf("exit code = %d, want 0 (stdout: %s, stderr: %s)", code, stdout, stderr)
		}
	})

	t.Run("control: without --ignore the references drift", func(t *testing.T) {
		auditProject(t, "APP_KEY=x\n", map[string]string{
			"app.js": "process.env.APP_KEY;\nprocess.env.TELEMETRY_ENDPOINT;\n",
		})
		code, stdout, _ := runAuditCmd(t, "audit")
		if code != 1 {
			t.Errorf("exit code = %d, want 1", code)
		}
		if !strings.Contains(stdout, "Missing in schema: TELEMETRY_ENDPOINT") {
			t.Errorf("stdout lacks the missing report:\n%s", stdout)
		}
	})
}

func TestAuditSkipDirsAndExtensions(t *testing.T) {
	// The fixed skip dirs and the fixed extension list: only the files
	// below src/ and the .mdx file are scan targets. Every skipped
	// location carries a would-be-missing reference — the sync exit 0
	// proves the skips (and, in the other direction, that APP_KEY/MDX_KEY
	// were really scanned: an unscanned schema key would read as unused).
	auditProject(t, "APP_KEY=x\nMDX_KEY=y\n", map[string]string{
		"src/app.js":            "process.env.APP_KEY;\n",
		"docs/guide.mdx":        "process.env.MDX_KEY;\n",
		"node_modules/pkg/a.js": "process.env.NM_KEY;\n",
		".git/hooks/pre-commit": "process.env.GIT_KEY;\n",
		"dist/bundle.js":        "process.env.DIST_KEY;\n",
		"build/out.js":          "process.env.BUILD_KEY;\n",
		"vendor/lib.go":         "os.Getenv(\"VENDOR_KEY\")\n",
		".venv/lib/x.py":        "os.getenv(\"VENV_KEY\")\n",
		"target/main.rs":        "env::var(\"TARGET_KEY\")\n",
		"bin/tool.cs":           "Environment.GetEnvironmentVariable(\"BIN_KEY\")\n",
		"notes.txt":             "process.env.TXT_KEY;\n",
		"data.json":             "process.env.JSON_KEY\n",
		"readme.md":             "process.env.MD_KEY;\n",
		"config.yaml":           "secret: YAML_KEY\n",
	})
	code, stdout, stderr := runAuditCmd(t, "audit")
	if code != 0 {
		t.Errorf("exit code = %d, want 0 (stdout: %s, stderr: %s)", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "in sync") {
		t.Errorf("stderr = %q, want the in-sync summary", stderr)
	}
}

func TestAuditLargeFileSkipped(t *testing.T) {
	t.Run("a file over 1 MB is skipped", func(t *testing.T) {
		big := strings.Repeat("// padding\n", 100_000) + "process.env.BIG_KEY;\n" // ~1.1 MB
		auditProject(t, "APP_KEY=x\n", map[string]string{
			"src/big.js": big,
			"src/app.js": "process.env.APP_KEY;\n",
		})
		code, _, stderr := runAuditCmd(t, "audit")
		if code != 0 {
			t.Errorf("exit code = %d, want 0 (BIG_KEY is not drift, the file is skipped)", code)
		}
		if !strings.Contains(stderr, "1 too-large file(s) skipped") {
			t.Errorf("stderr = %q, want the too-large skip count", stderr)
		}
	})

	t.Run("a file of exactly 1 MB is scanned (the cap is >1 MB)", func(t *testing.T) {
		line := "process.env.EDGE_KEY;"
		content := line + strings.Repeat(" ", auditMaxFileSize-len(line)-1) + "\n"
		auditProject(t, "APP_KEY=x\nEDGE_KEY=y\n", map[string]string{
			"src/edge.js": content,
			"src/app.js":  "process.env.APP_KEY;\n",
		})
		code, _, stderr := runAuditCmd(t, "audit")
		if code != 0 {
			t.Errorf("exit code = %d, want 0 (the boundary file is scanned, EDGE_KEY is defined)", code)
		}
		if strings.Contains(stderr, "too-large") {
			t.Errorf("stderr = %q, want no too-large skip for the boundary file", stderr)
		}
	})
}

func TestAuditGlobMatch(t *testing.T) {
	tests := []struct {
		pattern string
		path    string
		want    bool
	}{
		{"npm_*", "npm_lifecycle_event", true},
		{"npm_*", "npm_", true},
		{"npm_*", "NPM_CONFIG_X", false},
		{"TMP_*", "TMP", false},
		{"generated", "generated", true},
		{"generated", "src/generated", false},
		{"generated", "generated.ts", false},
		{"src/*", "src/a.ts", true},
		{"src/*", "src/deep/a.ts", false},
		{"*.ts", "a.ts", true},
		{"*.ts", "src/a.ts", false},
		{"**/generated/**", "src/generated/x.ts", true},
		{"**/generated/**", "generated/x.ts", true},
		{"**/generated/**", "src/generated", true},
		{"generated/**", "generated", true},
		{"generated/**", "generated/x.ts", true},
		{"generated/**", "generated/a/b.ts", true},
		{"generated/**", "src/generated", false},
		{"src/**", "src", true},
		{"src/**/x.ts", "src/deep/a/x.ts", true},
		{"src/**/x.ts", "src/x.ts", true},
		{"a?.ts", "ab.ts", true},
		{"a?.ts", "abc.ts", false},
		{"a?.ts", "a.ts", false},
	}
	for _, tt := range tests {
		t.Run(tt.pattern+" vs "+tt.path, func(t *testing.T) {
			g, err := compileAuditGlob(tt.pattern)
			if err != nil {
				t.Fatalf("compileAuditGlob(%q): %v", tt.pattern, err)
			}
			if got := g.match(tt.path); got != tt.want {
				t.Errorf("match(%q) = %v, want %v", tt.path, got, tt.want)
			}
		})
	}
}

func TestAuditDecoratorArgParsing(t *testing.T) {
	t.Run("splitDecoratorArgs", func(t *testing.T) {
		tests := []struct {
			raw  string
			want []string
		}{
			{raw: `"a", 'b'`, want: []string{"a", "b"}},
			{raw: `"a,b", c`, want: []string{"a,b", "c"}},
			{raw: `  spaced  ,  "quoted arg"  `, want: []string{"spaced", "quoted arg"}},
			{raw: ``, want: nil},
			{raw: `"a",,`, want: []string{"a"}},
			// A mismatched quote inside a region does not close it:
			// the argument list stays two arguments.
			{raw: `"A'B", "C"`, want: []string{"A'B", "C"}},
			{raw: `'a"b', c'`, want: []string{`a"b`, "c"}},
			{raw: `"don't-build/*"`, want: []string{"don't-build/*"}},
		}
		for _, tt := range tests {
			if got := splitDecoratorArgs(tt.raw); !slices.Equal(got, tt.want) {
				t.Errorf("splitDecoratorArgs(%q) = %q, want %q", tt.raw, got, tt.want)
			}
		}
	})

	t.Run("unquoteAuditString", func(t *testing.T) {
		tests := []struct {
			in   string
			want string
		}{
			{in: `"abc"`, want: "abc"},
			{in: `'abc'`, want: "abc"},
			{in: `"abc'`, want: `"abc'`},
			{in: `abc`, want: "abc"},
			{in: `"`, want: `"`},
		}
		for _, tt := range tests {
			if got := unquoteAuditString(tt.in); got != tt.want {
				t.Errorf("unquoteAuditString(%q) = %q, want %q", tt.in, got, tt.want)
			}
		}
	})

	t.Run("parseAuditExtraPattern: regex plus fileTypes", func(t *testing.T) {
		d := &envspec.Decorator{
			Name: "auditExtraPatterns",
			Kind: envspec.DecoratorCall,
			Raw:  `regex("([A-Z_]+)=([a-z]+)"), fileTypes=[".yaml", ".yml"]`,
		}
		pats, err := parseAuditExtraPattern(d)
		if err != nil {
			t.Fatalf("parseAuditExtraPattern: %v", err)
		}
		if len(pats) != 1 {
			t.Fatalf("patterns = %d, want 1", len(pats))
		}
		got := pats[0].keyRe.FindStringSubmatch("MAILGUN_KEY=smtp")
		if got[1] != "MAILGUN_KEY" {
			t.Errorf("first capture group = %q, want MAILGUN_KEY", got[1])
		}
		if got[2] != "smtp" {
			t.Errorf("second capture group = %q, want smtp (the key is the FIRST group)", got[2])
		}
		if !slices.Equal(pats[0].fileTypes, []string{".yaml", ".yml"}) {
			t.Errorf("fileTypes = %q, want [.yaml .yml]", pats[0].fileTypes)
		}
	})

	t.Run("multiple regex calls share the fileTypes", func(t *testing.T) {
		d := &envspec.Decorator{
			Name: "auditExtraPatterns",
			Kind: envspec.DecoratorCall,
			Raw:  `regex("a([A-Z]+)"), regex("b([A-Z]+)"), fileTypes=[".yaml"]`,
		}
		pats, err := parseAuditExtraPattern(d)
		if err != nil {
			t.Fatalf("parseAuditExtraPattern: %v", err)
		}
		if len(pats) != 2 {
			t.Fatalf("patterns = %d, want 2", len(pats))
		}
		for _, p := range pats {
			if !slices.Equal(p.fileTypes, []string{".yaml"}) {
				t.Errorf("fileTypes = %q, want [.yaml]", p.fileTypes)
			}
		}
	})

	t.Run("fileTypes forms: bare token and single string", func(t *testing.T) {
		tests := []struct {
			raw  string
			want []string
		}{
			{raw: `regex("(x)"), fileTypes=.yaml`, want: []string{".yaml"}},
			{raw: `regex("(x)"), fileTypes=".yaml"`, want: []string{".yaml"}},
			{raw: `regex("(x)"), fileTypes=(yaml)`, want: []string{".yaml"}},
			{raw: `regex("(x)"), fileTypes=YAML`, want: []string{".yaml"}},
		}
		for _, tt := range tests {
			d := &envspec.Decorator{Name: "auditExtraPatterns", Kind: envspec.DecoratorCall, Raw: tt.raw}
			pats, err := parseAuditExtraPattern(d)
			if err != nil {
				t.Errorf("parseAuditExtraPattern(%q): %v", tt.raw, err)
				continue
			}
			if len(pats) != 1 || !slices.Equal(pats[0].fileTypes, tt.want) {
				t.Errorf("parseAuditExtraPattern(%q) fileTypes = %q, want %q", tt.raw, pats[0].fileTypes, tt.want)
			}
		}
	})

	t.Run("no fileTypes yields nil (every recognized extension)", func(t *testing.T) {
		d := &envspec.Decorator{Name: "auditExtraPatterns", Kind: envspec.DecoratorCall, Raw: `regex("(x)")`}
		pats, err := parseAuditExtraPattern(d)
		if err != nil {
			t.Fatalf("parseAuditExtraPattern: %v", err)
		}
		if pats[0].fileTypes != nil {
			t.Errorf("fileTypes = %q, want nil", pats[0].fileTypes)
		}
	})

	t.Run("the bare form is an error", func(t *testing.T) {
		d := &envspec.Decorator{Name: "auditExtraPatterns", Kind: envspec.DecoratorBare}
		if _, err := parseAuditExtraPattern(d); err == nil || !strings.Contains(err.Error(), "call form") {
			t.Errorf("err = %v, want the call-form error", err)
		}
	})

	t.Run("a missing regex is an error", func(t *testing.T) {
		d := &envspec.Decorator{Name: "auditExtraPatterns", Kind: envspec.DecoratorCall, Raw: `fileTypes=[".yaml"]`}
		if _, err := parseAuditExtraPattern(d); err == nil || !strings.Contains(err.Error(), "no regex(...)") {
			t.Errorf("err = %v, want the no-pattern error", err)
		}
	})

	t.Run("an invalid regex is an error", func(t *testing.T) {
		d := &envspec.Decorator{Name: "auditExtraPatterns", Kind: envspec.DecoratorCall, Raw: `regex("([A-Z_]+")`}
		if _, err := parseAuditExtraPattern(d); err == nil || !strings.Contains(err.Error(), "does not compile") {
			t.Errorf("err = %v, want the compile-error message", err)
		}
	})

	t.Run("a regex without a capture group is an error", func(t *testing.T) {
		// The key is the FIRST capture group: a group-less pattern is
		// rejected at parse time (it would index m[1] out of range at
		// scan time).
		d := &envspec.Decorator{Name: "auditExtraPatterns", Kind: envspec.DecoratorCall, Raw: `regex("TODO_ENV\([A-Z_]+\)")`}
		if _, err := parseAuditExtraPattern(d); err == nil || !strings.Contains(err.Error(), "capture group") {
			t.Errorf("err = %v, want the capture-group error", err)
		}
	})

	t.Run("compileAuditDecoratorGlobs requires the call form and patterns", func(t *testing.T) {
		bare := &envspec.Decorator{Name: "auditIgnorePaths", Kind: envspec.DecoratorBare}
		if _, err := compileAuditDecoratorGlobs(bare, nil); err == nil || !strings.Contains(err.Error(), "call form") {
			t.Errorf("err = %v, want the call-form error", err)
		}
		call := &envspec.Decorator{Name: "auditIgnorePaths", Kind: envspec.DecoratorCall}
		if _, err := compileAuditDecoratorGlobs(call, nil); err == nil || !strings.Contains(err.Error(), "no patterns") {
			t.Errorf("err = %v, want the no-patterns error", err)
		}
	})
}
