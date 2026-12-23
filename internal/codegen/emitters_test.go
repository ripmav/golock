package codegen

import (
	"strings"
	"testing"
)

// emitterGoldenKeys is the shared basic fixture of the emitter golden
// tests: one sensitive key and one plain key.
func emitterGoldenKeys() []Key {
	return []Key{
		{Name: "API_KEY", Sensitive: true},
		{Name: "PORT", Sensitive: false},
	}
}

func TestPythonEnvGolden(t *testing.T) {
	emitter := NewPythonEnvEmitter()
	tests := []struct {
		name   string
		req    Request
		golden string
	}{
		{
			name:   "basic: Env class and SENSITIVE_KEYS",
			req:    Request{Keys: emitterGoldenKeys()},
			golden: "python_basic.golden",
		},
		{
			name:   "no keys: docstring-only class, empty frozenset",
			req:    Request{},
			golden: "python_empty.golden",
		},
		{
			name: "keyword collision: CLASS -> class_, Class_ -> class_2",
			req: Request{Keys: []Key{
				{Name: "CLASS", Sensitive: true},
				{Name: "Class_", Sensitive: false},
			}},
			golden: "python_keyword.golden",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := emitter.Generate(tt.req)
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			assertGoldenFile(t, tt.golden, got)
		})
	}
}

func TestRustEnvGolden(t *testing.T) {
	emitter := NewRustEnvEmitter()
	tests := []struct {
		name   string
		req    Request
		golden string
	}{
		{
			name:   "basic: serde struct, load and SENSITIVE_KEYS",
			req:    Request{Keys: emitterGoldenKeys()},
			golden: "rust_basic.golden",
		},
		{
			name:   "no keys: empty struct, empty slice",
			req:    Request{},
			golden: "rust_empty.golden",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := emitter.Generate(tt.req)
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			assertGoldenFile(t, tt.golden, got)
		})
	}
}

func TestPhpEnvGolden(t *testing.T) {
	emitter := NewPhpEnvEmitter()
	tests := []struct {
		name   string
		req    Request
		golden string
	}{
		{
			name:   "basic: readonly promoted class, load and SENSITIVE_KEYS",
			req:    Request{Keys: emitterGoldenKeys()},
			golden: "php_basic.golden",
		},
		{
			name:   "no keys: const-only class, empty array",
			req:    Request{},
			golden: "php_empty.golden",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := emitter.Generate(tt.req)
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			assertGoldenFile(t, tt.golden, got)
		})
	}
}

func TestJavaEnvGolden(t *testing.T) {
	emitter := NewJavaEnvEmitter()
	tests := []struct {
		name   string
		req    Request
		golden string
	}{
		{
			name:   "basic: record with @JsonProperty, load and SENSITIVE_KEYS",
			req:    Request{Keys: emitterGoldenKeys()},
			golden: "java_basic.golden",
		},
		{
			name:   "no keys: empty record, empty set",
			req:    Request{},
			golden: "java_empty.golden",
		},
		{
			name: "reserved components: LOAD -> load_, HASH_CODE -> hashCode_, TO_STRING -> toString_",
			req: Request{Keys: []Key{
				{Name: "GET_CLASS"},
				{Name: "HASH_CODE"},
				{Name: "LOAD", Sensitive: true},
				{Name: "TO_STRING"},
				{Name: "WAIT"},
			}},
			golden: "java_reserved.golden",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := emitter.Generate(tt.req)
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			assertGoldenFile(t, tt.golden, got)
		})
	}
}

func TestCsharpEnvGolden(t *testing.T) {
	emitter := NewCsharpEnvEmitter()
	tests := []struct {
		name   string
		req    Request
		golden string
	}{
		{
			name:   "basic: sealed class, Load and SensitiveKeys",
			req:    Request{Keys: emitterGoldenKeys()},
			golden: "csharp_basic.golden",
		},
		{
			name:   "no keys: class with empty SensitiveKeys",
			req:    Request{},
			golden: "csharp_empty.golden",
		},
		{
			name: "reserved members: LOAD/_load -> Load_/Load_2, SENSITIVE_KEYS -> SensitiveKeys_",
			req: Request{Keys: []Key{
				{Name: "ARRAY"},
				{Name: "ENV"},
				{Name: "ENVIRONMENT"},
				{Name: "LOAD", Sensitive: true},
				{Name: "SENSITIVE_KEYS"},
				{Name: "_load"},
			}},
			golden: "csharp_reserved.golden",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := emitter.Generate(tt.req)
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			assertGoldenFile(t, tt.golden, got)
		})
	}
}

func TestPwshEnvGolden(t *testing.T) {
	emitter := NewPwshEnvEmitter()
	tests := []struct {
		name   string
		req    Request
		golden string
	}{
		{
			name:   "basic: GolockEnv class, Get-GolockEnv and GolockSensitiveKeys",
			req:    Request{Keys: emitterGoldenKeys()},
			golden: "pwsh_basic.golden",
		},
		{
			name:   "no keys: empty class, empty array",
			req:    Request{},
			golden: "pwsh_empty.golden",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := emitter.Generate(tt.req)
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			assertGoldenFile(t, tt.golden, got)
		})
	}
}

func TestEmittersRejectOptions(t *testing.T) {
	// The E8S3 emitters without emitter-specific options (the
	// functional analysis §4.7 lists only the common args) reject
	// named and positional arguments — a typo must not pass silently
	// (the goenv precedent).
	emitters := []Emitter{
		NewPythonEnvEmitter(),
		NewRustEnvEmitter(),
		NewPhpEnvEmitter(),
		NewJavaEnvEmitter(),
		NewCsharpEnvEmitter(),
		NewPwshEnvEmitter(),
	}
	for _, emitter := range emitters {
		t.Run(emitter.Name(), func(t *testing.T) {
			_, err := emitter.Generate(Request{
				Keys: []Key{{Name: "A"}},
				Args: map[string]string{"package": "env"},
			})
			if err == nil || !strings.Contains(err.Error(), "unknown option") {
				t.Errorf("named option: error = %v, want unknown option", err)
			}
			_, err = emitter.Generate(Request{
				Keys:       []Key{{Name: "A"}},
				Positional: []string{"extra"},
			})
			if err == nil || !strings.Contains(err.Error(), "unexpected positional argument") {
				t.Errorf("positional: error = %v, want unexpected positional", err)
			}
		})
	}
}

func TestEmittersDeterminism(t *testing.T) {
	// Acceptance: every emitter is deterministic — the same Request
	// produces byte-identical output across runs, the output carries
	// the DO-NOT-EDIT header and ends in a newline.
	reqs := map[string]Request{
		"generateTsTypes":   {Keys: emitterGoldenKeys(), Args: map[string]string{"exposeEnv": "true"}},
		"generatePythonEnv": {Keys: emitterGoldenKeys()},
		"generateRustEnv":   {Keys: emitterGoldenKeys()},
		"generatePhpEnv":    {Keys: emitterGoldenKeys()},
		"generateJavaEnv":   {Keys: emitterGoldenKeys()},
		"generateCsharpEnv": {Keys: emitterGoldenKeys()},
		"generatePwshEnv":   {Keys: emitterGoldenKeys()},
		"generateTypes":     {Keys: emitterGoldenKeys()},
	}
	registry, err := NewRegistry(
		NewTsTypesEmitter(), NewGenerateTypesEmitter(),
		NewPythonEnvEmitter(), NewRustEnvEmitter(), NewPhpEnvEmitter(),
		NewJavaEnvEmitter(), NewCsharpEnvEmitter(), NewPwshEnvEmitter(),
	)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	for _, name := range registry.Names() {
		t.Run(name, func(t *testing.T) {
			emitter, ok := registry.Lookup(name)
			if !ok {
				t.Fatalf("emitter %q not registered", name)
			}
			req := reqs[name]
			first, err := emitter.Generate(req)
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			for i := range 5 {
				again, err := emitter.Generate(req)
				if err != nil {
					t.Fatalf("Generate run %d: %v", i, err)
				}
				if string(again) != string(first) {
					t.Fatalf("run %d differs from the first run:\n%s\n---\n%s", i, again, first)
				}
			}
			if !strings.Contains(string(first), doNotEdit) {
				t.Error("generated file lacks the DO-NOT-EDIT header")
			}
			if !strings.HasSuffix(string(first), "\n") {
				t.Error("generated file does not end in a newline")
			}
		})
	}
}

func TestMemberConversions(t *testing.T) {
	tests := []struct {
		name    string
		convert func(string) (string, bool)
		key     string
		want    string
		wantOK  bool
	}{
		// Python: lowercase + keyword suffix.
		{name: "py SCREAMING_SNAKE", convert: pyMember, key: "API_KEY", want: "api_key", wantOK: true},
		{name: "py keyword", convert: pyMember, key: "class", want: "class_", wantOK: true},
		{name: "py keyword uppercased key", convert: pyMember, key: "CLASS", want: "class_", wantOK: true},
		{name: "py capitalized literal is not a keyword", convert: pyMember, key: "None", want: "none", wantOK: true},
		{name: "py underscore-leading", convert: pyMember, key: "_123", want: "_123", wantOK: true},
		{name: "py bare underscore", convert: pyMember, key: "_", want: "", wantOK: false},
		{name: "py outside grammar", convert: pyMember, key: "a-b", want: "", wantOK: false},
		// Rust: lowercase + keyword suffix.
		{name: "rust SCREAMING_SNAKE", convert: rustMember, key: "API_KEY", want: "api_key", wantOK: true},
		{name: "rust keyword", convert: rustMember, key: "type", want: "type_", wantOK: true},
		{name: "rust self", convert: rustMember, key: "self", want: "self_", wantOK: true},
		{name: "rust bare underscore", convert: rustMember, key: "_", want: "", wantOK: false},
		// Java: camelCase + keyword suffix.
		{name: "java SCREAMING_SNAKE", convert: javaMember, key: "API_KEY", want: "apiKey", wantOK: true},
		{name: "java lower key", convert: javaMember, key: "databaseUrl", want: "databaseurl", wantOK: true},
		{name: "java keyword", convert: javaMember, key: "class", want: "class_", wantOK: true},
		{name: "java underscore-leading", convert: javaMember, key: "_123", want: "_123", wantOK: true},
		{name: "java bare underscore", convert: javaMember, key: "_", want: "", wantOK: false},
		// Java: the reserved record component names (the emitter's
		// static load() and Object's no-arg method names) get the
		// trailing underscore too (E8S3 bug round 1, bug 2).
		{name: "java reserved load", convert: javaMember, key: "LOAD", want: "load_", wantOK: true},
		{name: "java reserved load lowercase", convert: javaMember, key: "load", want: "load_", wantOK: true},
		{name: "java reserved hashCode", convert: javaMember, key: "HASH_CODE", want: "hashCode_", wantOK: true},
		{name: "java reserved toString", convert: javaMember, key: "TO_STRING", want: "toString_", wantOK: true},
		{name: "java reserved wait", convert: javaMember, key: "WAIT", want: "wait_", wantOK: true},
		{name: "java reserved getClass", convert: javaMember, key: "GET_CLASS", want: "getClass_", wantOK: true},
		{name: "java reserved clone", convert: javaMember, key: "CLONE", want: "clone_", wantOK: true},
		{name: "java reserved finalize", convert: javaMember, key: "FINALIZE", want: "finalize_", wantOK: true},
		{name: "java reserved notify", convert: javaMember, key: "NOTIFY", want: "notify_", wantOK: true},
		{name: "java reserved notifyAll", convert: javaMember, key: "NOTIFY_ALL", want: "notifyAll_", wantOK: true},
		{name: "java equals is not reserved", convert: javaMember, key: "EQUALS", want: "equals", wantOK: true},
		{name: "java record is not a keyword", convert: javaMember, key: "RECORD", want: "record", wantOK: true},
		// PHP: camelCase, no keyword restriction.
		{name: "php SCREAMING_SNAKE", convert: phpMember, key: "API_KEY", want: "apiKey", wantOK: true},
		{name: "php DATABASE_URL", convert: phpMember, key: "DATABASE_URL", want: "databaseUrl", wantOK: true},
		{name: "php lower key", convert: phpMember, key: "apiKey", want: "apikey", wantOK: true},
		{name: "php keyword is a legal property", convert: phpMember, key: "class", want: "class", wantOK: true},
		{name: "php underscore-leading", convert: phpMember, key: "_123", want: "_123", wantOK: true},
		{name: "php bare underscore", convert: phpMember, key: "_", want: "", wantOK: false},
		// PascalCase (PowerShell; C# adds the reserved-member suffix
		// on top via csharpMember — see below): no keyword collision
		// possible (the first rune is uppercased, keywords are
		// lowercase).
		{name: "pascal SCREAMING_SNAKE", convert: pascalCase, key: "API_KEY", want: "ApiKey", wantOK: true},
		{name: "pascal DATABASE_URL", convert: pascalCase, key: "DATABASE_URL", want: "DatabaseUrl", wantOK: true},
		{name: "pascal lower key", convert: pascalCase, key: "apiKey", want: "Apikey", wantOK: true},
		{name: "pascal underscore-leading", convert: pascalCase, key: "_123", want: "_123", wantOK: true},
		{name: "pascal bare underscore", convert: pascalCase, key: "_", want: "", wantOK: false},
		{name: "pascal outside grammar", convert: pascalCase, key: "a-b", want: "", wantOK: false},
		// C#: PascalCase + the reserved-member suffix (E8S3 bug round
		// 1, bug 1); pascalCase itself stays suffix-free — it is
		// shared with the PowerShell emitter.
		{name: "csharp reserved Load", convert: csharpMember, key: "LOAD", want: "Load_", wantOK: true},
		{name: "csharp reserved Load lowercase", convert: csharpMember, key: "load", want: "Load_", wantOK: true},
		{name: "csharp reserved Load underscore-leading", convert: csharpMember, key: "_load", want: "Load_", wantOK: true},
		{name: "csharp reserved SensitiveKeys", convert: csharpMember, key: "SENSITIVE_KEYS", want: "SensitiveKeys_", wantOK: true},
		{name: "csharp reserved Env", convert: csharpMember, key: "ENV", want: "Env_", wantOK: true},
		{name: "csharp reserved Array", convert: csharpMember, key: "ARRAY", want: "Array_", wantOK: true},
		{name: "csharp reserved Environment", convert: csharpMember, key: "ENVIRONMENT", want: "Environment_", wantOK: true},
		{name: "csharp plain key unchanged", convert: csharpMember, key: "API_KEY", want: "ApiKey", wantOK: true},
		{name: "csharp bare underscore", convert: csharpMember, key: "_", want: "", wantOK: false},
		{name: "pascal stays suffix-free (pwsh shares it)", convert: pascalCase, key: "LOAD", want: "Load", wantOK: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := tt.convert(tt.key)
			if ok != tt.wantOK {
				t.Fatalf("convert(%q) ok = %t, want %t", tt.key, ok, tt.wantOK)
			}
			if ok && got != tt.want {
				t.Errorf("convert(%q) = %q, want %q", tt.key, got, tt.want)
			}
		})
	}
}

func TestDedupeFinals(t *testing.T) {
	tests := []struct {
		name string
		in   []string
		want []string
	}{
		{name: "unique names unchanged", in: []string{"a", "b"}, want: []string{"a", "b"}},
		{name: "duplicates get numeric suffixes", in: []string{"a", "a"}, want: []string{"a", "a2"}},
		{name: "triple duplicates", in: []string{"a", "a", "a"}, want: []string{"a", "a2", "a3"}},
		// The suffix slot of the earlier duplicate can collide with a
		// later real name; the real name then gets its own suffix
		// (deterministic, collision-free — the rendered names are the
		// contract, not which key "owns" which suffix).
		{name: "suffix slot taken by an earlier duplicate", in: []string{"a", "a", "a2"}, want: []string{"a", "a2", "a22"}},
		{name: "real name before the suffix slot", in: []string{"a", "a2", "a"}, want: []string{"a", "a2", "a3"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := dedupeFinals(tt.in)
			if len(got) != len(tt.want) {
				t.Fatalf("dedupeFinals(%v) = %v, want %v", tt.in, got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("dedupeFinals(%v) = %v, want %v", tt.in, got, tt.want)
					break
				}
			}
		})
	}
}

func TestAllEmittersRegistered(t *testing.T) {
	// The full built-in emitter set of E8S3 (registered by the codegen
	// command): @generateGoEnv (E8S2, unchanged) + the seven documented
	// emitters + the deprecated @generateTypes alias.
	registry, err := NewRegistry(
		NewGoEnvEmitter(),
		NewTsTypesEmitter(),
		NewGenerateTypesEmitter(),
		NewPythonEnvEmitter(),
		NewRustEnvEmitter(),
		NewPhpEnvEmitter(),
		NewJavaEnvEmitter(),
		NewCsharpEnvEmitter(),
		NewPwshEnvEmitter(),
	)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	want := []string{
		"generateCsharpEnv", "generateGoEnv", "generateJavaEnv",
		"generatePhpEnv", "generatePwshEnv", "generatePythonEnv",
		"generateRustEnv", "generateTsTypes", "generateTypes",
	}
	got := registry.Names()
	if len(got) != len(want) {
		t.Fatalf("Names() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("Names() = %v, want %v", got, want)
		}
	}
}
