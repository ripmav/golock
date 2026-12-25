package codegen

import (
	"bytes"
	"strings"
	"testing"
)

// tsGoldenKeys is the shared basic fixture of the TS golden tests:
// one sensitive key and one plain key.
func tsGoldenKeys() []Key {
	return []Key{
		{Name: "API_KEY", Sensitive: true},
		{Name: "PORT", Sensitive: false},
	}
}

func TestTsTypesGolden(t *testing.T) {
	emitter := NewTsTypesEmitter()
	tests := []struct {
		name   string
		req    Request
		golden string
	}{
		{
			name:   "basic: Env interface, SENSITIVE_KEYS, processEnv augmentation (default)",
			req:    Request{Keys: tsGoldenKeys()},
			golden: "ts_basic.golden",
		},
		{
			name:   "exposeEnv: loadEnv accessor",
			req:    Request{Keys: tsGoldenKeys(), Args: map[string]string{"exposeEnv": "true"}},
			golden: "ts_exposeenv.golden",
		},
		{
			name:   "importMetaEnv without processEnv",
			req:    Request{Keys: tsGoldenKeys(), Args: map[string]string{"importMetaEnv": "true", "processEnv": "false"}},
			golden: "ts_importmeta.golden",
		},
		{
			name:   "all extras (icons validated, no output change)",
			req:    Request{Keys: tsGoldenKeys(), Args: map[string]string{"exposeEnv": "true", "importMetaEnv": "true", "icons": "true"}},
			golden: "ts_allextras.golden",
		},
		{
			name:   "no keys: empty interface and lists",
			req:    Request{},
			golden: "ts_empty.golden",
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

func TestTsTypesOptions(t *testing.T) {
	emitter := NewTsTypesEmitter()
	keys := tsGoldenKeys()
	t.Run("defaults: processEnv on, exposeEnv/importMetaEnv off", func(t *testing.T) {
		out, err := emitter.Generate(Request{Keys: keys})
		if err != nil {
			t.Fatalf("Generate: %v", err)
		}
		src := string(out)
		if !strings.Contains(src, "namespace NodeJS") {
			t.Error("default output misses the processEnv augmentation")
		}
		if strings.Contains(src, "loadEnv") {
			t.Error("default output must not contain loadEnv (exposeEnv defaults to false)")
		}
		if strings.Contains(src, "ImportMetaEnv") {
			t.Error("default output must not contain the importMetaEnv augmentation")
		}
	})
	t.Run("option names are case-insensitive", func(t *testing.T) {
		out, err := emitter.Generate(Request{Keys: keys, Args: map[string]string{"ExposeEnv": "TRUE"}})
		if err != nil {
			t.Fatalf("Generate: %v", err)
		}
		if !strings.Contains(string(out), "loadEnv") {
			t.Error("ExposeEnv=TRUE must enable loadEnv")
		}
	})
	t.Run("icons is validated without changing the output", func(t *testing.T) {
		plain, err := emitter.Generate(Request{Keys: keys})
		if err != nil {
			t.Fatalf("Generate: %v", err)
		}
		withIcons, err := emitter.Generate(Request{Keys: keys, Args: map[string]string{"icons": "true"}})
		if err != nil {
			t.Fatalf("Generate with icons: %v", err)
		}
		if !bytes.Equal(plain, withIcons) {
			t.Error("icons must not change the generated output (deferred behaviour)")
		}
	})
	tests := []struct {
		name    string
		req     Request
		wantErr string
	}{
		{
			name:    "unknown option",
			req:     Request{Keys: keys, Args: map[string]string{"exposeEnv": "true", "foo": "bar"}},
			wantErr: `unknown option "foo"`,
		},
		{
			name:    "invalid boolean",
			req:     Request{Keys: keys, Args: map[string]string{"exposeEnv": "maybe"}},
			wantErr: `invalid boolean "maybe"`,
		},
		{
			name:    "duplicate option (different spellings)",
			req:     Request{Keys: keys, Args: map[string]string{"exposeEnv": "true", "ExposeEnv": "false"}},
			wantErr: "duplicate option",
		},
		{
			name:    "positional argument",
			req:     Request{Keys: keys, Positional: []string{"extra"}},
			wantErr: "unexpected positional argument",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := emitter.Generate(tt.req)
			if err == nil {
				t.Fatalf("expected error containing %q", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error %q does not contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestGenerateTypesAlias(t *testing.T) {
	alias := NewGenerateTypesEmitter()
	if alias.Name() != GenerateTypesEmitterName {
		t.Errorf("Name = %q, want %q", alias.Name(), GenerateTypesEmitterName)
	}
	if repl, ok := DeprecatedEmitterReplacements[GenerateTypesEmitterName]; !ok || repl != TsTypesEmitterName {
		t.Errorf("DeprecatedEmitterReplacements[%q] = %q, %t; want %q, true",
			GenerateTypesEmitterName, repl, ok, TsTypesEmitterName)
	}
	// The alias generates exactly the @generateTsTypes output.
	req := Request{Keys: tsGoldenKeys(), Args: map[string]string{"exposeEnv": "true"}}
	want, err := NewTsTypesEmitter().Generate(req)
	if err != nil {
		t.Fatalf("TsTypesEmitter.Generate: %v", err)
	}
	got, err := alias.Generate(req)
	if err != nil {
		t.Fatalf("alias Generate: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("alias output differs from @generateTsTypes:\ngot:\n%s\nwant:\n%s", got, want)
	}
}
