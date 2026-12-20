package load

import "testing"

func TestClassifyFile(t *testing.T) {
	tests := []struct {
		name    string
		file    string
		want    Class
		wantEnv string
		wantOK  bool
	}{
		// Base file.
		{name: "plain .env", file: ".env", want: ClassValues, wantEnv: "", wantOK: true},
		// Suffix classes (scope item 2).
		{name: "schema", file: ".env.schema", want: ClassSchema, wantEnv: "", wantOK: true},
		{name: "sample", file: ".env.sample", want: ClassExample, wantEnv: "", wantOK: true},
		{name: "example", file: ".env.example", want: ClassExample, wantEnv: "", wantOK: true},
		{name: "default", file: ".env.default", want: ClassDefaults, wantEnv: "", wantOK: true},
		{name: "defaults", file: ".env.defaults", want: ClassDefaults, wantEnv: "", wantOK: true},
		{name: "local", file: ".env.local", want: ClassOverrides, wantEnv: "", wantOK: true},
		{name: "override", file: ".env.override", want: ClassOverrides, wantEnv: "", wantOK: true},
		// Env qualifier: remainder = env, class values.
		{name: "env development", file: ".env.development", want: ClassValues, wantEnv: "development", wantOK: true},
		{name: "env staging", file: ".env.staging", want: ClassValues, wantEnv: "staging", wantOK: true},
		// Env qualifier + suffix.
		{name: "env + local", file: ".env.development.local", want: ClassOverrides, wantEnv: "development", wantOK: true},
		{name: "env + override", file: ".env.staging.override", want: ClassOverrides, wantEnv: "staging", wantOK: true},
		{name: "env + schema", file: ".env.schema.local", want: ClassOverrides, wantEnv: "schema", wantOK: true},
		// Unknown trailing segment: whole remainder is the env qualifier.
		{name: "unknown suffix", file: ".env.development.bak", want: ClassValues, wantEnv: "development.bak", wantOK: true},
		// Non-matches.
		{name: "envrc", file: ".envrc", want: ClassValues, wantEnv: "", wantOK: false},
		{name: "environment", file: ".environment", want: ClassValues, wantEnv: "", wantOK: false},
		{name: "suffix .env", file: "foo.env", want: ClassValues, wantEnv: "", wantOK: false},
		{name: "prefix only", file: "env", want: ClassValues, wantEnv: "", wantOK: false},
		{name: "trailing dot", file: ".env.", want: ClassValues, wantEnv: "", wantOK: false},
		{name: "empty middle segment", file: ".env..local", want: ClassValues, wantEnv: "", wantOK: false},
		{name: "empty name", file: "", want: ClassValues, wantEnv: "", wantOK: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotClass, gotEnv, gotOK := ClassifyFile(tt.file)
			if gotOK != tt.wantOK {
				t.Fatalf("ClassifyFile(%q) ok = %v, want %v", tt.file, gotOK, tt.wantOK)
			}
			if gotClass != tt.want {
				t.Errorf("ClassifyFile(%q) class = %v, want %v", tt.file, gotClass, tt.want)
			}
			if gotEnv != tt.wantEnv {
				t.Errorf("ClassifyFile(%q) env = %q, want %q", tt.file, gotEnv, tt.wantEnv)
			}
		})
	}
}

func TestClassString(t *testing.T) {
	tests := []struct {
		class Class
		want  string
	}{
		{ClassValues, "values"},
		{ClassSchema, "schema"},
		{ClassExample, "example"},
		{ClassDefaults, "defaults"},
		{ClassOverrides, "overrides"},
		{Class(99), "unknown"},
	}
	for _, tt := range tests {
		if got := tt.class.String(); got != tt.want {
			t.Errorf("Class(%d).String() = %q, want %q", tt.class, got, tt.want)
		}
	}
}
