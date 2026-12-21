package sensitivity

import (
	"slices"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/load"
)

// item builds a load.Item with decorators parsed from raw `@…` texts.
func item(t *testing.T, key, raw string, decos ...string) *load.Item {
	t.Helper()
	it := &load.Item{Key: key, RawValue: raw}
	for _, d := range decos {
		parsed, err := envspec.ParseDecorator(d)
		if err != nil {
			t.Fatalf("parse decorator %q: %v", d, err)
		}
		it.Decorators = append(it.Decorators, parsed)
	}
	return it
}

// rootCfg builds a Config with the given items and root decorators
// (file ".env.schema"), recording the merge order deterministically.
func rootCfg(t *testing.T, items map[string]*load.Item, rootDecos ...string) *load.Config {
	t.Helper()
	cfg := &load.Config{Items: items, Files: []string{".env.schema"}}
	if len(rootDecos) > 0 {
		cfg.RootDecorators = map[string][]*envspec.Decorator{}
		for _, d := range rootDecos {
			parsed, err := envspec.ParseDecorator(d)
			if err != nil {
				t.Fatalf("parse root decorator %q: %v", d, err)
			}
			cfg.RootDecorators[".env.schema"] = append(cfg.RootDecorators[".env.schema"], parsed)
		}
	}
	return cfg
}

func TestDetermine(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		cfg         *load.Config
		item        *load.Item
		model       Model
		wantSens    bool
		wantSource  Source
		wantOpts    Options
		wantPub     bool
		wantInt     bool
		wantType    string
		wantDiagSev Severity
		wantDiagNum int
	}{
		{
			name:       "no decorators: sensitive by default",
			item:       item(t, "API_KEY", "s3cr3t-value"),
			wantSens:   true,
			wantSource: SourceDefault,
			wantOpts:   DefaultOptions(),
		},
		{
			name:       "nil item falls back to the default",
			item:       nil,
			wantSens:   true,
			wantSource: SourceDefault,
			wantOpts:   DefaultOptions(),
		},
		{
			name:       "bare @sensitive is explicit and sensitive",
			item:       item(t, "API_KEY", "s3cr3t-value", "@sensitive"),
			wantSens:   true,
			wantSource: SourceExplicit,
			wantOpts:   DefaultOptions(),
		},
		{
			name:       "@sensitive=true",
			item:       item(t, "API_KEY", "s3cr3t-value", "@sensitive=true"),
			wantSens:   true,
			wantSource: SourceExplicit,
			wantOpts:   DefaultOptions(),
		},
		{
			name:       "@sensitive=false is explicit public",
			item:       item(t, "API_URL", "https://example.com", "@sensitive=false"),
			wantSens:   false,
			wantSource: SourceExplicit,
			wantPub:    true,
			wantOpts:   Options{Enabled: false, PreventLeaks: true, Redact: true},
		},
		{
			name: "@sensitive options object",
			item: item(t, "API_KEY", "s3cr3t-value",
				"@sensitive={enabled=true, preventLeaks=false, redact=false, allowShortValue=true}"),
			wantSens:   true,
			wantSource: SourceExplicit,
			wantOpts:   Options{Enabled: true, PreventLeaks: false, Redact: false, AllowShortValue: true},
		},
		{
			name:       "@sensitive call form carries the options object",
			item:       item(t, "API_KEY", "s3cr3t-value", "@sensitive({enabled=false, allowShortValue=true})"),
			wantSens:   false,
			wantSource: SourceExplicit,
			wantPub:    true,
			wantOpts:   Options{Enabled: false, PreventLeaks: true, Redact: true, AllowShortValue: true},
		},
		{
			name:       "@public is explicit non-sensitive",
			item:       item(t, "APP_NAME", "golock", "@public"),
			wantSens:   false,
			wantSource: SourceExplicit,
			wantPub:    true,
			wantOpts:   DefaultOptions(),
		},
		{
			name:       "last explicit decorator wins (@public after @sensitive)",
			item:       item(t, "APP_NAME", "golock", "@sensitive", "@public"),
			wantSens:   false,
			wantSource: SourceExplicit,
			wantPub:    true,
			wantOpts:   DefaultOptions(),
		},
		{
			name:       "last explicit decorator wins (@sensitive after @public)",
			item:       item(t, "API_KEY", "s3cr3t-value", "@public", "@sensitive"),
			wantSens:   true,
			wantSource: SourceExplicit,
			wantOpts:   DefaultOptions(),
		},
		{
			name:        "malformed options object is an error, defaults apply",
			item:        item(t, "API_KEY", "s3cr3t-value", "@sensitive={enabled=maybe}"),
			wantSens:    true,
			wantSource:  SourceExplicit,
			wantOpts:    DefaultOptions(),
			wantDiagSev: SeverityError,
			wantDiagNum: 1,
		},
		{
			name:        "unknown option key is an error",
			item:        item(t, "API_KEY", "s3cr3t-value", "@sensitive={secret=true}"),
			wantSens:    true,
			wantSource:  SourceExplicit,
			wantOpts:    DefaultOptions(),
			wantDiagSev: SeverityError,
			wantDiagNum: 1,
		},
		{
			name:       "@type name is extracted",
			item:       item(t, "PORT", "8080", "@type=port"),
			wantSens:   true,
			wantSource: SourceDefault,
			wantOpts:   DefaultOptions(),
			wantType:   "port",
		},
		{
			name:       "@type call form extracts the name",
			item:       item(t, "HOME", "https://example.com", "@type(url)"),
			wantSens:   true,
			wantSource: SourceDefault,
			wantOpts:   DefaultOptions(),
			wantType:   "url",
		},
		{
			name:       "data-type default hook decides",
			item:       item(t, "PORT", "8080", "@type=port"),
			model:      Model{DataTypeDefault: func(name string) (bool, bool) { return name != "port", true }},
			wantSens:   false,
			wantSource: SourceTypeDefault,
			wantOpts:   DefaultOptions(),
			wantType:   "port",
		},
		{
			name:       "data-type hook declining falls through to the default",
			item:       item(t, "PORT", "8080", "@type=port"),
			model:      Model{DataTypeDefault: func(string) (bool, bool) { return false, false }},
			wantSens:   true,
			wantSource: SourceDefault,
			wantOpts:   DefaultOptions(),
			wantType:   "port",
		},
		{
			name:       "data-type default is a NO-OP without a hook",
			item:       item(t, "PORT", "8080", "@type=port"),
			wantSens:   true,
			wantSource: SourceDefault,
			wantOpts:   DefaultOptions(),
			wantType:   "port",
		},
		{
			name:       "explicit beats the data-type hook",
			item:       item(t, "PORT", "8080", "@public", "@type=port"),
			model:      Model{DataTypeDefault: func(string) (bool, bool) { return true, true }},
			wantSens:   false,
			wantSource: SourceExplicit,
			wantPub:    true,
			wantOpts:   DefaultOptions(),
		},
		{
			name:       "root @defaultSensitive=false",
			cfg:        rootCfg(t, nil, "@defaultSensitive=false"),
			item:       item(t, "APP_NAME", "golock"),
			wantSens:   false,
			wantSource: SourceRootDefault,
			wantOpts:   DefaultOptions(),
		},
		{
			name:       "bare root @defaultSensitive means true",
			cfg:        rootCfg(t, nil, "@defaultSensitive"),
			item:       item(t, "APP_NAME", "golock"),
			wantSens:   true,
			wantSource: SourceRootDefault,
			wantOpts:   DefaultOptions(),
		},
		{
			name:        "malformed root @defaultSensitive warns and falls back",
			cfg:         rootCfg(t, nil, "@defaultSensitive=maybe"),
			item:        item(t, "APP_NAME", "golock"),
			wantSens:    true,
			wantSource:  SourceDefault,
			wantOpts:    DefaultOptions(),
			wantDiagSev: SeverityWarning,
			wantDiagNum: 1,
		},
		{
			name:       "prefix inference marks matching keys non-sensitive",
			cfg:        rootCfg(t, nil, "@inferFromPrefix(PUBLIC_, DEMO_)"),
			item:       item(t, "PUBLIC_LOGO", "golock"),
			wantSens:   false,
			wantSource: SourcePrefix,
			wantOpts:   DefaultOptions(),
		},
		{
			name:       "non-matching key keeps the root default",
			cfg:        rootCfg(t, nil, "@defaultSensitive=false", "@inferFromPrefix(PUBLIC_)"),
			item:       item(t, "API_KEY", "s3cr3t-value"),
			wantSens:   false,
			wantSource: SourceRootDefault,
			wantOpts:   DefaultOptions(),
		},
		{
			name:       "prefix inference beats @defaultSensitive=true",
			cfg:        rootCfg(t, nil, "@defaultSensitive=true", "@inferFromPrefix(PUBLIC_)"),
			item:       item(t, "PUBLIC_LOGO", "golock"),
			wantSens:   false,
			wantSource: SourcePrefix,
			wantOpts:   DefaultOptions(),
		},
		{
			name:       "explicit beats root decorators",
			cfg:        rootCfg(t, nil, "@defaultSensitive=false"),
			item:       item(t, "API_KEY", "s3cr3t-value", "@sensitive"),
			wantSens:   true,
			wantSource: SourceExplicit,
			wantOpts:   DefaultOptions(),
		},
		{
			name:       "bare @internal marks the item internal",
			item:       item(t, "BUILD_TAG", "abc123", "@internal"),
			wantInt:    true,
			wantSens:   true,
			wantSource: SourceDefault,
			wantOpts:   DefaultOptions(),
		},
		{
			name:       "@internal=false does not mark internal",
			item:       item(t, "BUILD_TAG", "abc123", "@internal=false"),
			wantInt:    false,
			wantSens:   true,
			wantSource: SourceDefault,
			wantOpts:   DefaultOptions(),
		},
		{
			name:        "malformed @internal warns and fails safe to internal",
			item:        item(t, "BUILD_TAG", "abc123", "@internal=vielleicht"),
			wantInt:     true,
			wantSens:    true,
			wantSource:  SourceDefault,
			wantOpts:    DefaultOptions(),
			wantDiagSev: SeverityWarning,
			wantDiagNum: 1,
		},
		{
			name:       "@internal is orthogonal to sensitivity",
			item:       item(t, "API_KEY", "s3cr3t-value", "@internal", "@sensitive"),
			wantInt:    true,
			wantSens:   true,
			wantSource: SourceExplicit,
			wantOpts:   DefaultOptions(),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res, diags := Determine(tc.cfg, tc.item, tc.model)
			if res.Sensitive != tc.wantSens {
				t.Errorf("Sensitive = %v, want %v", res.Sensitive, tc.wantSens)
			}
			if res.Source != tc.wantSource {
				t.Errorf("Source = %v, want %v", res.Source, tc.wantSource)
			}
			if res.Options != tc.wantOpts {
				t.Errorf("Options = %+v, want %+v", res.Options, tc.wantOpts)
			}
			if res.Public != tc.wantPub {
				t.Errorf("Public = %v, want %v", res.Public, tc.wantPub)
			}
			if res.Internal != tc.wantInt {
				t.Errorf("Internal = %v, want %v", res.Internal, tc.wantInt)
			}
			if tc.wantType != "" && res.TypeName != tc.wantType {
				t.Errorf("TypeName = %q, want %q", res.TypeName, tc.wantType)
			}
			if tc.wantDiagNum == 0 {
				if len(diags) != 0 {
					t.Errorf("diags = %v, want none", diags)
				}
				return
			}
			if len(diags) != tc.wantDiagNum {
				t.Fatalf("diags = %v, want %d", diags, tc.wantDiagNum)
			}
			if diags[0].Severity != tc.wantDiagSev {
				t.Errorf("diag severity = %v, want %v", diags[0].Severity, tc.wantDiagSev)
			}
		})
	}
}

func TestDetermineRootFileOrder(t *testing.T) {
	t.Parallel()
	// Two root files: the later file in merge order wins.
	first, err := envspec.ParseDecorator("@defaultSensitive=true")
	if err != nil {
		t.Fatal(err)
	}
	second, err := envspec.ParseDecorator("@defaultSensitive=false")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &load.Config{
		Items: map[string]*load.Item{},
		Files: []string{"base", "override"},
		RootDecorators: map[string][]*envspec.Decorator{
			"override": {second},
			"base":     {first},
		},
	}
	res, _ := Determine(cfg, item(t, "APP_NAME", "golock"), Model{})
	if res.Sensitive || res.Source != SourceRootDefault {
		t.Errorf("later root file should win: got sensitive=%v source=%v", res.Sensitive, res.Source)
	}

	// Prefixes accumulate across files (union).
	p1, err := envspec.ParseDecorator("@inferFromPrefix(A_)")
	if err != nil {
		t.Fatal(err)
	}
	p2, err := envspec.ParseDecorator("@inferFromPrefix(B_)")
	if err != nil {
		t.Fatal(err)
	}
	cfg = &load.Config{
		Items: map[string]*load.Item{},
		Files: []string{"a", "b"},
		RootDecorators: map[string][]*envspec.Decorator{
			"a": {p1},
			"b": {p2},
		},
	}
	res, _ = Determine(cfg, item(t, "B_KEY", "v"), Model{})
	if res.Sensitive || res.Source != SourcePrefix {
		t.Errorf("prefix union should match B_: got sensitive=%v source=%v", res.Sensitive, res.Source)
	}
}

func TestCheckPlausibility(t *testing.T) {
	t.Parallel()
	secretLike := "abcd1234abcd1234abcd1234" // 28 runes, letters+digits
	tests := []struct {
		name       string
		cfg        *load.Config
		item       *load.Item
		res        Result
		wantRule   string
		wantSev    Severity
		wantNoDiag bool
	}{
		{
			name:     "short sensitive value warns when inferred",
			item:     item(t, "TOKEN", "abc"),
			res:      Result{Sensitive: true},
			wantRule: RuleShortValue,
			wantSev:  SeverityWarning,
		},
		{
			name:     "short sensitive value errors when explicit",
			item:     item(t, "TOKEN", "abc"),
			res:      Result{Sensitive: true, Explicit: true},
			wantRule: RuleShortValue,
			wantSev:  SeverityError,
		},
		{
			name: "allowShortValue suppresses the short-value rule",
			item: item(t, "TOKEN", "abc"),
			res:  Result{Sensitive: true, Options: Options{AllowShortValue: true}},
			// DefaultOptions elsewhere keep Enabled/PreventLeaks/Redact
			// on; here only AllowShortValue matters for the check.
			wantNoDiag: true,
		},
		{
			name:     "value below the threshold is short",
			item:     item(t, "TOKEN", "abcdefg"), // 7 runes
			res:      Result{Sensitive: true},
			wantRule: RuleShortValue,
			wantSev:  SeverityWarning,
		},
		{
			name:       "eight-rune value is not short",
			item:       item(t, "TOKEN", "abcdefgh"),
			res:        Result{Sensitive: true},
			wantNoDiag: true,
		},
		{
			name:     "boolean sensitive value",
			item:     item(t, "DEBUG", "true"),
			res:      Result{Sensitive: true, Explicit: true},
			wantRule: RuleBooleanValue,
			wantSev:  SeverityError,
		},
		{
			name:     "number sensitive value",
			item:     item(t, "COUNT", "42"),
			res:      Result{Sensitive: true},
			wantRule: RuleNumberValue,
			wantSev:  SeverityWarning,
		},
		{
			name:     "composite type sensitive value",
			item:     item(t, "LIST", "abc", "@type=array"),
			res:      Result{Sensitive: true, TypeName: "array"},
			wantRule: RuleCompositeValue,
			wantSev:  SeverityWarning,
		},
		{
			name:     "object literal sensitive value",
			item:     item(t, "LIST", "{a=1, b=2}"),
			res:      Result{Sensitive: true},
			wantRule: RuleCompositeValue,
			wantSev:  SeverityWarning,
		},
		{
			name: "currentEnv flag item that is sensitive",
			cfg:  &load.Config{CurrentEnvFlag: "NODE_ENV"},
			item: item(t, "NODE_ENV", "production"),
			res:  Result{Sensitive: true},
			// "production" is a plausible-length word; the current-env
			// rule fires regardless of value shape.
			wantRule: RuleCurrentEnv,
			wantSev:  SeverityWarning,
		},
		{
			name:       "currentEnv flag item that is public is fine",
			cfg:        &load.Config{CurrentEnvFlag: "NODE_ENV"},
			item:       item(t, "NODE_ENV", "production", "@public"),
			res:        Result{Sensitive: false, Public: true, Explicit: true},
			wantNoDiag: true,
		},
		{
			name:     "public value that looks like a secret errors when explicit",
			item:     item(t, "LOGO", secretLike, "@public"),
			res:      Result{Sensitive: false, Public: true, Explicit: true},
			wantRule: RuleSecretInPublic,
			wantSev:  SeverityError,
		},
		{
			name: "public value that looks like a secret warns when inferred",
			item: item(t, "DEMO_LOGO", secretLike),
			res:  Result{Sensitive: false, Source: SourcePrefix},
			// Prefix-inferred, not explicit → warning.
			wantRule: RuleSecretInPublic,
			wantSev:  SeverityWarning,
		},
		{
			name:       "prose in a public value is not secret-like",
			item:       item(t, "ABOUT", "golock is a fine tool for teams", "@public"),
			res:        Result{Sensitive: false, Explicit: true},
			wantNoDiag: true,
		},
		{
			name:       "dynamic values skip the value-shape rules",
			item:       item(t, "TOKEN", "${OTHER_TOKEN}", "@sensitive"),
			res:        Result{Sensitive: true, Explicit: true},
			wantNoDiag: true,
		},
		{
			name:       "empty sensitive value is skipped",
			item:       item(t, "TOKEN", ""),
			res:        Result{Sensitive: true, Explicit: true},
			wantNoDiag: true,
		},
		{
			name:       "long plausible secret raises nothing",
			item:       item(t, "STRIPE_KEY", "sk_live_4eC39HqLyjWDarjtT1zdp7dc", "@sensitive"),
			res:        Result{Sensitive: true, Explicit: true},
			wantNoDiag: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			diags := CheckPlausibility(tc.cfg, tc.item, tc.res)
			if tc.wantNoDiag {
				if len(diags) != 0 {
					t.Fatalf("diags = %v, want none", diags)
				}
				return
			}
			if len(diags) != 1 {
				t.Fatalf("diags = %v, want exactly one (%s)", diags, tc.wantRule)
			}
			if diags[0].Rule != tc.wantRule {
				t.Errorf("rule = %q, want %q", diags[0].Rule, tc.wantRule)
			}
			if diags[0].Severity != tc.wantSev {
				t.Errorf("severity = %v, want %v", diags[0].Severity, tc.wantSev)
			}
			if diags[0].Key != tc.item.Key {
				t.Errorf("key = %q, want %q", diags[0].Key, tc.item.Key)
			}
		})
	}
}

func TestCheckPlausibilitySensitiveAndCurrentEnvBoth(t *testing.T) {
	t.Parallel()
	// A sensitive currentEnv flag item with an implausibly short value
	// raises both the current-env and the short-value rule.
	cfg := &load.Config{CurrentEnvFlag: "ENV"}
	it := item(t, "ENV", "ab")
	diags := CheckPlausibility(cfg, it, Result{Sensitive: true, Explicit: true})
	rules := make([]string, 0, len(diags))
	for _, d := range diags {
		rules = append(rules, d.Rule)
	}
	if !slices.Contains(rules, RuleCurrentEnv) || !slices.Contains(rules, RuleShortValue) {
		t.Errorf("rules = %v, want %s and %s", rules, RuleCurrentEnv, RuleShortValue)
	}
}

func TestAnalyze(t *testing.T) {
	t.Parallel()
	cfg := &load.Config{
		Items: map[string]*load.Item{
			"ZZ_EXPLICIT": item(t, "ZZ_EXPLICIT", "abc", "@sensitive"),
			"AA_INFERRED": item(t, "AA_INFERRED", "abc"),
			"MM_OK":       item(t, "MM_OK", "s3cr3t-long-value", "@sensitive"),
		},
	}
	rep := Analyze(cfg, Model{})
	if len(rep.Results) != 3 {
		t.Fatalf("results = %d, want 3", len(rep.Results))
	}
	if !rep.Results["ZZ_EXPLICIT"].Sensitive || !rep.Results["MM_OK"].Sensitive {
		t.Error("sensitive items should stay sensitive")
	}
	if len(rep.Errors) != 1 || rep.Errors[0].Key != "ZZ_EXPLICIT" {
		t.Errorf("errors = %v, want one for ZZ_EXPLICIT", rep.Errors)
	}
	if len(rep.Warnings) != 1 || rep.Warnings[0].Key != "AA_INFERRED" {
		t.Errorf("warnings = %v, want one for AA_INFERRED", rep.Warnings)
	}
	if !rep.HasErrors() {
		t.Error("HasErrors() = false, want true")
	}
	// Deterministic order: findings follow sorted item-key order
	// (AA_INFERRED's warning is collected before ZZ_EXPLICIT's error).
	if !slices.ContainsFunc(rep.Warnings, func(d Diagnostic) bool { return d.Key == "AA_INFERRED" }) {
		t.Error("AA_INFERRED warning missing")
	}
}

func TestAnalyzeNilCfg(t *testing.T) {
	t.Parallel()
	rep := Analyze(nil, Model{})
	if len(rep.Results) != 0 || rep.HasErrors() {
		t.Errorf("nil cfg should yield an empty report, got %+v", rep)
	}
}

func TestDiagnosticString(t *testing.T) {
	t.Parallel()
	d := Diagnostic{Severity: SeverityError, Key: "TOKEN", Rule: RuleShortValue, Message: "too short"}
	if got, want := d.String(), "error: TOKEN: short-value: too short"; got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
	root := Diagnostic{Severity: SeverityWarning, Rule: RuleInvalidDefault, Message: "bad"}
	if got, want := root.String(), "warning: invalid-default-sensitive: bad"; got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
}

func TestSourceString(t *testing.T) {
	t.Parallel()
	for src, want := range map[Source]string{
		SourceExplicit:    "explicit",
		SourceTypeDefault: "type-default",
		SourcePrefix:      "prefix",
		SourceRootDefault: "root-default",
		SourceDefault:     "default",
		Source(200):       "unknown",
	} {
		if got := src.String(); got != want {
			t.Errorf("Source(%d).String() = %q, want %q", src, got, want)
		}
	}
}

func TestLooksLikeSecret(t *testing.T) {
	t.Parallel()
	tests := []struct {
		raw  string
		want bool
	}{
		{"abcd1234abcd1234abcd1234", true},           // 28 runes mixed
		{"abcdef1234567890abcdef12", true},           // 26 runes mixed
		{"aaaaaaaaaaaaaaaaaaaaaaaa", false},          // no digits
		{"1234567890123456789012345", false},         // no letters
		{"short1short2short3", false},                // below threshold
		{"hello world 1234567890123", false},         // whitespace
		{"${TOKEN}abcdef1234567890", false},          // dynamic
		{"abcd1234-abcd1234-abcd1234", true},         // base64url dashes
		{"notasecretatall but with words 99", false}, // prose
		{"012345678901234567890123456789abc", true},  // 33 runes mixed
		{"xyzzy12345xyzzy12345xyzzy1", true},         // 28 runes mixed
	}
	for _, tc := range tests {
		if got := looksLikeSecret(tc.raw); got != tc.want {
			t.Errorf("looksLikeSecret(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

func TestIsDynamicValue(t *testing.T) {
	t.Parallel()
	for raw, want := range map[string]bool{
		"${FOO}":    true,
		"$FOO":      true,
		"$(cmd)out": true,
		"a${B}c":    true,
		"plain":     false,
		"has refs?": false,
	} {
		if got := isDynamicValue(raw); got != want {
			t.Errorf("isDynamicValue(%q) = %v, want %v", raw, got, want)
		}
	}
}

func TestParseSensitiveDecoratorForms(t *testing.T) {
	t.Parallel()
	tests := []struct {
		raw  string
		want Options
		err  bool
	}{
		{raw: "@sensitive", want: DefaultOptions()},
		{raw: "@sensitive=", want: DefaultOptions()},
		{raw: "@sensitive()", want: DefaultOptions()},
		{raw: "@sensitive=true", want: DefaultOptions()},
		{raw: "@sensitive=false", want: Options{Enabled: false, PreventLeaks: true, Redact: true}},
		{raw: "@sensitive={enabled=false}", want: Options{Enabled: false, PreventLeaks: true, Redact: true}},
		{raw: "@sensitive({redact=false, allowShortValue=true})",
			want: Options{Enabled: true, PreventLeaks: true, Redact: false, AllowShortValue: true}},
		{raw: "@sensitive={enabled=TRUE}", want: DefaultOptions()},
		{raw: "@sensitive={enabled=1}", err: true},
		{raw: "@sensitive={enabled}", err: true},
		{raw: "@sensitive={nope=true}", err: true},
		{raw: "@sensitive=maybe", err: true},
	}
	for _, tc := range tests {
		t.Run(strings.TrimPrefix(tc.raw, "@"), func(t *testing.T) {
			t.Parallel()
			dec, err := envspec.ParseDecorator(tc.raw)
			if err != nil {
				t.Fatalf("parse %q: %v", tc.raw, err)
			}
			got, err := parseSensitiveDecorator(dec)
			if tc.err {
				if err == nil {
					t.Fatalf("parseSensitiveDecorator(%q) = %+v, want error", tc.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseSensitiveDecorator(%q): %v", tc.raw, err)
			}
			if got != tc.want {
				t.Errorf("options = %+v, want %+v", got, tc.want)
			}
		})
	}
}
