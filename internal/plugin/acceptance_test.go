package plugin

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ripmav/golock/internal/codegen"
	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/errs"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/proxy"
	"github.com/ripmav/golock/internal/resolve"
	"github.com/ripmav/golock/internal/typeconv"
)

// The acceptance tests (WP E10S1 acceptance 1): one test plugin with
// all six contrib types, exercised through the REAL subsystem paths —
// the same exported registration path a compiled-in contribution uses.

const acceptancePlugin = "e10s1-acceptance"

// newAcceptanceRegistry registers the test plugin with one contrib of
// each type and returns the registry plus the test scheme's name (the
// proxy scheme registry is process-global; the name is unique per run).
func newAcceptanceRegistry(t *testing.T) (*Registry, string) {
	t.Helper()
	r := NewRegistry()
	scheme := uniqueScheme()
	must(t, r.Register(Plugin{Name: acceptancePlugin, Version: "1.0.0"}))
	must(t, r.RegisterDataType(acceptancePlugin, "testslug", slugFactory))
	must(t, r.RegisterResolver(acceptancePlugin, "testecho", testEcho{}))
	must(t, r.RegisterRootDecorator(acceptancePlugin, "testroot", requireAccountOption))
	must(t, r.RegisterItemDecorator(acceptancePlugin, "testitem", nil))
	must(t, r.RegisterEmitter(acceptancePlugin, testEmitter{}))
	must(t, r.RegisterProxyTransform(acceptancePlugin, scheme, "E10S1 acceptance test scheme", testSchemeApply))
	must(t, r.SetStandardVars(acceptancePlugin, "TESTPLUGIN_TOKEN", "TESTPLUGIN_URL"))
	return r, scheme
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func mustDecorator(t *testing.T, src string) *envspec.Decorator {
	t.Helper()
	d, err := envspec.ParseDecorator(src)
	if err != nil {
		t.Fatalf("ParseDecorator(%q): %v", src, err)
	}
	return d
}

// TestAcceptanceDataType: a contrib data type is usable via @type=<name>
// in a schema — the spec comes from the parsed document decorator and
// converts through the typeconv registry fed by ApplyTypes.
func TestAcceptanceDataType(t *testing.T) {
	t.Parallel()
	r, _ := newAcceptanceRegistry(t)

	file, err := envspec.Parse("# @type=testslug\nMY_SLUG=abc-123\n")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	specRaw := ""
	for _, node := range file.Nodes {
		item, ok := node.(*envspec.ConfigItem)
		if !ok {
			continue
		}
		for _, d := range item.Decorators {
			if d.Name == "type" {
				specRaw = strings.TrimSpace(d.Raw)
			}
		}
	}
	if specRaw == "" {
		t.Fatal("the parsed schema carries no @type decorator")
	}
	spec, err := typeconv.ParseSpec(specRaw)
	if err != nil {
		t.Fatalf("ParseSpec: %v", err)
	}

	reg := typeconv.NewRegistry()
	must(t, r.ApplyTypes(reg))
	conv, err := reg.Build(spec)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	v, err := conv.Convert("abc-123")
	if err != nil || v != "abc-123" {
		t.Errorf("Convert(%q) = (%q, %v), want the canonical slug", "abc-123", v, err)
	}
	if _, err := conv.Convert("ABC"); err == nil {
		t.Error(`Convert("ABC"): want a validation error`)
	}
}

// TestAcceptanceResolver: a contrib resolver function is callable from
// a schema value — the engine's process phase validates the call and
// the resolution dispatches to the contribution.
func TestAcceptanceResolver(t *testing.T) {
	t.Parallel()
	r, _ := newAcceptanceRegistry(t)

	eng := resolve.NewEngine()
	must(t, r.ApplyResolvers(eng))

	cfg := &load.Config{}
	cfg.Set(&load.Item{Key: "GREETING", RawValue: "testecho(text=hello)"})
	cfg.Set(&load.Item{Key: "PLAIN", RawValue: "unchanged"})
	res, err := eng.Resolve(cfg)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if res["GREETING"] != "HELLO" {
		t.Errorf("GREETING = %q, want %q", res["GREETING"], "HELLO")
	}
	if res["PLAIN"] != "unchanged" {
		t.Errorf("PLAIN = %q, want the untouched value", res["PLAIN"])
	}

	// The process phase gates resolution: a malformed call fails.
	bad := &load.Config{}
	bad.Set(&load.Item{Key: "X", RawValue: "testecho(wrong=1)"})
	if _, err := eng.Resolve(bad); err == nil || !strings.Contains(err.Error(), "testecho") {
		t.Errorf("malformed call: got %v, want a failure naming testecho", err)
	}
}

// TestAcceptanceDecorators: contrib root/item decorator lines parse via
// envspec and validate through the registry.
func TestAcceptanceDecorators(t *testing.T) {
	t.Parallel()
	r, _ := newAcceptanceRegistry(t)

	file, err := envspec.Parse("# @testroot(account=dev)\n\n# @testitem\nMY_KEY=v\n")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(file.RootDecorators) != 1 || file.RootDecorators[0].Name != "testroot" {
		t.Fatalf("root decorators = %d, want the testroot decorator", len(file.RootDecorators))
	}
	must(t, r.ValidateDecorators(file))

	// A failing validator surfaces, located at the decorator.
	bad, err := envspec.Parse("# @testroot(region=eu)\n\nMY_KEY=v\n")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	err = r.ValidateDecorators(bad)
	if err == nil || !strings.Contains(err.Error(), "testroot") || !strings.Contains(err.Error(), "account=") {
		t.Errorf("failing validator: got %v, want an error naming the decorator and the complaint", err)
	}
}

// TestAcceptanceEmitter: a contrib codegen generator is discovered from
// the schema header, selected from the registry and emits deterministically.
func TestAcceptanceEmitter(t *testing.T) {
	t.Parallel()
	r, _ := newAcceptanceRegistry(t)

	const file = ".env.schema"
	cfg := &load.Config{
		Files:          []string{file},
		RootDecorators: map[string][]*envspec.Decorator{file: {mustDecorator(t, `@generateTestThing(path="out.txt")`)}},
	}
	cfg.Set(&load.Item{Key: "API_KEY", RawValue: "secret"})

	invs, err := codegen.Discover(cfg)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(invs) != 1 || invs[0].Name != "generateTestThing" {
		t.Fatalf("invocations = %d, want the generateTestThing invocation", len(invs))
	}

	reg, err := codegen.NewRegistry(codegen.BuiltinEmitters()...)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	must(t, r.ApplyEmitters(reg))
	emitter, ok := reg.Lookup("generateTestThing")
	if !ok {
		t.Fatal("the contrib emitter is not in the registry after ApplyEmitters")
	}

	keys, ok := codegen.SelectKeys(cfg, invs[0].Options)
	if !ok {
		t.Fatal("SelectKeys: want the schema key")
	}
	req := codegen.Request{Keys: keys, Args: invs[0].Args, Positional: invs[0].Positional}
	data, err := emitter.Generate(req)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if !strings.Contains(string(data), "API_KEY") {
		t.Errorf("output does not mention the key: %q", data)
	}
	again, err := emitter.Generate(req)
	if err != nil || string(again) != string(data) {
		t.Errorf("Generate is not deterministic: (%q, %v)", again, err)
	}
}

// TestAcceptanceProxyTransform: a contrib transform scheme lands in the
// proxy registry, applies at the boundary contract and passes the
// policy-compile validation of transform={scheme=…}.
func TestAcceptanceProxyTransform(t *testing.T) {
	t.Parallel()
	_, scheme := newAcceptanceRegistry(t)

	apply, ok := proxy.LookupProxyTransformScheme(scheme)
	if !ok {
		t.Fatal("the contrib scheme is not in the proxy registry")
	}
	out := &proxy.OutboundRequest{Method: "GET", Header: http.Header{}}
	must(t, apply(out, "sec"))
	if out.Header.Get("X-E10S1-Test") != "sec" {
		t.Errorf("apply did not authenticate the request: %v", out.Header)
	}

	cfg := &load.Config{}
	item := &load.Item{Key: "API_KEY", RawValue: "sec"}
	item.Decorators = append(item.Decorators, mustDecorator(t, `@proxy={domain="127.0.0.1", transform={scheme="`+scheme+`"}}`))
	cfg.Set(item)
	if _, err := proxy.NewPolicy(cfg, nil); err != nil {
		t.Errorf("NewPolicy with the contrib scheme: %v", err)
	}

	// Negative control: an unregistered scheme is a compile error.
	badCfg := &load.Config{}
	badItem := &load.Item{Key: "API_KEY", RawValue: "sec"}
	badItem.Decorators = append(badItem.Decorators, mustDecorator(t, `@proxy={domain="127.0.0.1", transform={scheme="no-such-scheme"}}`))
	badCfg.Set(badItem)
	if _, err := proxy.NewPolicy(badCfg, nil); err == nil {
		t.Error("NewPolicy with an unknown scheme: want a compile error")
	}
}

// TestAcceptanceStandardVarsWarning: the test plugin's unwired standard
// vars surface as errs.Warning through the E2S6 channel.
func TestAcceptanceStandardVarsWarning(t *testing.T) {
	// No t.Parallel(): t.Setenv is incompatible with parallel tests.
	t.Setenv("TESTPLUGIN_TOKEN", "wired")
	r, _ := newAcceptanceRegistry(t)

	warnings := r.StandardVarWarnings(nil, nil)
	if len(warnings) != 1 {
		t.Fatalf("got %d warnings, want 1 (TESTPLUGIN_TOKEN is wired, TESTPLUGIN_URL is not)", len(warnings))
	}
	var w *errs.Warning
	if !errors.As(warnings[0], &w) {
		t.Fatalf("warning is not an *errs.Warning: %T", warnings[0])
	}
	if w.Class() != errs.ClassWarning {
		t.Errorf("class = %v, want warning", w.Class())
	}
	msg := w.Message()
	if !strings.Contains(msg, "TESTPLUGIN_URL") || !strings.Contains(msg, acceptancePlugin) {
		t.Errorf("warning %q does not name the var and the plugin", msg)
	}
}

// TestAcceptanceCache: the plugin's scoped cache serves getOrSet
// through the registry accessor (hit after miss, producer once).
func TestAcceptanceCache(t *testing.T) {
	t.Parallel()
	r, _ := newAcceptanceRegistry(t)
	c, err := r.Cache(acceptancePlugin)
	if err != nil {
		t.Fatalf("Cache: %v", err)
	}
	var calls atomic.Int64
	producer := func() (string, error) {
		calls.Add(1)
		return "tok", nil
	}
	v, err := c.GetOrSet("token", "1h", producer)
	if err != nil || v != "tok" {
		t.Fatalf("miss: got (%q, %v)", v, err)
	}
	v, err = c.GetOrSet("token", "1h", producer)
	if err != nil || v != "tok" {
		t.Fatalf("hit: got (%q, %v)", v, err)
	}
	if calls.Load() != 1 {
		t.Errorf("producer ran %d times, want 1", calls.Load())
	}
}

// --- the test plugin's contributions ---------------------------------

var slugPattern = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

func slugFactory(args []string) (typeconv.Converter, error) {
	if len(args) > 0 {
		return nil, fmt.Errorf("testslug: takes no options")
	}
	return slugConverter{}, nil
}

type slugConverter struct{}

func (slugConverter) TypeName() string { return "testslug" }

func (slugConverter) Convert(raw string) (string, error) {
	if !slugPattern.MatchString(raw) {
		return "", fmt.Errorf("testslug: invalid slug %q (want [a-z][a-z0-9-]*)", raw)
	}
	return raw, nil
}

// testEcho is a two-phase resolver: Process validates the single named
// argument text=…, Resolve evaluates it and uppercases the result.
type testEcho struct{}

func (testEcho) Process(_ string, ex envspec.Expr, _ func(string)) error {
	if len(ex.Args) != 1 || ex.Args[0].Kind != envspec.ExprObject ||
		len(ex.Args[0].Entries) != 1 || ex.Args[0].Entries[0].Key != "text" {
		return errors.New("testecho: takes exactly one named argument text=...")
	}
	return nil
}

func (testEcho) Resolve(s *resolve.Scope, ex envspec.Expr, depth int) (string, error) {
	v, err := s.Eval(ex.Args[0].Entries[0].Value, depth+1)
	if err != nil {
		return "", err
	}
	return strings.ToUpper(v), nil
}

func requireAccountOption(d *envspec.Decorator) error {
	if !strings.Contains(d.Raw, "account=") {
		return errors.New("testroot requires an account= option")
	}
	return nil
}

// testEmitter renders one comment line per key (deterministic).
type testEmitter struct{}

func (testEmitter) Name() string { return "generateTestThing" }

func (testEmitter) Generate(req codegen.Request) ([]byte, error) {
	var b strings.Builder
	b.WriteString("// generated by the E10S1 acceptance test emitter\n")
	for _, k := range req.Keys {
		fmt.Fprintf(&b, "// %s (sensitive: %v)\n", k.Name, k.Sensitive)
	}
	return []byte(b.String()), nil
}

func testSchemeApply(out *proxy.OutboundRequest, secret string) error {
	out.Header.Set("X-E10S1-Test", secret)
	return nil
}
