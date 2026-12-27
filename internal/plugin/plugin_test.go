package plugin

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ripmav/golock/internal/codegen"
	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/errs"
	"github.com/ripmav/golock/internal/proxy"
	"github.com/ripmav/golock/internal/resolve"
	"github.com/ripmav/golock/internal/typeconv"
)

// fakeEmitter is a hand-written codegen.Emitter.
type fakeEmitter struct{ name string }

func (f fakeEmitter) Name() string { return f.name }
func (f fakeEmitter) Generate(codegen.Request) ([]byte, error) {
	return []byte("generated:" + f.name), nil
}

// fakeResolver is a hand-written resolve.ContribResolver.
type fakeResolver struct{}

func (fakeResolver) Process(_ string, _ envspec.Expr, _ func(string)) error { return nil }
func (fakeResolver) Resolve(_ *resolve.Scope, ex envspec.Expr, _ int) (string, error) {
	return ex.Name, nil
}

// schemeSeq makes proxy scheme names unique across test runs (the
// proxy scheme registry is process-global; go test -count>1 re-runs).
var schemeSeq atomic.Int64

func uniqueScheme() string { return fmt.Sprintf("e10s1-unit-scheme-%d", schemeSeq.Add(1)) }

func newTestRegistry(t *testing.T, plugins ...string) *Registry {
	t.Helper()
	r := NewRegistry()
	for _, p := range plugins {
		if err := r.Register(Plugin{Name: p, Version: "0.0.1"}); err != nil {
			t.Fatalf("Register(%q): %v", p, err)
		}
	}
	return r
}

func TestRegisterPlugin(t *testing.T) {
	t.Parallel()
	r := NewRegistry()
	if err := r.Register(Plugin{Name: "alpha", Version: "1.0.0"}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	err := r.Register(Plugin{Name: "alpha", Version: "2.0.0"})
	if err == nil {
		t.Fatal("duplicate plugin name: want an error")
	}
	if !strings.Contains(err.Error(), "alpha") {
		t.Errorf("error %q does not name the conflict", err)
	}
	for _, bad := range []string{"", " ", "two words", "colon:name", ":lead", "trail:"} {
		if err := r.Register(Plugin{Name: bad}); err == nil {
			t.Errorf("plugin name %q: want an error", bad)
		}
	}
}

func TestContribRequiresRegisteredPlugin(t *testing.T) {
	t.Parallel()
	r := NewRegistry()
	const unknown = "ghost"
	if err := r.RegisterRootDecorator(unknown, "dec", nil); err == nil {
		t.Error("root decorator for unknown plugin: want an error")
	}
	if err := r.RegisterItemDecorator(unknown, "dec", nil); err == nil {
		t.Error("item decorator for unknown plugin: want an error")
	}
	if err := r.RegisterDataType(unknown, "typ", fakeTypeFactory); err == nil {
		t.Error("data type for unknown plugin: want an error")
	}
	if err := r.RegisterResolver(unknown, "res", fakeResolver{}); err == nil {
		t.Error("resolver for unknown plugin: want an error")
	}
	if err := r.RegisterEmitter(unknown, fakeEmitter{name: "generateGhost"}); err == nil {
		t.Error("emitter for unknown plugin: want an error")
	}
	if err := r.RegisterProxyTransform(unknown, uniqueScheme(), "test", noopApply); err == nil {
		t.Error("proxy transform for unknown plugin: want an error")
	}
	if err := r.SetStandardVars(unknown, "GHOST_VAR"); err == nil {
		t.Error("standard vars for unknown plugin: want an error")
	}
	if _, err := r.Cache(unknown); err == nil {
		t.Error("cache for unknown plugin: want an error")
	}
}

func TestCollisionPerContribType(t *testing.T) {
	t.Parallel()
	r := newTestRegistry(t, "p1", "p2")

	// Data types.
	if err := r.RegisterDataType("p1", "shared", fakeTypeFactory); err != nil {
		t.Fatalf("first data type: %v", err)
	}
	err := r.RegisterDataType("p2", "shared", fakeTypeFactory)
	if err == nil || !strings.Contains(err.Error(), "shared") || !strings.Contains(err.Error(), "p1") {
		t.Errorf("data type collision: got %v, want an error naming the type and the owner", err)
	}

	// Resolvers.
	if err := r.RegisterResolver("p1", "sharedres", fakeResolver{}); err != nil {
		t.Fatalf("first resolver: %v", err)
	}
	err = r.RegisterResolver("p2", "sharedres", fakeResolver{})
	if err == nil || !strings.Contains(err.Error(), "sharedres") || !strings.Contains(err.Error(), "p1") {
		t.Errorf("resolver collision: got %v, want an error naming the resolver and the owner", err)
	}

	// Emitters.
	if err := r.RegisterEmitter("p1", fakeEmitter{name: "generateShared"}); err != nil {
		t.Fatalf("first emitter: %v", err)
	}
	err = r.RegisterEmitter("p2", fakeEmitter{name: "generateShared"})
	if err == nil || !strings.Contains(err.Error(), "generateShared") || !strings.Contains(err.Error(), "p1") {
		t.Errorf("emitter collision: got %v, want an error naming the emitter and the owner", err)
	}

	// Root decorators.
	if err := r.RegisterRootDecorator("p1", "sharedroot", nil); err != nil {
		t.Fatalf("first root decorator: %v", err)
	}
	err = r.RegisterRootDecorator("p2", "sharedroot", nil)
	if err == nil || !strings.Contains(err.Error(), "sharedroot") || !strings.Contains(err.Error(), "p1") {
		t.Errorf("root decorator collision: got %v, want an error naming the decorator and the owner", err)
	}

	// Item decorators.
	if err := r.RegisterItemDecorator("p1", "shareditem", nil); err != nil {
		t.Fatalf("first item decorator: %v", err)
	}
	err = r.RegisterItemDecorator("p2", "shareditem", nil)
	if err == nil || !strings.Contains(err.Error(), "shareditem") || !strings.Contains(err.Error(), "p1") {
		t.Errorf("item decorator collision: got %v, want an error naming the decorator and the owner", err)
	}

	// Proxy transform schemes (the proxy registry rejects the
	// duplicate; the error names the scheme).
	scheme := uniqueScheme()
	if err := r.RegisterProxyTransform("p1", scheme, "first", noopApply); err != nil {
		t.Fatalf("first proxy transform: %v", err)
	}
	err = r.RegisterProxyTransform("p2", scheme, "second", noopApply)
	if err == nil || !strings.Contains(err.Error(), scheme) {
		t.Errorf("proxy transform collision: got %v, want an error naming the scheme", err)
	}
}

func TestBuiltinShadowingRefused(t *testing.T) {
	t.Parallel()
	r := newTestRegistry(t, "contrib")

	for _, name := range []string{"string", "number", "port", "enum", "uuid"} {
		if err := r.RegisterDataType("contrib", name, fakeTypeFactory); err == nil {
			t.Errorf("data type %q: want a shadowing error", name)
		}
	}
	for _, name := range resolve.BaseResolverNames() {
		err := r.RegisterResolver("contrib", name, fakeResolver{})
		if err == nil {
			t.Errorf("resolver %q: want a shadowing error", name)
		} else if !strings.Contains(err.Error(), name) {
			t.Errorf("resolver %q: error %q does not name the resolver", name, err)
		}
	}
	for _, name := range []string{"generateGoEnv", "generateTsTypes", "generateTypes", "generatePythonEnv"} {
		if err := r.RegisterEmitter("contrib", fakeEmitter{name: name}); err == nil {
			t.Errorf("emitter %q: want a shadowing error", name)
		}
	}
	// Root decorators: builtins (case-insensitive — the proxy and
	// @currentEnv consumers match case-insensitively) + the generate
	// prefix family + the E10S2 activation decorator.
	for _, name := range []string{"import", "CurrentEnv", "currentenv", "proxyConfig", "proxy", "plugin", "Plugin", "auditIgnorePaths", "auditIgnoreKeys", "auditExtraPatterns", "generate", "generateFoo"} {
		err := r.RegisterRootDecorator("contrib", name, nil)
		if err == nil {
			t.Errorf("root decorator %q: want a shadowing/reservation error", name)
		}
	}
	for _, name := range []string{"type", "TYPE", "required", "sensitive", "public", "internal", "tag", "dynamic", "placeholder", "proxy", "Proxy", "auditIgnore", "currentEnv", "currentenv"} {
		if err := r.RegisterItemDecorator("contrib", name, nil); err == nil {
			t.Errorf("item decorator %q: want a shadowing error", name)
		}
	}
	// Proxy transform schemes: the built-ins register through the same
	// registry, so the duplicate rule refuses them.
	for _, name := range []string{"hmac-sha256", "hmac-sha512", "http-basic"} {
		if err := r.RegisterProxyTransform("contrib", name, "shadow attempt", noopApply); err == nil {
			t.Errorf("proxy scheme %q: want a shadowing error", name)
		}
	}
}

func TestCrossTypeNamesMayShare(t *testing.T) {
	t.Parallel()
	// The name space is scoped per contrib type: one name across three
	// different types is fine (documented design choice).
	r := newTestRegistry(t, "shared-plugin")
	if err := r.RegisterDataType("shared-plugin", "shared", fakeTypeFactory); err != nil {
		t.Fatalf("data type: %v", err)
	}
	if err := r.RegisterResolver("shared-plugin", "shared", fakeResolver{}); err != nil {
		t.Fatalf("resolver: %v", err)
	}
	if err := r.RegisterEmitter("shared-plugin", fakeEmitter{name: "shared"}); err != nil {
		t.Fatalf("emitter: %v", err)
	}
	// Decorator positions are separate name spaces too: the same
	// contrib name may exist as root and item decorator; builtin names
	// are scoped as well ("import" is root-only, "type" item-only —
	// each is free in the other position).
	if err := r.RegisterRootDecorator("shared-plugin", "mydec", nil); err != nil {
		t.Fatalf("root decorator: %v", err)
	}
	if err := r.RegisterItemDecorator("shared-plugin", "mydec", nil); err != nil {
		t.Fatalf("item decorator: %v", err)
	}
	if err := r.RegisterItemDecorator("shared-plugin", "import", nil); err != nil {
		t.Fatalf("item decorator import: %v", err)
	}
	if err := r.RegisterRootDecorator("shared-plugin", "type", nil); err != nil {
		t.Fatalf("root decorator type: %v", err)
	}
}

func TestDecoratorNameGrammar(t *testing.T) {
	t.Parallel()
	r := newTestRegistry(t, "contrib")
	for _, bad := range []string{"", "bad-name", "9lead", "with space"} {
		if err := r.RegisterRootDecorator("contrib", bad, nil); err == nil {
			t.Errorf("root decorator %q: want a grammar error", bad)
		}
		if err := r.RegisterItemDecorator("contrib", bad, nil); err == nil {
			t.Errorf("item decorator %q: want a grammar error", bad)
		}
	}
	if err := r.RegisterRootDecorator("contrib", "valid_Name1", nil); err != nil {
		t.Errorf("valid decorator name: %v", err)
	}
}

func TestValidateDecorators(t *testing.T) {
	t.Parallel()
	r := newTestRegistry(t, "contrib")
	requireAccount := func(d *envspec.Decorator) error {
		if !strings.Contains(d.Raw, "account=") {
			return errors.New("missing account= option")
		}
		return nil
	}
	if err := r.RegisterRootDecorator("contrib", "testroot", requireAccount); err != nil {
		t.Fatalf("root decorator: %v", err)
	}
	if err := r.RegisterItemDecorator("contrib", "testitem", nil); err != nil {
		t.Fatalf("item decorator: %v", err)
	}

	t.Run("valid document passes", func(t *testing.T) {
		t.Parallel()
		file, err := envspec.Parse("# @testroot(account=dev)\n\n# @testitem\nMY_KEY=v\n")
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if err := r.ValidateDecorators(file); err != nil {
			t.Errorf("ValidateDecorators: %v", err)
		}
	})

	t.Run("root validator error surfaces", func(t *testing.T) {
		t.Parallel()
		file, err := envspec.Parse("# @testroot(region=eu)\n\nMY_KEY=v\n")
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		err = r.ValidateDecorators(file)
		if err == nil || !strings.Contains(err.Error(), "testroot") || !strings.Contains(err.Error(), "account=") {
			t.Errorf("root validation: got %v, want an error naming the decorator and the validator complaint", err)
		}
	})

	t.Run("unknown names pass (permissive until E10S2)", func(t *testing.T) {
		t.Parallel()
		file, err := envspec.Parse("# @someUnknownRoot(x)\n\n# @someUnknownItem\nMY_KEY=v\n")
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if err := r.ValidateDecorators(file); err != nil {
			t.Errorf("unknown decorator names: got %v, want a pass", err)
		}
	})

	t.Run("nil file and nil document", func(t *testing.T) {
		t.Parallel()
		if err := r.ValidateDecorators(nil); err != nil {
			t.Errorf("nil file: %v", err)
		}
	})
}

func TestLookupDecorators(t *testing.T) {
	t.Parallel()
	r := newTestRegistry(t, "contrib")
	validate := func(*envspec.Decorator) error { return nil }
	if err := r.RegisterRootDecorator("contrib", "myroot", validate); err != nil {
		t.Fatalf("root decorator: %v", err)
	}
	got, ok := r.LookupRootDecorator("myroot")
	if !ok || got == nil {
		t.Fatal("LookupRootDecorator(myroot): want the registered validator")
	}
	if _, ok := r.LookupRootDecorator("missing"); ok {
		t.Error("LookupRootDecorator(missing): want not-found")
	}
	if _, ok := r.LookupItemDecorator("myroot"); ok {
		t.Error("LookupItemDecorator(myroot): want not-found (root and item are separate name spaces)")
	}
}

func TestSetStandardVars(t *testing.T) {
	t.Parallel()
	r := newTestRegistry(t, "contrib")
	if err := r.SetStandardVars("contrib", "TOKEN", "URL"); err != nil {
		t.Fatalf("SetStandardVars: %v", err)
	}
	if err := r.SetStandardVars("contrib", "TOKEN", ""); err == nil {
		t.Error("empty var name: want an error")
	}
	if err := r.SetStandardVars("contrib", "A", "A"); err == nil {
		t.Error("duplicate var: want an error")
	}
	// Replacement: the last declaration wins.
	if err := r.SetStandardVars("contrib", "ONLY"); err != nil {
		t.Fatalf("SetStandardVars replace: %v", err)
	}
	warnings := r.StandardVarWarnings(func(string) (string, bool) { return "", false }, nil)
	if len(warnings) != 1 || !strings.Contains(warnings[0].Error(), "ONLY") {
		t.Errorf("after replacement: got %v, want exactly the ONLY warning", warnings)
	}
}

func TestStandardVarWarnings(t *testing.T) {
	r := newTestRegistry(t, "zeta", "alpha")
	if err := r.SetStandardVars("zeta", "ZETA_TOKEN"); err != nil {
		t.Fatalf("SetStandardVars: %v", err)
	}
	if err := r.SetStandardVars("alpha", "ALPHA_URL", "ALPHA_TOKEN"); err != nil {
		t.Fatalf("SetStandardVars: %v", err)
	}

	t.Run("unwired vars warn through the E2S6 channel", func(t *testing.T) {
		t.Parallel()
		warnings := r.StandardVarWarnings(func(string) (string, bool) { return "", false }, nil)
		if len(warnings) != 3 {
			t.Fatalf("got %d warnings, want 3 (one per unwired var)", len(warnings))
		}
		// Sorted plugin order: alpha's vars first (declared order).
		for i, want := range []string{"ALPHA_URL", "ALPHA_TOKEN", "ZETA_TOKEN"} {
			var w *errs.Warning
			if !errors.As(warnings[i], &w) {
				t.Errorf("warning %d is not an *errs.Warning: %T", i, warnings[i])
				continue
			}
			if w.Class() != errs.ClassWarning {
				t.Errorf("warning %d class = %v, want warning", i, w.Class())
			}
			if !strings.Contains(w.Message(), want) {
				t.Errorf("warning %d = %q, want it to name %s", i, w.Message(), want)
			}
		}
		if !strings.Contains(warnings[0].Error(), "alpha") {
			t.Errorf("warning does not name the plugin: %q", warnings[0].Error())
		}
	})

	t.Run("wired vars do not warn", func(t *testing.T) {
		t.Parallel()
		env := map[string]string{"ALPHA_URL": "https://example.com"}
		warnings := r.StandardVarWarnings(func(k string) (string, bool) {
			v, ok := env[k]
			return v, ok
		}, nil)
		if len(warnings) != 2 {
			t.Errorf("got %d warnings, want 2 (ALPHA_URL is wired)", len(warnings))
		}
	})

	t.Run("nil lookup reads the process environment", func(t *testing.T) {
		// No t.Parallel(): t.Setenv is incompatible with parallel tests.
		t.Setenv("ALPHA_TOKEN", "set")
		warnings := r.StandardVarWarnings(nil, nil)
		// ALPHA_TOKEN is set; ALPHA_URL and ZETA_TOKEN are not (unless
		// the host happens to define them — the assertion stays
		// honest by checking the message content, not the count).
		var sawAlphaToken bool
		for _, w := range warnings {
			if strings.Contains(w.Error(), "ALPHA_TOKEN") {
				sawAlphaToken = true
			}
		}
		if sawAlphaToken {
			t.Error("ALPHA_TOKEN is set but still warned about")
		}
	})
}

func TestCacheGetOrSet(t *testing.T) {
	t.Parallel()
	r := newTestRegistry(t, "cached-plugin")
	c, err := r.Cache("cached-plugin")
	if err != nil {
		t.Fatalf("Cache: %v", err)
	}
	// The same accessor hands back the same cache.
	c2, err := r.Cache("cached-plugin")
	if err != nil || c2 != c {
		t.Fatalf("Cache accessor not stable: %v, %v", c2, err)
	}

	var calls atomic.Int64
	producer := func() (string, error) {
		calls.Add(1)
		return "produced", nil
	}
	v, err := c.GetOrSet("k1", "forever", producer)
	if err != nil || v != "produced" {
		t.Fatalf("GetOrSet miss: got (%q, %v)", v, err)
	}
	v, err = c.GetOrSet("k1", "forever", producer)
	if err != nil || v != "produced" {
		t.Fatalf("GetOrSet hit: got (%q, %v)", v, err)
	}
	if calls.Load() != 1 {
		t.Errorf("producer ran %d times, want 1 (hit must not re-run)", calls.Load())
	}

	if _, err := c.GetOrSet("", "forever", producer); err == nil {
		t.Error("empty key: want an error")
	}
	if _, err := c.GetOrSet("k2", "forever", nil); err == nil {
		t.Error("nil producer: want an error")
	}
	if _, err := c.GetOrSet("k2", "not-a-ttl", producer); err == nil {
		t.Error("invalid TTL spec: want an error")
	}
	if calls.Load() != 1 {
		t.Errorf("producer ran %d times after invalid calls, want 1 (no state change)", calls.Load())
	}
}

func TestCacheErrorIsNotCached(t *testing.T) {
	t.Parallel()
	c := newCache("plugin:test:", time.Now)
	failures := 0
	producer := func() (string, error) {
		failures++
		if failures == 1 {
			return "", errors.New("producer failed")
		}
		return "recovered", nil
	}
	if _, err := c.GetOrSet("k", "forever", producer); err == nil {
		t.Fatal("first call: want the producer error")
	}
	v, err := c.GetOrSet("k", "forever", producer)
	if err != nil || v != "recovered" {
		t.Errorf("second call: got (%q, %v), want the retry to succeed (errors are not cached)", v, err)
	}
	if failures != 2 {
		t.Errorf("producer ran %d times, want 2", failures)
	}
}

func TestCacheExpiry(t *testing.T) {
	t.Parallel()
	now := time.Unix(1700000000, 0)
	clock := &fakeClock{now: now}
	c := newCache("plugin:test:", clock.Now)

	var calls atomic.Int64
	producer := func() (string, error) {
		calls.Add(1)
		return fmt.Sprintf("v%d", calls.Load()), nil
	}
	if v, err := c.GetOrSet("k", "10m", producer); err != nil || v != "v1" {
		t.Fatalf("first: got (%q, %v)", v, err)
	}
	clock.advance(9 * time.Minute)
	if v, err := c.GetOrSet("k", "10m", producer); err != nil || v != "v1" {
		t.Fatalf("within TTL: got (%q, %v), want the cached value", v, err)
	}
	clock.advance(2 * time.Minute) // past the 10m TTL
	if v, err := c.GetOrSet("k", "10m", producer); err != nil || v != "v2" {
		t.Fatalf("after expiry: got (%q, %v), want a fresh production", v, err)
	}
	if calls.Load() != 2 {
		t.Errorf("producer ran %d times, want 2", calls.Load())
	}
}

func TestCacheStampede(t *testing.T) {
	t.Parallel()
	c := newCache("plugin:test:", time.Now)
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int64
	producer := func() (string, error) {
		if calls.Add(1) == 1 {
			close(started)
		}
		<-release
		return "shared", nil
	}

	const waiters = 8
	results := make(chan string, waiters)
	errsCh := make(chan error, waiters)
	var wg sync.WaitGroup
	for range waiters {
		wg.Go(func() {
			v, err := c.GetOrSet("k", "forever", producer)
			if err != nil {
				errsCh <- err
				return
			}
			results <- v
		})
	}

	<-started // the first caller is inside the producer
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()
	close(results)
	close(errsCh)

	if err := <-errsCh; err != nil {
		t.Fatalf("waiter error: %v", err)
	}
	if calls.Load() != 1 {
		t.Errorf("producer ran %d times, want 1 (stampede-safe)", calls.Load())
	}
	values := 0
	for v := range results {
		if v != "shared" {
			t.Errorf("waiter got %q, want %q", v, "shared")
		}
		values++
	}
	if values != waiters {
		t.Errorf("%d waiters got a value, want %d", values, waiters)
	}
}

func TestCacheProducerPanicBecomesError(t *testing.T) {
	t.Parallel()
	c := newCache("plugin:test:", time.Now)
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int64
	producer := func() (string, error) {
		if calls.Add(1) == 1 {
			close(started)
			<-release // hold the generation open until the test releases
		}
		panic("boom")
	}

	errCh := make(chan error, 2)
	go func() {
		_, err := c.GetOrSet("k", "forever", producer)
		errCh <- err
	}()
	<-started // the first generation is inside the producer
	go func() {
		_, err := c.GetOrSet("k", "forever", producer)
		errCh <- err
	}()
	// The second caller either shares the running generation (the
	// deadlock-free path) or, arriving after the panic cleanup, runs a
	// fresh one — both must surface the panic as an error.
	time.Sleep(20 * time.Millisecond)
	close(release)

	for range 2 {
		err := <-errCh
		if err == nil || !strings.Contains(err.Error(), "panicked") {
			t.Errorf("caller: got %v, want the panic-as-error (no deadlock)", err)
		}
	}
	// The error is not cached: the next call runs the producer again.
	v, err := c.GetOrSet("k", "forever", func() (string, error) { return "recovered", nil })
	if err != nil || v != "recovered" {
		t.Errorf("retry after panic: got (%q, %v), want a fresh production", v, err)
	}
}

func TestCachePrefixIsolation(t *testing.T) {
	t.Parallel()
	r := newTestRegistry(t, "pa", "pb")
	ca, err := r.Cache("pa")
	if err != nil {
		t.Fatalf("Cache(pa): %v", err)
	}
	cb, err := r.Cache("pb")
	if err != nil {
		t.Fatalf("Cache(pb): %v", err)
	}
	if _, err := ca.GetOrSet("same", "forever", func() (string, error) { return "from-a", nil }); err != nil {
		t.Fatalf("ca: %v", err)
	}
	v, err := cb.GetOrSet("same", "forever", func() (string, error) { return "from-b", nil })
	if err != nil || v != "from-b" {
		t.Errorf("pb got (%q, %v), want its own entry (prefix isolation)", v, err)
	}
	v, err = ca.GetOrSet("same", "forever", func() (string, error) { return "wrong", nil })
	if err != nil || v != "from-a" {
		t.Errorf("pa got (%q, %v), want its own entry", v, err)
	}
}

func TestApplyTypes(t *testing.T) {
	t.Parallel()
	r := newTestRegistry(t, "contrib")
	if err := r.RegisterDataType("contrib", "testslug", fakeTypeFactory); err != nil {
		t.Fatalf("RegisterDataType: %v", err)
	}
	if err := r.ApplyTypes(nil); err == nil {
		t.Error("nil registry: want an error")
	}
	reg := typeconv.NewRegistry()
	if err := r.ApplyTypes(reg); err != nil {
		t.Fatalf("ApplyTypes: %v", err)
	}
	conv, err := reg.Build(typeconv.Spec{Name: "testslug"})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if conv.TypeName() != "testslug" {
		t.Errorf("TypeName = %q, want testslug", conv.TypeName())
	}
	// A second apply hits typeconv's duplicate rule.
	if err := r.ApplyTypes(reg); err == nil {
		t.Error("second ApplyTypes: want a duplicate error")
	}
}

func TestApplyEmitters(t *testing.T) {
	t.Parallel()
	r := newTestRegistry(t, "contrib")
	if err := r.RegisterEmitter("contrib", fakeEmitter{name: "generateTestThing"}); err != nil {
		t.Fatalf("RegisterEmitter: %v", err)
	}
	if err := r.ApplyEmitters(nil); err == nil {
		t.Error("nil registry: want an error")
	}
	reg, err := codegen.NewRegistry(codegen.BuiltinEmitters()...)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	if err := r.ApplyEmitters(reg); err != nil {
		t.Fatalf("ApplyEmitters: %v", err)
	}
	if _, ok := reg.Lookup("generateTestThing"); !ok {
		t.Error("emitter not registered after ApplyEmitters")
	}
	if err := r.ApplyEmitters(reg); err == nil {
		t.Error("second ApplyEmitters: want a duplicate error")
	}
}

func TestApplyResolvers(t *testing.T) {
	t.Parallel()
	r := newTestRegistry(t, "contrib")
	if err := r.RegisterResolver("contrib", "testfn", fakeResolver{}); err != nil {
		t.Fatalf("RegisterResolver: %v", err)
	}
	if err := r.ApplyResolvers(nil); err == nil {
		t.Error("nil engine: want an error")
	}
	eng := resolve.NewEngine()
	if err := r.ApplyResolvers(eng); err != nil {
		t.Fatalf("ApplyResolvers: %v", err)
	}
	if err := r.ApplyResolvers(eng); err == nil {
		t.Error("second ApplyResolvers: want a duplicate error")
	}
	// Engine-owned names (cache()) are not base names: registration
	// succeeds, the collision surfaces when the drained engine already
	// holds the name.
	r2 := newTestRegistry(t, "contrib2")
	if err := r2.RegisterResolver("contrib2", resolve.CacheResolverName, fakeResolver{}); err != nil {
		t.Fatalf("RegisterResolver(cache): %v", err)
	}
	eng2 := resolve.NewEngine(resolve.WithCache(resolve.CacheOptions{Dir: t.TempDir()}))
	if err := r2.ApplyResolvers(eng2); err == nil {
		t.Error("apply over an engine resolver: want an error (no shadowing)")
	}
}

func TestRegisterProxyTransformDelegates(t *testing.T) {
	t.Parallel()
	r := newTestRegistry(t, "contrib")
	scheme := uniqueScheme()
	if err := r.RegisterProxyTransform("contrib", scheme, "test scheme", noopApply); err != nil {
		t.Fatalf("RegisterProxyTransform: %v", err)
	}
	apply, ok := proxy.LookupProxyTransformScheme(scheme)
	if !ok {
		t.Fatal("scheme not in the proxy registry after registration")
	}
	if apply == nil {
		t.Error("registered apply function is nil")
	}
	// The proxy registry's own validation passes through.
	if err := r.RegisterProxyTransform("contrib", "", "empty", noopApply); err == nil {
		t.Error("empty scheme: want an error")
	}
	if err := r.RegisterProxyTransform("contrib", uniqueScheme(), "nil apply", nil); err == nil {
		t.Error("nil apply: want an error")
	}
}

func noopApply(*proxy.OutboundRequest, string) error { return nil }

func fakeTypeFactory(args []string) (typeconv.Converter, error) {
	if len(args) > 0 {
		return nil, fmt.Errorf("testslug: takes no options")
	}
	return fakeTypeConverter{}, nil
}

type fakeTypeConverter struct{}

func (fakeTypeConverter) TypeName() string { return "testslug" }

func (fakeTypeConverter) Convert(raw string) (string, error) { return raw, nil }

// fakeClock is a hand-written controllable clock (expiry tests).
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (f *fakeClock) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

func (f *fakeClock) advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.now = f.now.Add(d)
}
