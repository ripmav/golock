package resolve

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/load"
)

// recordingResolver is a hand-written fake ContribResolver: it records
// Process/Resolve calls and can be told to fail either phase.
type recordingResolver struct {
	name       string
	processErr error
	resolveErr string
	dep        string // declared via addDep in Process when non-empty
	value      string // Resolve returns this
	mu         sync.Mutex
	processed  []string
	resolved   []string
}

func (r *recordingResolver) Process(key string, _ envspec.Expr, addDep func(item string)) error {
	r.mu.Lock()
	r.processed = append(r.processed, key)
	r.mu.Unlock()
	if r.processErr != nil {
		return r.processErr
	}
	if r.dep != "" {
		addDep(r.dep)
	}
	return nil
}

func (r *recordingResolver) Resolve(_ *Scope, ex envspec.Expr, _ int) (string, error) {
	r.mu.Lock()
	r.resolved = append(r.resolved, ex.Name)
	r.mu.Unlock()
	if r.resolveErr != "" {
		return "", errors.New(r.resolveErr)
	}
	return r.value, nil
}

func (r *recordingResolver) calls() (processed, resolved []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.processed), slices.Clone(r.resolved)
}

func TestRegisterContribValidation(t *testing.T) {
	t.Parallel()
	cr := &recordingResolver{name: "testfn"}

	eng := NewEngine()
	if err := eng.RegisterContrib("", cr); err == nil {
		t.Error("empty name: want an error")
	}
	if err := eng.RegisterContrib("testfn", nil); err == nil {
		t.Error("nil contribution: want an error")
	}
	if err := eng.RegisterContrib("exec", cr); err == nil {
		t.Error("base resolver name: want an error (no shadowing)")
	} else if !strings.Contains(err.Error(), "exec") {
		t.Errorf("error %q does not name the conflict", err)
	}
	if err := eng.RegisterContrib("testfn", cr); err != nil {
		t.Fatalf("first contribution: %v", err)
	}
	err := eng.RegisterContrib("testfn", cr)
	if err == nil {
		t.Fatal("duplicate contribution: want an error")
	}
	if !strings.Contains(err.Error(), "testfn") {
		t.Errorf("duplicate error %q does not name the conflict", err)
	}
}

func TestRegisterContribRefusesEngineResolvers(t *testing.T) {
	t.Parallel()
	// cache() is registered by WithCache at construction — a
	// contribution must not shadow it.
	eng := NewEngine(WithCache(CacheOptions{Dir: t.TempDir()}))
	err := eng.RegisterContrib(CacheResolverName, &recordingResolver{name: CacheResolverName})
	if err == nil {
		t.Fatal("engine resolver name: want an error (no shadowing)")
	}
	if !strings.Contains(err.Error(), CacheResolverName) {
		t.Errorf("error %q does not name the conflict", err)
	}
}

func TestBaseResolverNames(t *testing.T) {
	t.Parallel()
	got := BaseResolverNames()
	want := []string{"concat", "exec", "fallback", "literal", "ref"}
	if !slices.Equal(got, want) {
		t.Errorf("BaseResolverNames() = %v, want %v (sorted)", got, want)
	}
}

func TestContribResolveThroughEngine(t *testing.T) {
	t.Parallel()
	cr := &recordingResolver{name: "testfn", value: "resolved-value"}
	eng := NewEngine()
	if err := eng.RegisterContrib("testfn", cr); err != nil {
		t.Fatalf("RegisterContrib: %v", err)
	}
	cfg := &load.Config{}
	cfg.Set(&load.Item{Key: "GREETING", RawValue: "testfn()"})
	res, err := eng.Resolve(cfg)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if res["GREETING"] != "resolved-value" {
		t.Errorf("GREETING = %q, want the contribution's value", res["GREETING"])
	}
	processed, resolved := cr.calls()
	if !slices.Equal(processed, []string{"GREETING"}) {
		t.Errorf("processed = %v, want [GREETING] (the process phase ran)", processed)
	}
	if !slices.Equal(resolved, []string{"testfn"}) {
		t.Errorf("resolved = %v, want [testfn]", resolved)
	}
}

func TestContribProcessErrorFailsResolve(t *testing.T) {
	t.Parallel()
	cr := &recordingResolver{name: "testfn", processErr: errors.New("bad argument (want text=...)")}
	eng := NewEngine()
	if err := eng.RegisterContrib("testfn", cr); err != nil {
		t.Fatalf("RegisterContrib: %v", err)
	}
	cfg := &load.Config{}
	cfg.Set(&load.Item{Key: "A", RawValue: "testfn(bad=1)"})
	_, err := eng.Resolve(cfg)
	if err == nil {
		t.Fatal("Process error: want a resolve failure")
	}
	if !strings.Contains(err.Error(), `"A"`) || !strings.Contains(err.Error(), "bad argument") {
		t.Errorf("error %q does not locate the item and carry the Process error", err)
	}
	if _, resolved := cr.calls(); len(resolved) != 0 {
		t.Error("Resolve ran despite the Process error (the process phase must gate resolution)")
	}
}

func TestContribNestedCallsAreProcessed(t *testing.T) {
	t.Parallel()
	inner := &recordingResolver{name: "inner", value: "i"}
	outer := &recordingResolver{name: "outer", value: "o"}
	eng := NewEngine()
	if err := eng.RegisterContrib("inner", inner); err != nil {
		t.Fatalf("RegisterContrib(inner): %v", err)
	}
	if err := eng.RegisterContrib("outer", outer); err != nil {
		t.Fatalf("RegisterContrib(outer): %v", err)
	}
	cfg := &load.Config{}
	cfg.Set(&load.Item{Key: "A", RawValue: "outer(wrapped=inner())"})
	if _, err := eng.Resolve(cfg); err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	innerProcessed, _ := inner.calls()
	outerProcessed, _ := outer.calls()
	if !slices.Equal(innerProcessed, []string{"A"}) {
		t.Errorf("nested call not processed: inner processed = %v, want [A]", innerProcessed)
	}
	if !slices.Equal(outerProcessed, []string{"A"}) {
		t.Errorf("outer processed = %v, want [A]", outerProcessed)
	}
}

func TestContribAddDepOrdersResolution(t *testing.T) {
	t.Parallel()
	// AFTER sorts before ZULU alphabetically: without the declared
	// dependency, AFTER would resolve first and its Lookup would fail.
	// The addDep edge flips the topological order, and the reading
	// contribution proves the ordering through Scope.Lookup.
	reader := &lookupResolver{dep: "ZULU"}
	eng := NewEngine()
	if err := eng.RegisterContrib("readdep", reader); err != nil {
		t.Fatalf("RegisterContrib(readdep): %v", err)
	}
	cfg := &load.Config{}
	cfg.Set(&load.Item{Key: "AFTER", RawValue: "readdep()"})
	cfg.Set(&load.Item{Key: "ZULU", RawValue: "plain-value"})
	res, err := eng.Resolve(cfg)
	if err != nil {
		t.Fatalf("Resolve: %v (the addDep edge must order ZULU before AFTER)", err)
	}
	if res["AFTER"] != "plain-value" {
		t.Errorf("AFTER = %q, want the dependency's resolved value", res["AFTER"])
	}
	if !reader.sawZulu {
		t.Error("the contribution did not observe ZULU through Scope.Lookup")
	}
}

// lookupResolver declares a dependency in Process and reads the
// dependency's value through Scope.Lookup during Resolve.
type lookupResolver struct {
	dep     string
	sawZulu bool
}

func (r *lookupResolver) Process(_ string, _ envspec.Expr, addDep func(string)) error {
	addDep(r.dep)
	return nil
}

func (r *lookupResolver) Resolve(s *Scope, _ envspec.Expr, _ int) (string, error) {
	v, err := s.Lookup("ZULU")
	if err != nil {
		return "", err
	}
	r.sawZulu = v != ""
	return v, nil
}

func TestContribScopeEvalSubExpression(t *testing.T) {
	t.Parallel()
	eng := NewEngine()
	if err := eng.RegisterContrib("evalfn", evaluatingResolver{}); err != nil {
		t.Fatalf("RegisterContrib: %v", err)
	}
	cfg := &load.Config{}
	cfg.Set(&load.Item{Key: "A", RawValue: `evalfn(x$B-suffix)`})
	cfg.Set(&load.Item{Key: "B", RawValue: "42"})
	res, err := eng.Resolve(cfg)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	// The sub-expression "x$B-suffix" evaluates through Scope.Eval.
	// collectRefs does not walk call arguments, so the contribution
	// declares B via addDep in Process — the ref edge that orders B
	// before A is the contribution's own declaration.
	if res["A"] != "x42-suffix" {
		t.Errorf("A = %q, want %q (Scope.Eval of the named argument)", res["A"], "x42-suffix")
	}
}

// evaluatingResolver declares the references inside its arguments via
// addDep (Process) and evaluates its first argument through
// Scope.Eval (Resolve) — the addDep pattern for resolvers that consume
// refs the dependency walk cannot see inside call arguments.
type evaluatingResolver struct{}

func (evaluatingResolver) Process(_ string, ex envspec.Expr, addDep func(string)) error {
	for _, arg := range ex.Args {
		for _, ref := range collectRefs(arg, nil) {
			addDep(ref)
		}
	}
	return nil
}

func (evaluatingResolver) Resolve(s *Scope, ex envspec.Expr, depth int) (string, error) {
	if len(ex.Args) != 1 {
		return "", errors.New("evalfn: want exactly one argument")
	}
	return s.Eval(ex.Args[0], depth+1)
}

// TestRegisterRefusesOverContribution pins the E10S2 wiring constraint
// 1: Engine.Register over a name that carries a two-phase contribution
// would desync the contribution's phases (process validates the
// contribution's call shape, resolve dispatches to the new function),
// so it is refused with an error naming the conflict — and the
// contribution keeps owning resolution.
func TestRegisterRefusesOverContribution(t *testing.T) {
	t.Parallel()
	eng := NewEngine()
	cr := &recordingResolver{name: "twophase", value: "contrib"}
	if err := eng.RegisterContrib("twophase", cr); err != nil {
		t.Fatalf("RegisterContrib: %v", err)
	}

	err := eng.Register("twophase", func(_ *Scope, _ envspec.Expr, _ int) (string, error) {
		return "plain", nil
	})
	if err == nil || !strings.Contains(err.Error(), "twophase") {
		t.Fatalf("Register over a contribution: got %v, want an error naming the conflict", err)
	}

	// The contribution still owns resolution — no desync.
	cfg := &load.Config{}
	cfg.Set(&load.Item{Key: "X", RawValue: "twophase()"})
	res, err := eng.Resolve(cfg)
	if err != nil || res["X"] != "contrib" {
		t.Errorf("Resolve after refused Register: got (%v, %v), want the contribution's value", res["X"], err)
	}

	// A free name registers normally; HasResolver is the probe.
	if err := eng.Register("fresh", func(_ *Scope, _ envspec.Expr, _ int) (string, error) {
		return "fresh", nil
	}); err != nil {
		t.Fatalf("Register on a free name: %v", err)
	}
	if !eng.HasResolver("fresh") || !eng.HasResolver("twophase") || eng.HasResolver("nope") {
		t.Error("HasResolver disagrees with the registry contents")
	}
}
