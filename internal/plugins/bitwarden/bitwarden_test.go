package bitwarden

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/plugin"
	"github.com/ripmav/golock/internal/resolve"
)

// The bitwarden plugin tests (WP E10S3 decision 11): registration, the
// @initBitwarden validator, the call-shape Process phase, reference
// splitting and inference as pure functions, the REST backend against
// httptest fakes (token exchange, listing, cipher fetch, caching,
// error hygiene) and the CLI backend against a fake bw fixture. The
// end-to-end pipeline behavior (the real load/resolve path) is covered
// by the tests in internal/cli/commands. No real Bitwarden, no
// Vaultwarden, no network.

const (
	testClientID     = "unit-client-id"
	testClientSecret = "unit-client-secret"
	testAccessToken  = "unit-access-token"
)

func newTestRegistry(t *testing.T) *plugin.Registry {
	t.Helper()
	r := plugin.NewRegistry()
	if err := Register(r); err != nil {
		t.Fatalf("Register: %v", err)
	}
	return r
}

// decConfig builds a load.Config from decorator-only source (the
// declaration tests need root decorators, not items).
func decConfig(t *testing.T, src string) *load.Config {
	t.Helper()
	file, err := envspec.Parse(src)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return &load.Config{
		Files:          []string{".env.schema"},
		RootDecorators: map[string][]*envspec.Decorator{".env.schema": file.RootDecorators},
	}
}

func mustParseValue(t *testing.T, raw string) envspec.Expr {
	t.Helper()
	ex, err := envspec.ParseValueExpr(raw)
	if err != nil {
		t.Fatalf("ParseValueExpr(%q): %v", raw, err)
	}
	return ex
}

// activateBitwarden runs the declaration half of the wiring: Declare →
// ApplyResolvers → Instantiate (the $ITEM init references resolve
// through the items map) → SetActivation.
func activateBitwarden(t *testing.T, r *plugin.Registry, schemaSrc string, items map[string]string) *resolve.Engine {
	t.Helper()
	decl, err := plugin.Declare(decConfig(t, schemaSrc), r)
	if err != nil {
		t.Fatalf("Declare: %v", err)
	}
	eng := resolve.NewEngine()
	if err := decl.ApplyResolvers(eng); err != nil {
		t.Fatalf("ApplyResolvers: %v", err)
	}
	act, err := decl.Instantiate(func(item string) (string, error) {
		if v, ok := items[item]; ok {
			return v, nil
		}
		return "", fmt.Errorf("unknown schema item %q", item)
	})
	if err != nil {
		t.Fatalf("Instantiate: %v", err)
	}
	r.SetActivation(act)
	return eng
}

func resolveCall(t *testing.T, eng *resolve.Engine, call string) (string, error) {
	t.Helper()
	return resolveCallItems(t, eng, nil, call)
}

// resolveCallItems resolves call with extra config items (the $-references
// inside the call resolve through them — a title with whitespace cannot
// be a literal call argument: the parser rejects unquoted whitespace in
// call arguments, the E1S6 limitation the pass plugin shares).
func resolveCallItems(t *testing.T, eng *resolve.Engine, extra map[string]string, call string) (string, error) {
	t.Helper()
	c := &load.Config{}
	for k, v := range extra {
		c.Set(&load.Item{Key: k, RawValue: v})
	}
	c.Set(&load.Item{Key: "X", RawValue: call})
	res, err := eng.Resolve(c)
	if err != nil {
		return "", err
	}
	return res["X"], nil
}

func credItems() map[string]string {
	return map[string]string{clientIDArgKey: testClientID, clientSecretArgKey: testClientSecret}
}

// --- registration ---------------------------------------------------------

func TestRegister(t *testing.T) {
	t.Parallel()
	r := newTestRegistry(t)
	if got := r.Names(); !slices.Equal(got, []string{"bitwarden"}) {
		t.Errorf("Names() = %v, want [bitwarden]", got)
	}
	if err := Register(r); err == nil || !strings.Contains(err.Error(), "already registered") {
		t.Errorf("second Register: got %v, want the duplicate error", err)
	}
	if err := Register(nil); err == nil {
		t.Error("Register(nil): want an error")
	}
	if _, ok := r.LookupRootDecorator(initDecoratorName); !ok {
		t.Error("the @initBitwarden root decorator is not registered")
	}
}

func TestRegisterNameCollisions(t *testing.T) {
	t.Parallel()
	// A plugin identity claimed elsewhere: the duplicate rule.
	r := plugin.NewRegistry()
	if err := r.Register(plugin.Plugin{Name: pluginName, Version: "9.9.9"}); err != nil {
		t.Fatalf("pre-register: %v", err)
	}
	if err := Register(r); err == nil || !strings.Contains(err.Error(), "already registered") {
		t.Errorf("Register with a claimed name: got %v, want the duplicate error", err)
	}
	// The resolver name claimed by another contrib: the collision rule.
	r2 := plugin.NewRegistry()
	if err := r2.Register(plugin.Plugin{Name: "other", Version: "1.0.0"}); err != nil {
		t.Fatalf("pre-register: %v", err)
	}
	if err := r2.RegisterResolver("other", pluginName, fakeResolver{}); err != nil {
		t.Fatalf("pre-register resolver: %v", err)
	}
	if err := Register(r2); err == nil || !strings.Contains(err.Error(), "already registered") {
		t.Errorf("Register with a claimed resolver name: got %v, want the collision error", err)
	}
}

// fakeResolver is a placeholder contribution for collision tests.
type fakeResolver struct{}

func (fakeResolver) Process(_ string, _ envspec.Expr, _ func(string)) error { return nil }

func (fakeResolver) Resolve(_ *resolve.Scope, _ envspec.Expr, _ int) (string, error) {
	return "", nil
}

// --- the @initBitwarden validator -------------------------------------------

func TestValidateInitDecorator(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		src     string
		wantErr string
	}{
		{name: "credentials only", src: "@initBitwarden(client_id=$A, client_secret=$B)"},
		{name: "full rest", src: "@initBitwarden(client_id=$A, client_secret=$B, server=https://bw.example, organization=org1)"},
		{name: "server reference", src: "@initBitwarden(client_id=$A, client_secret=$B, server=$SRV)"},
		{name: "backend rest explicit", src: "@initBitwarden(client_id=$A, client_secret=$B, backend=rest)"},
		{name: "backend cli needs no credentials", src: "@initBitwarden(backend=cli)"},
		{name: "id only with credentials", src: "@initBitwarden(id=dev, client_id=$A, client_secret=$B)"},
		{name: "malformed argument", src: "@initBitwarden(noequals)", wantErr: ""}, // the generic parser reports it
		{name: "unknown argument", src: "@initBitwarden(client_id=$A, client_secret=$B, token=hunter2)", wantErr: "unknown argument"},
		{name: "literal client id", src: "@initBitwarden(client_id=hunter2, client_secret=$B)", wantErr: "sensitive"},
		{name: "literal client secret", src: "@initBitwarden(client_id=$A, client_secret=hunter2)", wantErr: "sensitive"},
		{name: "forEnv client id", src: "@initBitwarden(client_id=forEnv(dev), client_secret=$B)", wantErr: "sensitive"},
		{name: "missing client id", src: "@initBitwarden(client_secret=$B)", wantErr: "client_id"},
		{name: "missing both", src: "@initBitwarden()", wantErr: "client_id"},
		{name: "unknown backend", src: "@initBitwarden(client_id=$A, client_secret=$B, backend=vpn)", wantErr: "unknown backend"},
		{name: "forEnv backend rejected", src: "@initBitwarden(client_id=$A, client_secret=$B, backend=forEnv(dev))", wantErr: "not supported"},
		{name: "forEnv backend rejected without credentials", src: "@initBitwarden(backend=forEnv(dev))", wantErr: "not supported"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d, err := envspec.ParseDecorator(tt.src)
			if err != nil {
				t.Fatalf("ParseDecorator(%q): %v", tt.src, err)
			}
			err = validateInitDecorator(d)
			switch {
			case tt.wantErr != "":
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("validateInitDecorator: got %v, want an error containing %q", err, tt.wantErr)
				}
			case tt.name == "malformed argument":
				// The validator tolerates it; Declare's generic parser
				// must reject it.
				if err != nil {
					t.Errorf("validateInitDecorator: got %v, want nil (the generic parser owns malformed arguments)", err)
				}
			default:
				if err != nil {
					t.Errorf("validateInitDecorator: %v", err)
				}
			}
		})
	}
}

// --- the Process phase -------------------------------------------------------

func TestProcessCallShape(t *testing.T) {
	t.Parallel()
	r := newTestRegistry(t)
	res := resolver{reg: r}
	tests := []struct {
		call    string
		wantErr string
	}{
		{call: "bitwarden(db/password)"},
		{call: "bitwarden($REF)"},
		{call: "bitwarden(${A}/sub)"},
		{call: "bitwarden(work/db/port, id=dev)"},
		{call: "bitwarden()", wantErr: "requires a reference"},
		{call: "bitwarden(a, b)", wantErr: "exactly one reference"},
		{call: "bitwarden(id=dev)", wantErr: "requires a reference"},
		{call: "bitwarden(x, foo=bar)", wantErr: "only the named argument"},
		{call: "bitwarden(x, id=a, id=b)", wantErr: "duplicate"},
		{call: "bitwarden(db)", wantErr: "missing the field part"},
		{call: "bitwarden(/password)", wantErr: "empty component"},
		{call: "bitwarden(db/)", wantErr: "empty component"},
	}
	for _, tt := range tests {
		t.Run(tt.call, func(t *testing.T) {
			t.Parallel()
			err := res.Process("X", mustParseValue(t, tt.call), func(string) {})
			if tt.wantErr == "" {
				if err != nil {
					t.Errorf("Process(%q): %v", tt.call, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Process(%q): got %v, want an error containing %q", tt.call, err, tt.wantErr)
			}
		})
	}
}

// TestProcessDeclaresArgRefs: references inside the call arguments join
// the dependency graph via addDep (collectRefs does not walk into call
// arguments — the contribution seam is addDep).
func TestProcessDeclaresArgRefs(t *testing.T) {
	t.Parallel()
	r := newTestRegistry(t)
	var deps []string
	err := resolver{reg: r}.Process("X", mustParseValue(t, "bitwarden($REF, id=$INST)"), func(item string) {
		deps = append(deps, item)
	})
	if err != nil {
		t.Fatalf("Process: %v", err)
	}
	if !slices.Equal(deps, []string{"REF", "INST"}) {
		t.Errorf("addDep = %v, want [REF INST]", deps)
	}
}

// --- reference splitting + inference ------------------------------------------

func TestSplitRef(t *testing.T) {
	t.Parallel()
	tests := []struct {
		ref     string
		cipher  string
		field   string
		wantErr string
	}{
		{ref: "db/password", cipher: "db", field: "password"},
		{ref: "Database Prod/username", cipher: "Database Prod", field: "username"},
		{ref: "work/db/port", cipher: "work/db", field: "port"}, // last "/" splits: titles may carry "/"
		{ref: "db", wantErr: "missing the field part"},
		{ref: "/password", wantErr: "empty component"},
		{ref: "db/", wantErr: "empty component"},
		{ref: "", wantErr: "missing the field part"},
	}
	for _, tt := range tests {
		t.Run(tt.ref, func(t *testing.T) {
			t.Parallel()
			cipher, field, err := splitRef(tt.ref)
			if tt.wantErr == "" {
				if err != nil || cipher != tt.cipher || field != tt.field {
					t.Errorf("splitRef(%q) = (%q, %q, %v), want (%q, %q, nil)", tt.ref, cipher, field, err, tt.cipher, tt.field)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) || !strings.Contains(err.Error(), tt.ref) {
				t.Errorf("splitRef(%q): got %v, want an error containing %q and the reference", tt.ref, err, tt.wantErr)
			}
		})
	}
}

func TestFindCipher(t *testing.T) {
	t.Parallel()
	ciphers := []cipherBrief{
		{id: "cipher-1", name: "Database Prod"},
		{id: "cipher-2", name: "Database Test"},
		{id: "cipher-3", name: "Redis Cache"},
	}
	tests := []struct {
		name    string
		ref     string
		want    string
		wantErr []string
	}{
		{name: "exact id wins", ref: "cipher-3", want: "cipher-3"},
		{name: "exact title", ref: "Redis Cache", want: "cipher-3"},
		{name: "unique substring", ref: "edis", want: "cipher-3"},
		{name: "ambiguous lists titles sorted", ref: "Database", wantErr: []string{"multiple", "Database Prod", "Database Test"}},
		{name: "zero matches", ref: "nope", wantErr: []string{"no cipher", "nope"}},
		{name: "case-sensitive", ref: "redis cache", wantErr: []string{"no cipher"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := findCipher("the test scope", tt.ref, ciphers)
			if tt.wantErr == nil {
				if err != nil || got != tt.want {
					t.Errorf("findCipher(%q) = (%q, %v), want (%q, nil)", tt.ref, got, err, tt.want)
				}
				return
			}
			if err == nil {
				t.Fatalf("findCipher(%q) = %q, want an error", tt.ref, got)
			}
			for _, want := range tt.wantErr {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not contain %q", err, want)
				}
			}
			if !strings.Contains(err.Error(), "the test scope") {
				t.Errorf("error %q does not name the scope", err)
			}
		})
	}
}

// TestFindCipherDuplicateTitles: titles are not unique — a reference
// matching several titles (two ciphers titled "Gmail") is the loud
// ambiguity error listing the candidates, never a silent first match
// (the exact-title loop used to resolve to the first: wrong-secret
// delivery; bug round 1, bug 1).
func TestFindCipherDuplicateTitles(t *testing.T) {
	t.Parallel()
	ciphers := []cipherBrief{
		{id: "g1", name: "Gmail"},
		{id: "e1", name: "Email"},
		{id: "g2", name: "Gmail"},
	}
	got, err := findCipher("the bw listing", "Gmail", ciphers)
	if err == nil {
		t.Fatalf("findCipher(%q) = %q, want the ambiguity error", "Gmail", got)
	}
	if got != "" {
		t.Errorf("findCipher(%q) = %q, want no cipher id on error", "Gmail", got)
	}
	for _, want := range []string{"multiple", "Gmail", "the bw listing", "cipher id"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
	// The full title is the typed ref here — offering it is a dead end.
	if strings.Contains(err.Error(), "full title") {
		t.Errorf("error %q offers the full title, a dead end for duplicate titles", err)
	}
	// The cipher id resolves — the effective disambiguation the error
	// points at.
	if id, err := findCipher("the bw listing", "g1", ciphers); err != nil || id != "g1" {
		t.Errorf("findCipher(%q) = (%q, %v), want (g1, nil)", "g1", id, err)
	}
	// A title unique as a substring still resolves.
	if id, err := findCipher("the bw listing", "Email", ciphers); err != nil || id != "e1" {
		t.Errorf("findCipher(%q) = (%q, %v), want (e1, nil)", "Email", id, err)
	}
}

func TestSecretItemField(t *testing.T) {
	t.Parallel()
	empty := ""
	it := secretItem{
		username: &empty,
		password: new("s3cr3t"),
		custom:   []namedValue{{"port", "5432"}, {"note", ""}},
	}
	tests := []struct {
		field string
		want  string
		ok    bool
	}{
		{field: "password", want: "s3cr3t", ok: true},
		{field: "username", want: "", ok: true}, // present but empty
		{field: "port", want: "5432", ok: true},
		{field: "note", want: "", ok: true},
		{field: "missing", ok: false},
	}
	for _, tt := range tests {
		t.Run(tt.field, func(t *testing.T) {
			t.Parallel()
			got, ok := it.field(tt.field)
			if ok != tt.ok || (ok && got != tt.want) {
				t.Errorf("field(%q) = (%q, %v), want (%q, %v)", tt.field, got, ok, tt.want, tt.ok)
			}
		})
	}
	absent := secretItem{}
	if _, ok := absent.field("password"); ok {
		t.Error("a cipher without login must report password as absent")
	}
}

//go:fix inline
func TestClipStderr(t *testing.T) {
	t.Parallel()
	if got := clipStderr(nil); got != "" {
		t.Errorf("clipStderr(nil) = %q, want empty", got)
	}
	if got := clipStderr([]byte("short")); got != "short" {
		t.Errorf("clipStderr(short) = %q, want verbatim", got)
	}
	long := strings.Repeat("a", 250)
	got := clipStderr([]byte(long))
	if len(got) != 203 || !strings.HasSuffix(got, "…") { // the ellipsis is 3 UTF-8 bytes
		t.Errorf("clipStderr(long) length = %d, want 203 (200 + ellipsis)", len(got))
	}
	// A rune split at the cut boundary backs up to a rune start.
	multi := strings.Repeat("ä", 150) // 2 bytes per rune
	got = clipStderr([]byte(multi))
	if !strings.HasSuffix(got, "…") {
		t.Errorf("clipStderr(multi-byte) = %q, want a trailing ellipsis", got)
	}
}

// --- resolver lifecycle errors (pre-backend, no fake needed) -------------------

func TestResolveNoActivation(t *testing.T) {
	t.Parallel()
	r := newTestRegistry(t)
	decl, err := plugin.Declare(decConfig(t, "# @plugin(bitwarden)\n\nKEY=v\n"), r)
	if err != nil {
		t.Fatalf("Declare: %v", err)
	}
	eng := resolve.NewEngine()
	if err := decl.ApplyResolvers(eng); err != nil {
		t.Fatalf("ApplyResolvers: %v", err)
	}
	if _, err := resolveCall(t, eng, "bitwarden(db/password)"); err == nil || !strings.Contains(err.Error(), "no activation") {
		t.Errorf("Resolve without activation: got %v, want the loud error", err)
	}
}

func TestResolveInstanceErrors(t *testing.T) {
	t.Parallel()
	const schema = "# @plugin(bitwarden)\n" +
		"# @initBitwarden(id=dev, client_id=$A, client_secret=$B)\n" +
		"# @initBitwarden(id=prod, client_id=$A, client_secret=$B)\n" +
		"\nKEY=v\n"

	t.Run("missing id names the known ids", func(t *testing.T) {
		t.Parallel()
		r := newTestRegistry(t)
		eng := activateBitwarden(t, r, schema, map[string]string{"A": testClientID, "B": testClientSecret})
		_, err := resolveCall(t, eng, "bitwarden(db/password, id=nope)")
		if err == nil || !strings.Contains(err.Error(), "nope") ||
			!strings.Contains(err.Error(), "dev") || !strings.Contains(err.Error(), "prod") {
			t.Errorf("Resolve(id=nope): got %v, want the missing-instance error naming the known ids", err)
		}
	})

	t.Run("ambiguous default names the fix", func(t *testing.T) {
		t.Parallel()
		r := newTestRegistry(t)
		eng := activateBitwarden(t, r, schema, map[string]string{"A": testClientID, "B": testClientSecret})
		_, err := resolveCall(t, eng, "bitwarden(db/password)")
		if err == nil || !strings.Contains(err.Error(), "select one by id") {
			t.Errorf("Resolve without id: got %v, want the ambiguous-default error", err)
		}
	})

	t.Run("no instances names the lifecycle gap", func(t *testing.T) {
		t.Parallel()
		r := newTestRegistry(t)
		eng := activateBitwarden(t, r, "# @plugin(bitwarden)\n\nKEY=v\n", nil)
		_, err := resolveCall(t, eng, "bitwarden(db/password)")
		if err == nil || !strings.Contains(err.Error(), "declares no instances") {
			t.Errorf("Resolve without @initBitwarden: got %v, want the no-instances error", err)
		}
	})
}

// --- the REST fake ------------------------------------------------------------

// fakeBWServer is an httptest fake of the Bitwarden secrets-manager
// surface: the machine-token exchange, the organization listing and
// the cipher fetch, with per-endpoint status/body knobs and request
// counters.
type fakeBWServer struct {
	server string

	mu         sync.Mutex
	tokenReqs  int
	listReqs   int
	cipherReqs int
	lastAuth   string

	tokenStatus  int
	tokenBody    string
	listStatus   int
	listBody     string
	cipherStatus int
	cipherBody   string
	hang         bool

	// hangRelease unblocks a hung handler; the test closes it in a
	// cleanup registered AFTER the server's, so it runs first (LIFO)
	// and srv.Close never waits on a blocked handler.
	hangRelease chan struct{}

	ciphersByOrg map[string][]restCipher
}

func newFakeBWServer(t *testing.T, ciphersByOrg map[string][]restCipher) *fakeBWServer {
	t.Helper()
	f := &fakeBWServer{ciphersByOrg: ciphersByOrg, hangRelease: make(chan struct{})}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /identity/connect/token", f.handleToken)
	mux.HandleFunc("GET /api/ciphers/organizationid/{org}", f.handleList)
	mux.HandleFunc("GET /api/ciphers/{id}", f.handleCipher)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	f.server = srv.URL
	return f
}

func (f *fakeBWServer) handleToken(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.tokenReqs++
	hang := f.hang
	status, body := f.tokenStatus, f.tokenBody
	f.mu.Unlock()
	if hang {
		f.waitHang(r)
		return
	}
	if err := r.ParseForm(); err != nil ||
		r.Form.Get("grant_type") != "client_credentials" ||
		r.Form.Get("client_id") == "" || r.Form.Get("client_secret") == "" {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	if status != 0 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if body != "" {
			_, _ = w.Write([]byte(body))
		}
		return
	}
	if body != "" {
		_, _ = w.Write([]byte(body))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": testAccessToken,
		"expires_in":   3600,
		"token_type":   "Bearer",
	})
}

func (f *fakeBWServer) handleList(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.listReqs++
	f.lastAuth = r.Header.Get("Authorization")
	hang := f.hang
	status, body := f.listStatus, f.listBody
	ciphers := f.ciphersByOrg[r.PathValue("org")]
	f.mu.Unlock()
	if hang {
		f.waitHang(r)
		return
	}
	if !requireBearer(w, r) {
		return
	}
	if status != 0 {
		w.WriteHeader(status)
		if body != "" {
			_, _ = w.Write([]byte(body))
		} else {
			// Adversarial default: the error body echoes the request's
			// Authorization header — the product must never quote it.
			_, _ = fmt.Fprintf(w, `{"error":"server_error","auth":%q}`, r.Header.Get("Authorization"))
		}
		return
	}
	if body != "" {
		_, _ = w.Write([]byte(body))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"data": ciphers, "continuationToken": nil})
}

func (f *fakeBWServer) handleCipher(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.cipherReqs++
	f.lastAuth = r.Header.Get("Authorization")
	hang := f.hang
	status, body := f.cipherStatus, f.cipherBody
	var found *restCipher
	for _, list := range f.ciphersByOrg {
		for i := range list {
			if list[i].ID == r.PathValue("id") {
				found = &list[i]
			}
		}
	}
	f.mu.Unlock()
	if hang {
		f.waitHang(r)
		return
	}
	if !requireBearer(w, r) {
		return
	}
	if status != 0 {
		w.WriteHeader(status)
		if body != "" {
			_, _ = w.Write([]byte(body))
		} else {
			// Adversarial default: the error body echoes the request's
			// Authorization header — the product must never quote it.
			_, _ = fmt.Fprintf(w, `{"error":"server_error","auth":%q}`, r.Header.Get("Authorization"))
		}
		return
	}
	if body != "" {
		_, _ = w.Write([]byte(body))
		return
	}
	if found == nil {
		http.Error(w, `{"error":"not_found"}`, http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(found)
}

// waitHang blocks a hung handler until the client gives up (the
// request context cancels) or the test releases it, so the server
// close never waits on a blocked handler.
func (f *fakeBWServer) waitHang(r *http.Request) {
	select {
	case <-r.Context().Done():
	case <-f.hangRelease:
	}
}

func requireBearer(w http.ResponseWriter, r *http.Request) bool {
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") ||
		strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ") == "" {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return false
	}
	return true
}

func (f *fakeBWServer) counts() (token, list, cipher int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tokenReqs, f.listReqs, f.cipherReqs
}

func restCipherJSON(id, name, user, pass string, custom ...namedValue) restCipher {
	c := restCipher{ID: id, Name: name}
	if user != "" || pass != "" {
		c.Login = &restLogin{}
		if user != "" {
			c.Login.Username = new(user)
		}
		if pass != "" {
			c.Login.Password = new(pass)
		}
	}
	if len(custom) > 0 {
		c.CustomFields = make([]namedJSON, 0, len(custom))
		for _, cv := range custom {
			c.CustomFields = append(c.CustomFields, namedJSON{cv.name, cv.value})
		}
	}
	return c
}

func testCiphers() map[string][]restCipher {
	return map[string][]restCipher{
		"org1": {
			restCipherJSON("cipher-1", "Database Prod", "dbuser", "s3cr3t-db", namedValue{"port", "5432"}),
			restCipherJSON("cipher-2", "Redis Cache", "cacheuser", "s3cr3t-cache"),
		},
		"org2": {
			restCipherJSON("cipher-9", "Other Org DB", "otheruser", "s3cr3t-other"),
		},
	}
}

func restSchema(server string) string {
	return "# @plugin(bitwarden)\n" +
		"# @initBitwarden(client_id=$" + clientIDArgKey + ", client_secret=$" + clientSecretArgKey + ", server=" + server + ", organization=org1)\n" +
		"\nKEY=v\n"
}

// --- REST backend tests ---------------------------------------------------------

func TestRESTResolution(t *testing.T) {
	t.Parallel()
	f := newFakeBWServer(t, testCiphers())
	r := newTestRegistry(t)
	eng := activateBitwarden(t, r, restSchema(f.server), credItems())
	// Titles with whitespace travel through $-references (the parser
	// rejects unquoted whitespace in call arguments).
	refs := map[string]string{
		"REF_U": "Database Prod/username",
		"REF_P": "Database Prod/port",
		"REF_R": "Redis Cache/password",
	}
	tests := []struct {
		call string
		want string
	}{
		{call: "bitwarden(cipher-1/password)", want: "s3cr3t-db"},
		{call: "bitwarden($REF_U)", want: "dbuser"},
		{call: "bitwarden($REF_P)", want: "5432"},
		{call: "bitwarden($REF_R)", want: "s3cr3t-cache"},
	}
	for _, tt := range tests {
		got, err := resolveCallItems(t, eng, refs, tt.call)
		if err != nil || got != tt.want {
			t.Errorf("resolveCall(%q) = (%q, %v), want (%q, nil)", tt.call, got, err, tt.want)
		}
	}
	// Bounded bulk: one token fetch + one listing for every reference;
	// one cipher fetch per distinct resolved cipher.
	token, list, cipher := f.counts()
	if token != 1 {
		t.Errorf("token requests = %d, want 1 (the cache serves every value)", token)
	}
	if list != 1 {
		t.Errorf("listing requests = %d, want 1", list)
	}
	if cipher != 2 {
		t.Errorf("cipher requests = %d, want 2 (cipher-1, cipher-2)", cipher)
	}
	// An id from another organization is not in this instance's listing:
	// a loud error, never a silent wrong-secret fetch.
	if _, err := resolveCall(t, eng, "bitwarden(cipher-9/password)"); err == nil ||
		!strings.Contains(err.Error(), "no cipher") {
		t.Errorf("Resolve(cipher-9) = %v, want the no-match error (the listing is org-scoped)", err)
	}
}

func TestRESTNoOrgDirectFetch(t *testing.T) {
	t.Parallel()
	f := newFakeBWServer(t, testCiphers())
	r := newTestRegistry(t)
	schema := "# @plugin(bitwarden)\n" +
		"# @initBitwarden(client_id=$" + clientIDArgKey + ", client_secret=$" + clientSecretArgKey + ", server=" + f.server + ")\n" +
		"\nKEY=v\n"
	eng := activateBitwarden(t, r, schema, credItems())
	got, err := resolveCall(t, eng, "bitwarden(cipher-1/password)")
	if err != nil || got != "s3cr3t-db" {
		t.Fatalf("resolveCall = (%q, %v), want (s3cr3t-db, nil)", got, err)
	}
	token, list, cipher := f.counts()
	if token != 1 || list != 0 || cipher != 1 {
		t.Errorf("counts = (%d, %d, %d), want (1, 0, 1) — direct id fetch, no listing", token, list, cipher)
	}
}

func TestRESTNoOrgUnknownIDHint(t *testing.T) {
	t.Parallel()
	f := newFakeBWServer(t, testCiphers())
	r := newTestRegistry(t)
	schema := "# @plugin(bitwarden)\n" +
		"# @initBitwarden(client_id=$" + clientIDArgKey + ", client_secret=$" + clientSecretArgKey + ", server=" + f.server + ")\n" +
		"\nKEY=v\n"
	eng := activateBitwarden(t, r, schema, credItems())
	_, err := resolveCall(t, eng, "bitwarden(unknown-thing/password)")
	if err == nil {
		t.Fatal("Resolve with an unknown id: want an error")
	}
	for _, want := range []string{"unknown-thing", "not a known cipher id", organizationArgKey} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %q, want it to contain %q", err, want)
		}
	}
}

func TestRESTFieldErrors(t *testing.T) {
	t.Parallel()
	f := newFakeBWServer(t, testCiphers())
	r := newTestRegistry(t)
	eng := activateBitwarden(t, r, restSchema(f.server), credItems())
	_, err := resolveCall(t, eng, "bitwarden(cipher-1/nonexistent)")
	if err == nil {
		t.Fatal("Resolve with an unknown field: want an error")
	}
	for _, want := range []string{"cipher-1", "nonexistent"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %q, want it to contain %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "s3cr3t-db") {
		t.Errorf("error = %q, must not carry the secret", err)
	}
}

func TestRESTTokenFailures(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		wantIn []string
		notIn  []string
	}{
		{
			name: "401 with an echoing body", status: 401,
			body:   `{"error":"invalid_client","leak":"` + testClientSecret + `"}`,
			wantIn: []string{"401", clientIDArgKey, clientSecretArgKey},
			notIn:  []string{testClientSecret},
		},
		{
			name: "403", status: 403,
			body:   `{"error":"forbidden"}`,
			wantIn: []string{"403"},
			notIn:  []string{testClientSecret},
		},
		{
			name: "500 with a body", status: 500,
			body:   `{"error":"boom","leak":"` + testClientSecret + `"}`,
			wantIn: []string{"500"},
			notIn:  []string{testClientSecret},
		},
		{
			name: "malformed JSON", status: 200,
			body:   "not json",
			wantIn: []string{"malformed JSON"},
			notIn:  []string{testClientSecret},
		},
		{
			name: "no access token", status: 200,
			body:   `{"token_type":"Bearer"}`,
			wantIn: []string{"no access token"},
			notIn:  []string{testClientSecret},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newFakeBWServer(t, testCiphers())
			f.mu.Lock()
			f.tokenStatus, f.tokenBody = tt.status, tt.body
			f.mu.Unlock()
			r := newTestRegistry(t)
			eng := activateBitwarden(t, r, restSchema(f.server), credItems())
			_, err := resolveCall(t, eng, "bitwarden(cipher-1/password)")
			if err == nil {
				t.Fatal("Resolve with a failing token endpoint: want an error")
			}
			for _, want := range tt.wantIn {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error = %q, want it to contain %q", err, want)
				}
			}
			for _, not := range tt.notIn {
				if strings.Contains(err.Error(), not) {
					t.Errorf("error = %q, must not carry %q", err, not)
				}
			}
		})
	}
}

func TestRESTCipherFailures(t *testing.T) {
	tests := []struct {
		name   string
		status int
		want   string
	}{
		{name: "404", status: 404, want: "404"},
		{name: "500", status: 500, want: "500"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newFakeBWServer(t, testCiphers())
			f.mu.Lock()
			f.cipherStatus = tt.status
			f.mu.Unlock()
			r := newTestRegistry(t)
			eng := activateBitwarden(t, r, restSchema(f.server), credItems())
			_, err := resolveCall(t, eng, "bitwarden(cipher-1/password)")
			if err == nil {
				t.Fatal("Resolve with a failing cipher endpoint: want an error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %q, want it to contain %q", err, tt.want)
			}
			if strings.Contains(err.Error(), testAccessToken) {
				t.Errorf("error = %q, must not carry the access token", err)
			}
			if strings.Contains(err.Error(), testClientSecret) {
				t.Errorf("error = %q, must not carry the client secret", err)
			}
		})
	}
}

// TestRESTErrorBodiesNeverQuoted: a server that echoes credential
// material in every error body (token + listing + cipher) — no error
// line may carry the client secret or the access token.
func TestRESTErrorBodiesNeverQuoted(t *testing.T) {
	t.Parallel()
	f := newFakeBWServer(t, testCiphers())
	f.mu.Lock()
	f.tokenStatus = 500
	f.tokenBody = `{"leak":"` + testClientSecret + `"}`
	f.listStatus = 500
	f.listBody = `{"leak":"` + testClientSecret + `","token":"` + testAccessToken + `"}`
	f.mu.Unlock()
	r := newTestRegistry(t)
	eng := activateBitwarden(t, r, restSchema(f.server), credItems())
	_, err := resolveCall(t, eng, "bitwarden(cipher-1/password)")
	if err == nil {
		t.Fatal("Resolve with failing endpoints: want an error")
	}
	if strings.Contains(err.Error(), testClientSecret) || strings.Contains(err.Error(), testAccessToken) {
		t.Errorf("error = %q, must not carry credential material", err)
	}
}

func TestRESTMalformedJSON(t *testing.T) {
	tests := []struct {
		name string
		knob func(f *fakeBWServer)
		want string
	}{
		{
			name: "listing", knob: func(f *fakeBWServer) { f.listBody = "not json" },
			want: "malformed JSON",
		},
		{
			name: "cipher", knob: func(f *fakeBWServer) { f.cipherBody = "not json" },
			want: "malformed JSON",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newFakeBWServer(t, testCiphers())
			tt.knob(f)
			r := newTestRegistry(t)
			eng := activateBitwarden(t, r, restSchema(f.server), credItems())
			_, err := resolveCall(t, eng, "bitwarden(cipher-1/password)")
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Resolve: got %v, want an error containing %q", err, tt.want)
			}
		})
	}
}

// TestRESTResponseSizeLimit: a response larger than maxResponseB is
// the size-limit error, never the malformed-JSON error (the silent
// LimitReader truncation used to surface as malformed JSON — blaming
// the wrong cause; adopted question (b), bug round 1). A body exactly
// at the limit is valid and resolves — the +1 read is what separates
// the two.
func TestRESTResponseSizeLimit(t *testing.T) {
	t.Parallel()
	const prefix = `{"access_token":"` + testAccessToken + `","pad":"`
	const suffix = `"}`
	bodyAtLimit := prefix + strings.Repeat("p", maxResponseB-len(prefix)-len(suffix)) + suffix
	bodyOverLimit := prefix + strings.Repeat("p", maxResponseB+1-len(prefix)-len(suffix)) + suffix
	if len(bodyAtLimit) != maxResponseB || len(bodyOverLimit) != maxResponseB+1 {
		t.Fatalf("fixture sizes = %d/%d, want %d/%d", len(bodyAtLimit), len(bodyOverLimit), maxResponseB, maxResponseB+1)
	}
	tests := []struct {
		name     string
		knob     func(f *fakeBWServer)
		body     string
		want     string
		resolves bool
	}{
		{
			name: "oversized token response",
			knob: func(f *fakeBWServer) { f.tokenBody = bodyOverLimit },
			want: "size limit",
		},
		{
			name:     "token response exactly at the limit",
			knob:     func(f *fakeBWServer) { f.tokenBody = bodyAtLimit },
			resolves: true,
		},
		{
			name: "oversized cipher response",
			knob: func(f *fakeBWServer) { f.cipherBody = bodyOverLimit },
			want: "size limit",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newFakeBWServer(t, testCiphers())
			tt.knob(f)
			r := newTestRegistry(t)
			eng := activateBitwarden(t, r, restSchema(f.server), credItems())
			got, err := resolveCall(t, eng, "bitwarden(cipher-1/password)")
			if tt.resolves {
				if err != nil || got != "s3cr3t-db" {
					t.Errorf("resolveCall = (%q, %v), want (s3cr3t-db, nil) — exactly at the limit is valid", got, err)
				}
				return
			}
			if err == nil {
				t.Fatalf("resolveCall = %q, want the size-limit error", got)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %q, want it to contain %q", err, tt.want)
			}
			if strings.Contains(err.Error(), "malformed") {
				t.Errorf("error = %q, want the size cause, not the malformed-JSON error", err)
			}
		})
	}
}

// TestRESTTimeout: a hung endpoint fails loudly at the bounded HTTP
// timeout. Sequential: it lowers the package-level httpTimeout. The
// fake holds the request until the client gives up (the request
// context cancels), so the server close never waits.
func TestRESTTimeout(t *testing.T) {
	f := newFakeBWServer(t, testCiphers())
	f.mu.Lock()
	f.hang = true
	f.mu.Unlock()
	old := httpTimeout
	httpTimeout = 100 * time.Millisecond
	t.Cleanup(func() { httpTimeout = old })
	// Registered after the server's cleanup so it runs first (LIFO):
	// the handler returns before srv.Close waits on it.
	t.Cleanup(func() { close(f.hangRelease) })
	r := newTestRegistry(t)
	eng := activateBitwarden(t, r, restSchema(f.server), credItems())
	_, err := resolveCall(t, eng, "bitwarden(cipher-1/password)")
	if err == nil {
		t.Fatal("Resolve against a hung server: want a timeout error")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error = %v, want it to wrap context.DeadlineExceeded", err)
	}
	if !strings.Contains(err.Error(), "machine-token exchange") {
		t.Errorf("error = %q, want it to name the operation", err)
	}
}

func TestRESTMissingCredentials(t *testing.T) {
	t.Parallel()
	f := newFakeBWServer(t, testCiphers())
	items := map[string]string{clientIDArgKey: "cid-marker-xyz", clientSecretArgKey: ""}
	r := newTestRegistry(t)
	eng := activateBitwarden(t, r, restSchema(f.server), items)
	_, err := resolveCall(t, eng, "bitwarden(cipher-1/password)")
	if err == nil {
		t.Fatal("Resolve with an empty client_secret: want an error")
	}
	if !strings.Contains(err.Error(), clientSecretArgKey) {
		t.Errorf("error = %q, want it to name the empty argument", err)
	}
	if strings.Contains(err.Error(), "cid-marker-xyz") {
		t.Errorf("error = %q, must not echo the other credential's value", err)
	}
	if token, _, _ := f.counts(); token != 0 {
		t.Errorf("token requests = %d, want 0 (the credential error precedes any request)", token)
	}
}

func TestRESTServerValidation(t *testing.T) {
	t.Parallel()
	r := newTestRegistry(t)
	schema := "# @plugin(bitwarden)\n" +
		"# @initBitwarden(client_id=$" + clientIDArgKey + ", client_secret=$" + clientSecretArgKey + ", server=notaurl)\n" +
		"\nKEY=v\n"
	eng := activateBitwarden(t, r, schema, credItems())
	_, err := resolveCall(t, eng, "bitwarden(cipher-1/password)")
	if err == nil || !strings.Contains(err.Error(), "http(s) base URL") {
		t.Errorf("Resolve with a bad server=: got %v, want the URL error", err)
	}
}

// TestRESTServerAcceptsHTTP: an http:// server= is accepted and
// resolves — the cleartext localhost/Vaultwarden pattern is
// legitimate (the docs disclose the cleartext surface; rejecting
// http:// would break local deployments and the httptest fakes).
// Bug round 1, bug 2: the acceptance is deliberate, not an oversight.
func TestRESTServerAcceptsHTTP(t *testing.T) {
	t.Parallel()
	f := newFakeBWServer(t, testCiphers()) // httptest serves http://127.0.0.1
	r := newTestRegistry(t)
	eng := activateBitwarden(t, r, restSchema(f.server), credItems())
	got, err := resolveCall(t, eng, "bitwarden(cipher-1/password)")
	if err != nil || got != "s3cr3t-db" {
		t.Errorf("resolveCall = (%q, %v), want (s3cr3t-db, nil) — http:// server= accepted", got, err)
	}
}

func TestRESTUnknownBackend(t *testing.T) {
	t.Parallel()
	r := newTestRegistry(t)
	schema := "# @plugin(bitwarden)\n" +
		"# @initBitwarden(client_id=$" + clientIDArgKey + ", client_secret=$" + clientSecretArgKey + ", backend=$BK)\n" +
		"\nKEY=v\n"
	items := credItems()
	items["BK"] = "vpn"
	eng := activateBitwarden(t, r, schema, items)
	_, err := resolveCall(t, eng, "bitwarden(cipher-1/password)")
	if err == nil {
		t.Fatal("Resolve with an unknown backend: want an error")
	}
	for _, want := range []string{backendREST, backendCLI, "vpn"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %q, want it to contain %q", err, want)
		}
	}
}

// TestRESTDefaultBackend: without backend= the REST backend is
// selected — proved by resolving against the fake server with an empty
// PATH (a CLI selection would fail on the missing bw).
func TestRESTDefaultBackend(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // hides any system bw
	f := newFakeBWServer(t, testCiphers())
	r := newTestRegistry(t)
	schema := "# @plugin(bitwarden)\n" +
		"# @initBitwarden(client_id=$" + clientIDArgKey + ", client_secret=$" + clientSecretArgKey + ", server=" + f.server + ", organization=org1)\n" +
		"\nKEY=v\n"
	eng := activateBitwarden(t, r, schema, credItems())
	got, err := resolveCall(t, eng, "bitwarden(cipher-1/password)")
	if err != nil || got != "s3cr3t-db" {
		t.Errorf("resolveCall = (%q, %v), want (s3cr3t-db, nil) — default backend rest", got, err)
	}
}

func TestRESTPerInstanceIsolation(t *testing.T) {
	t.Parallel()
	f := newFakeBWServer(t, testCiphers())
	r := newTestRegistry(t)
	schema := "# @plugin(bitwarden)\n" +
		"# @initBitwarden(id=dev, client_id=$" + clientIDArgKey + ", client_secret=$" + clientSecretArgKey + ", server=" + f.server + ", organization=org1)\n" +
		"# @initBitwarden(id=prod, client_id=$" + clientIDArgKey + ", client_secret=$" + clientSecretArgKey + ", server=" + f.server + ", organization=org2)\n" +
		"\nKEY=v\n"
	eng := activateBitwarden(t, r, schema, credItems())
	dev, err := resolveCall(t, eng, "bitwarden(cipher-1/password, id=dev)")
	if err != nil || dev != "s3cr3t-db" {
		t.Errorf("dev = (%q, %v), want (s3cr3t-db, nil)", dev, err)
	}
	prod, err := resolveCall(t, eng, "bitwarden(cipher-9/password, id=prod)")
	if err != nil || prod != "s3cr3t-other" {
		t.Errorf("prod = (%q, %v), want (s3cr3t-other, nil)", prod, err)
	}
	// Each instance fetches its own token (instance-scoped cache keys).
	if token, _, _ := f.counts(); token != 2 {
		t.Errorf("token requests = %d, want 2 (one per instance)", token)
	}
}

// --- the fake bw CLI fixture -----------------------------------------------------

// fakeBW is a fake bw CLI fixture: a shell script that records every
// invocation (argv — tab-separated) and serves list/get from fixture
// files under its root.
type fakeBW struct{ root string }

// fakeBWScript is the fixture script; @ROOT@ is replaced with the
// fixture root at generation time.
const fakeBWScript = `#!/bin/sh
# Fake bw CLI (test fixture): records every invocation and serves
# list/get from fixture files under @ROOT@.
root="@ROOT@"
{
	first=1
	for a in "$@"; do
		[ "$first" -eq 1 ] || printf '\t'
		printf '%s' "$a"
		first=0
	done
	printf '\n'
} >> "$root/record"
if [ -f "$root/stdin_probe" ]; then
	if read -r probe; then
		printf 'stdin was open\n' >&2
		exit 8
	fi
	printf 'stdin closed\n' >&2
	exit 7
fi
case "$1" in
list)
	if [ -f "$root/list_exit" ]; then
		[ -f "$root/list_msg" ] && cat "$root/list_msg" >&2
		exit "$(cat "$root/list_exit")"
	fi
	if [ -f "$root/list_body" ]; then
		cat "$root/list_body"
		exit 0
	fi
	printf '['
	first=1
	while IFS="$(printf '\t')" read -r item_id item_json; do
		[ "$first" -eq 1 ] || printf ','
		printf '%s' "$item_json"
		first=0
	done < "$root/items"
	printf ']\n'
	;;
get)
	if [ -f "$root/get_exit" ]; then
		[ -f "$root/get_msg" ] && cat "$root/get_msg" >&2
		exit "$(cat "$root/get_exit")"
	fi
	while IFS="$(printf '\t')" read -r item_id item_json; do
		if [ "$item_id" = "$3" ]; then
			printf '%s\n' "$item_json"
			exit 0
		fi
	done < "$root/items"
	printf 'bw: item %s not found\n' "$3" >&2
	exit 1
	;;
*)
	printf 'fake bw: unsupported subcommand: %s\n' "$1" >&2
	exit 64
	;;
esac
`

const (
	bwDBItemJSON    = `{"id":"cipher-1","name":"Database Prod","login":{"username":"dbuser","password":"s3cr3t-db"},"fields":[{"name":"port","value":"5432"}]}`
	bwCacheItemJSON = `{"id":"cipher-2","name":"Redis Cache","login":{"username":"cacheuser","password":"s3cr3t-cache"}}`
)

// newFakeBW writes the fixture and puts it on PATH. items maps item id
// to its one-line JSON; the knobs mirror the REST fake's.
func newFakeBW(t *testing.T, items map[string]string) *fakeBW {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake bw CLI is a POSIX shell script")
	}
	root := t.TempDir()
	var manifest strings.Builder
	for id, itemJSON := range items {
		fmt.Fprintf(&manifest, "%s\t%s\n", id, itemJSON)
	}
	if err := os.WriteFile(filepath.Join(root, "items"), []byte(manifest.String()), 0o644); err != nil {
		t.Fatalf("write items: %v", err)
	}
	script := strings.ReplaceAll(fakeBWScript, "@ROOT@", root)
	if err := os.WriteFile(filepath.Join(root, "bw"), []byte(script), 0o755); err != nil {
		t.Fatalf("write fake bw: %v", err)
	}
	t.Setenv("PATH", root+string(os.PathListSeparator)+os.Getenv("PATH"))
	// Prime the exec: a freshly written script can hit a transient
	// ETXTBSY under load (the runPassWithRetry precedent); the priming
	// call lands in the record file, which we truncate afterwards.
	for attempt := 1; ; attempt++ {
		_, primeErr := runBW("fake-prime")
		if primeErr == nil || !errors.Is(primeErr, syscall.ETXTBSY) {
			break
		}
		if attempt >= 20 {
			t.Fatalf("fake bw priming after %d attempts: %v", attempt, primeErr)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err := os.Truncate(filepath.Join(root, "record"), 0); err != nil {
		t.Fatalf("truncate record: %v", err)
	}
	return &fakeBW{root: root}
}

func (f *fakeBW) setKnob(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.root, name), []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

// invocations returns the recorded invocations (one line per call:
// argv — tab-separated), in order.
func (f *fakeBW) invocations(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(f.root, "record"))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		t.Fatalf("read record: %v", err)
	}
	s := strings.TrimRight(string(data), "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// runBWWithRetry calls runBW, retrying only a transient ETXTBSY: exec
// of a freshly written fake CLI hits "text file busy" under load (the
// migrate decryptWithRetry / pass runPassWithRetry precedent). Every
// other error passes through.
func runBWWithRetry(t *testing.T, args ...string) (string, error) {
	t.Helper()
	for attempt := 1; ; attempt++ {
		got, err := runBW(args...)
		if err == nil || !errors.Is(err, syscall.ETXTBSY) {
			return got, err
		}
		if attempt >= 20 {
			t.Fatalf("runBW after %d attempts: %v", attempt, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func cliSchema() string {
	return "# @plugin(bitwarden)\n# @initBitwarden(backend=cli)\n\nKEY=v\n"
}

func TestCLIResolution(t *testing.T) {
	bw := newFakeBW(t, map[string]string{
		"cipher-1": bwDBItemJSON,
		"cipher-2": bwCacheItemJSON,
	})
	r := newTestRegistry(t)
	eng := activateBitwarden(t, r, cliSchema(), nil)
	refs := map[string]string{
		"REF_U": "Database Prod/username",
		"REF_P": "Database Prod/port",
		"REF_R": "Redis Cache/password",
	}
	tests := []struct {
		call string
		want string
	}{
		{call: "bitwarden(cipher-1/password)", want: "s3cr3t-db"},
		{call: "bitwarden($REF_U)", want: "dbuser"},
		{call: "bitwarden($REF_P)", want: "5432"},
		{call: "bitwarden($REF_R)", want: "s3cr3t-cache"},
		{call: "bitwarden(cipher-2/password)", want: "s3cr3t-cache"},
	}
	for _, tt := range tests {
		got, err := resolveCallItems(t, eng, refs, tt.call)
		if err != nil || got != tt.want {
			t.Errorf("resolveCall(%q) = (%q, %v), want (%q, nil)", tt.call, got, err, tt.want)
		}
	}
	// Bounded bulk: one cached listing + one get per distinct item.
	want := []string{
		"list\titems",
		"get\titem\tcipher-1",
		"get\titem\tcipher-2",
	}
	if got := bw.invocations(t); !slices.Equal(got, want) {
		t.Errorf("invocations = %q, want %q", got, want)
	}
}

func TestCLIWithOrganization(t *testing.T) {
	bw := newFakeBW(t, map[string]string{"cipher-1": bwDBItemJSON})
	r := newTestRegistry(t)
	schema := "# @plugin(bitwarden)\n# @initBitwarden(backend=cli, organization=org7)\n\nKEY=v\n"
	eng := activateBitwarden(t, r, schema, nil)
	got, err := resolveCall(t, eng, "bitwarden(cipher-1/password)")
	if err != nil || got != "s3cr3t-db" {
		t.Fatalf("resolveCall = (%q, %v), want (s3cr3t-db, nil)", got, err)
	}
	inv := bw.invocations(t)
	if len(inv) == 0 || inv[0] != "list\titems\t--organizationid\torg7" {
		t.Errorf("invocations = %q, want the listing to carry --organizationid org7", inv)
	}
}

func TestCLIMissingCLI(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // hides any system bw
	_, err := runBWWithRetry(t, "list", "items")
	if err == nil {
		t.Fatal("runBW without bw on PATH: want an error")
	}
	for _, want := range []string{"bw", "not found on PATH"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %q, want it to contain %q", err, want)
		}
	}
}

func TestCLINonZeroExit(t *testing.T) {
	bw := newFakeBW(t, map[string]string{"cipher-1": bwDBItemJSON})
	bw.setKnob(t, "list_exit", "1")
	bw.setKnob(t, "list_msg", "Could not unlock vault. Please try again.")
	r := newTestRegistry(t)
	eng := activateBitwarden(t, r, cliSchema(), nil)
	_, err := resolveCall(t, eng, "bitwarden(cipher-1/password)")
	if err == nil {
		t.Fatal("Resolve with a failing bw listing: want an error")
	}
	for _, want := range []string{"bw list items", "exit 1", "Could not unlock vault", "cipher-1"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %q, want it to contain %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "s3cr3t-db") {
		t.Errorf("error = %q, must not carry the secret", err)
	}
}

func TestCLITimeout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX commands only")
	}
	root := t.TempDir()
	// The fake execs its sleep so the kill leaves no pipe-holding child.
	if err := os.WriteFile(filepath.Join(root, "bw"), []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatalf("write fake bw: %v", err)
	}
	t.Setenv("PATH", root+string(os.PathListSeparator)+os.Getenv("PATH"))
	old := bwExecTimeout
	bwExecTimeout = 50 * time.Millisecond
	t.Cleanup(func() { bwExecTimeout = old })
	_, err := runBWWithRetry(t, "list", "items")
	if err == nil {
		t.Fatal("runBW with a stalled CLI: want a timeout error")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error = %v, want it to wrap context.DeadlineExceeded", err)
	}
	if !strings.Contains(err.Error(), "bw list items") || !strings.Contains(err.Error(), "timed out") {
		t.Errorf("error = %q, want it to name the operation and the timeout", err)
	}
}

func TestCLIStdinClosed(t *testing.T) {
	bw := newFakeBW(t, map[string]string{"cipher-1": bwDBItemJSON})
	bw.setKnob(t, "stdin_probe", "1")
	r := newTestRegistry(t)
	eng := activateBitwarden(t, r, cliSchema(), nil)
	_, err := resolveCall(t, eng, "bitwarden(cipher-1/password)")
	if err == nil {
		t.Fatal("Resolve with the stdin probe: want an error")
	}
	if !strings.Contains(err.Error(), "stdin closed") {
		t.Errorf("error = %q, want the probe's stdin-closed diagnostic (bw never prompts)", err)
	}
}

func TestCLIMalformedJSON(t *testing.T) {
	bw := newFakeBW(t, map[string]string{"cipher-1": bwDBItemJSON})
	bw.setKnob(t, "list_body", "not json")
	r := newTestRegistry(t)
	eng := activateBitwarden(t, r, cliSchema(), nil)
	_, err := resolveCall(t, eng, "bitwarden(cipher-1/password)")
	if err == nil || !strings.Contains(err.Error(), "malformed JSON") {
		t.Errorf("Resolve: got %v, want the malformed-listing error", err)
	}
}

func TestCLINoMatch(t *testing.T) {
	newFakeBW(t, map[string]string{"cipher-1": bwDBItemJSON})
	r := newTestRegistry(t)
	eng := activateBitwarden(t, r, cliSchema(), nil)
	_, err := resolveCall(t, eng, "bitwarden(nope/password)")
	if err == nil {
		t.Fatal("Resolve with an unknown reference: want an error")
	}
	for _, want := range []string{"nope", "no cipher", "the bw listing"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %q, want it to contain %q", err, want)
		}
	}
}
