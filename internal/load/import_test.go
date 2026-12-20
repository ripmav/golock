package load

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/envspec"
)

// countOccurrences counts v in list.
func countOccurrences(list []string, v string) int {
	var n int
	for _, e := range list {
		if e == v {
			n++
		}
	}
	return n
}

func TestLoadFileImportBasics(t *testing.T) {
	dir := t.TempDir()
	incPath := writeFile(t, dir, "inc.env", "SHARED=inc\nINC_ONLY=i\n")
	mainPath := writeFile(t, dir, "main.env",
		"# @import(\"./inc.env\")\n\nSHARED=main\nMAIN_ONLY=m\n")

	cfg, err := Load(mainPath, LoadOptions{})
	if err != nil {
		t.Fatalf("Load error = %v", err)
	}

	// Imported keys are present, flagged Imported, with their own source.
	item := cfg.Get("INC_ONLY")
	if item == nil {
		t.Fatal("Get(INC_ONLY) = nil, want imported item")
	}
	if item.RawValue != "i" || item.Source != incPath || !item.Imported {
		t.Errorf("INC_ONLY = %+v, want raw %q source %q imported", item, "i", incPath)
	}

	// The importing file wins over the imported file (Precedence §5.3).
	item = cfg.Get("SHARED")
	if item == nil || item.RawValue != "main" || item.Source != mainPath || item.Imported {
		t.Errorf("SHARED = %+v, want own value %q from %q", item, "main", mainPath)
	}
	if cfg.Get("MAIN_ONLY") == nil {
		t.Error("Get(MAIN_ONLY) = nil, want own item")
	}

	// Merge order: base file first, imported file appended (once).
	wantFiles := []string{mainPath, incPath}
	if len(cfg.Files) != len(wantFiles) {
		t.Fatalf("cfg.Files = %v, want %v", cfg.Files, wantFiles)
	}
	for i := range wantFiles {
		if cfg.Files[i] != wantFiles[i] {
			t.Errorf("cfg.Files[%d] = %q, want %q", i, cfg.Files[i], wantFiles[i])
		}
	}
	if len(cfg.Warnings) != 0 {
		t.Errorf("cfg.Warnings = %v, want none", cfg.Warnings)
	}
}

func TestLoadImportDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir, "sub/.env.schema", "SUBSCHEMA=s\nSHARED=subschema\n")
	writeFile(t, dir, "sub/.env", "SUBENV=e\nSHARED=sub\n")
	writeFile(t, dir, "sub/.env.local", "SUBLOCAL=l\nSHARED=sublocal\n")
	// Trailing `/` marks the directory import.
	mainPath := writeFile(t, dir, ".env",
		"# @import(\"./sub/\")\n\nMAIN=m\n")

	cfg, err := Load(mainPath, LoadOptions{})
	if err != nil {
		t.Fatalf("Load error = %v", err)
	}
	for key, want := range map[string]string{
		"SUBSCHEMA": "s",
		"SUBENV":    "e",
		"SUBLOCAL":  "l",
		"MAIN":      "m",
		// Base file order within the imported directory: later wins.
		"SHARED": "sublocal",
	} {
		item := cfg.Get(key)
		if item == nil {
			t.Errorf("Get(%q) = nil, want %q", key, want)
			continue
		}
		if item.RawValue != want {
			t.Errorf("Get(%q).RawValue = %q, want %q", key, item.RawValue, want)
		}
		if !item.Imported && key != "MAIN" {
			t.Errorf("Get(%q).Imported = false, want true", key)
		}
	}

	// All three sub files recorded, in base order, each once.
	subFiles := []string{
		filepath.Join(dir, "sub", ".env.schema"),
		filepath.Join(dir, "sub", ".env"),
		filepath.Join(dir, "sub", ".env.local"),
	}
	for _, f := range subFiles {
		if n := countOccurrences(cfg.Files, f); n != 1 {
			t.Errorf("cfg.Files contains %q %d times, want 1 (files=%v)", f, n, cfg.Files)
		}
	}
}

func TestLoadImportDirWithoutTrailingSlash(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir, "sub/.env", "SUB=s\n")
	mainPath := writeFile(t, dir, ".env", "# @import(\"./sub\")\n\nMAIN=m\n")

	cfg, err := Load(mainPath, LoadOptions{})
	if err != nil {
		t.Fatalf("Load error = %v", err)
	}
	if cfg.Get("SUB") == nil || cfg.Get("MAIN") == nil {
		t.Errorf("dir import without trailing '/' not loaded: SUB=%v MAIN=%v",
			cfg.Get("SUB"), cfg.Get("MAIN"))
	}
}

func TestLoadImportHomeExpansion(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	writeFile(t, home, "conf.env", "FROM_HOME=h\n")
	dir := t.TempDir()
	mainPath := writeFile(t, dir, ".env", "# @import(\"~/conf.env\")\n\nMAIN=m\n")

	cfg, err := Load(mainPath, LoadOptions{})
	if err != nil {
		t.Fatalf("Load error = %v", err)
	}
	item := cfg.Get("FROM_HOME")
	if item == nil || item.RawValue != "h" {
		t.Fatalf("Get(FROM_HOME) = %+v, want imported item", item)
	}
	if want := filepath.Join(home, "conf.env"); item.Source != want {
		t.Errorf("Source = %q, want %q", item.Source, want)
	}
}

func TestLoadImportRelativePath(t *testing.T) {
	dir := t.TempDir()
	sharedPath := writeFile(t, dir, "shared.env", "SHARED=s\n")
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	mainPath := writeFile(t, sub, "main.env", "# @import(\"../shared.env\")\n\nMAIN=m\n")

	cfg, err := Load(mainPath, LoadOptions{})
	if err != nil {
		t.Fatalf("Load error = %v", err)
	}
	item := cfg.Get("SHARED")
	if item == nil || item.Source != sharedPath {
		t.Errorf("SHARED = %+v, want item from %q", item, sharedPath)
	}
}

func TestLoadImportAllowMissing(t *testing.T) {
	tests := []struct {
		name        string
		decorator   string
		wantErr     string
		wantWarning string
	}{
		{
			name:        "allowMissing skips with warning",
			decorator:   `# @import("./gone.env", allowMissing)`,
			wantWarning: "allowMissing",
		},
		{
			name:        "allowMissing=true skips with warning",
			decorator:   `# @import("./gone.env", allowMissing=true)`,
			wantWarning: "allowMissing",
		},
		{
			name:      "default is an error",
			decorator: `# @import("./gone.env")`,
			wantErr:   "path does not exist",
		},
		{
			name:      "allowMissing=false is an error",
			decorator: `# @import("./gone.env", allowMissing=false)`,
			wantErr:   "path does not exist",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			mainPath := writeFile(t, dir, ".env", tt.decorator+"\n\nMAIN=m\n")
			cfg, err := Load(mainPath, LoadOptions{})
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Load error = %v, want containing %q", err, tt.wantErr)
				}
				if !strings.Contains(err.Error(), "gone.env") {
					t.Errorf("error %v does not name the missing path", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load error = %v, want none", err)
			}
			if cfg.Get("MAIN") == nil {
				t.Error("Get(MAIN) = nil, want own item")
			}
			if len(cfg.Warnings) != 1 || !strings.Contains(cfg.Warnings[0], tt.wantWarning) {
				t.Errorf("cfg.Warnings = %v, want one warning containing %q", cfg.Warnings, tt.wantWarning)
			}
		})
	}
}

func TestLoadImportPickOmit(t *testing.T) {
	tests := []struct {
		name      string
		decorator string
		want      []string // keys that must be present
		absent    []string // keys that must be absent
	}{
		{
			name:      "pick bare comma list",
			decorator: `# @import("./inc.env", pick=KEEP1,KEEP2)`,
			want:      []string{"KEEP1", "KEEP2"},
			absent:    []string{"DROP1"},
		},
		{
			name:      "pick quoted comma list",
			decorator: `# @import("./inc.env", pick="KEEP1,KEEP2")`,
			want:      []string{"KEEP1", "KEEP2"},
			absent:    []string{"DROP1"},
		},
		{
			name:      "omit drops keys",
			decorator: `# @import("./inc.env", omit=DROP1)`,
			want:      []string{"KEEP1", "KEEP2"},
			absent:    []string{"DROP1"},
		},
		{
			name:      "omit plus allowMissing together",
			decorator: `# @import("./inc.env", allowMissing, omit=DROP1)`,
			want:      []string{"KEEP1", "KEEP2"},
			absent:    []string{"DROP1"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, dir, "inc.env", "KEEP1=1\nKEEP2=2\nDROP1=x\n")
			mainPath := writeFile(t, dir, ".env", tt.decorator+"\n\nMAIN=m\n")
			cfg, err := Load(mainPath, LoadOptions{})
			if err != nil {
				t.Fatalf("Load error = %v", err)
			}
			for _, key := range tt.want {
				item := cfg.Get(key)
				if item == nil {
					t.Errorf("Get(%q) = nil, want present", key)
					continue
				}
				if !item.Imported {
					t.Errorf("Get(%q).Imported = false, want true", key)
				}
			}
			for _, key := range tt.absent {
				if cfg.Get(key) != nil {
					t.Errorf("Get(%q) != nil, want filtered out", key)
				}
			}
			if cfg.Get("MAIN") == nil {
				t.Error("Get(MAIN) = nil, want own item unaffected by filter")
			}
		})
	}
}

func TestLoadImportPickOmitIntersection(t *testing.T) {
	dir := t.TempDir()
	// d.env: DK1, DK2. b.env imports d.env with pick=DK1 (chain edge).
	writeFile(t, dir, "d.env", "DK1=1\nDK2=2\n")
	writeFile(t, dir, "b.env", "# @import(\"./d.env\", pick=DK1)\n\nBK=3\n")
	mainPath := writeFile(t, dir, ".env", "# @import(\"./b.env\")\n\nMAIN=m\n")

	cfg, err := Load(mainPath, LoadOptions{})
	if err != nil {
		t.Fatalf("Load error = %v", err)
	}
	if cfg.Get("BK") == nil {
		t.Error("Get(BK) = nil, want item")
	}
	if cfg.Get("DK1") == nil {
		t.Error("Get(DK1) = nil, want item (passes both filters)")
	}
	if cfg.Get("DK2") != nil {
		t.Error("Get(DK2) != nil, want filtered out by the chain's pick")
	}

	// A pick on the outer edge intersects with the inner pick: DK1
	// survives the inner pick but not the outer pick=BK.
	dir2 := t.TempDir()
	writeFile(t, dir2, "d.env", "DK1=1\nDK2=2\n")
	writeFile(t, dir2, "b.env", "# @import(\"./d.env\")\n\nBK=3\n")
	main2 := writeFile(t, dir2, ".env", "# @import(\"./b.env\", pick=BK)\n\nMAIN=m\n")
	cfg2, err := Load(main2, LoadOptions{})
	if err != nil {
		t.Fatalf("Load error = %v", err)
	}
	if cfg2.Get("BK") == nil {
		t.Error("outer pick=BK: BK missing, want present")
	}
	if cfg2.Get("DK1") != nil || cfg2.Get("DK2") != nil {
		t.Errorf("outer pick=BK must cut DK1 (inner pick) and DK2: DK1=%v DK2=%v",
			cfg2.Get("DK1"), cfg2.Get("DK2"))
	}

	// Omit unions along the chain.
	dir3 := t.TempDir()
	writeFile(t, dir3, "d.env", "DK1=1\nDK2=2\n")
	writeFile(t, dir3, "b.env", "# @import(\"./d.env\", omit=DK1)\n\nBK=3\n")
	main3 := writeFile(t, dir3, ".env", "# @import(\"./b.env\", omit=BK)\n\nMAIN=m\n")
	cfg3, err := Load(main3, LoadOptions{})
	if err != nil {
		t.Fatalf("Load error = %v", err)
	}
	if cfg3.Get("DK2") == nil {
		t.Error("Get(DK2) = nil, want present")
	}
	if cfg3.Get("DK1") != nil || cfg3.Get("BK") != nil {
		t.Error("DK1/BK must be omitted by the union of chain omits")
	}

	// Disjoint picks along a chain: the outer edge imports b.env with
	// pick=BK, the inner edge imports d.env with pick=DK1. The
	// intersection {BK} ∩ {DK1} = ∅, so NO key of d.env may leak in
	// (empty intersection ≠ "no pick" = "all keys").
	dir4 := t.TempDir()
	writeFile(t, dir4, "d.env", "DK1=1\nDK2=2\n")
	writeFile(t, dir4, "b.env", "# @import(\"./d.env\", pick=DK1)\n\nBK=3\n")
	main4 := writeFile(t, dir4, ".env", "# @import(\"./b.env\", pick=BK)\n\nMAIN=m\n")
	cfg4, err := Load(main4, LoadOptions{})
	if err != nil {
		t.Fatalf("Load error = %v", err)
	}
	if cfg4.Get("BK") == nil {
		t.Error("outer pick=BK: BK missing, want present")
	}
	if cfg4.Get("DK1") != nil || cfg4.Get("DK2") != nil {
		t.Errorf("empty pick intersection must drop all d.env keys: DK1=%v DK2=%v",
			cfg4.Get("DK1"), cfg4.Get("DK2"))
	}
}

func TestLoadImportEnabled(t *testing.T) {
	tests := []struct {
		name      string
		decorator string // full decorator line (root header)
		extra     string // extra item lines behind MAIN (merged before imports)
		want      bool
	}{
		{name: "literal true", decorator: `# @import("./opt.env", enabled=true)`, want: true},
		{name: "literal false", decorator: `# @import("./opt.env", enabled=false)`, want: false},
		{name: "bare enabled means true", decorator: `# @import("./opt.env", enabled)`, want: true},
		{name: "key reference truthy", decorator: `# @import("./opt.env", enabled=$USE)`, extra: "USE=x\n", want: true},
		{name: "key reference false", decorator: `# @import("./opt.env", enabled=$USE)`, extra: "USE=false\n", want: false},
		{name: "key reference zero", decorator: `# @import("./opt.env", enabled=$USE)`, extra: "USE=0\n", want: false},
		{name: "key reference empty", decorator: `# @import("./opt.env", enabled=$USE)`, extra: "USE=\n", want: false},
		{name: "missing key means disabled", decorator: `# @import("./opt.env", enabled=$USE)`, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, dir, "opt.env", "OPT=1\n")
			mainPath := writeFile(t, dir, ".env", tt.decorator+"\n\nMAIN=m\n"+tt.extra)
			cfg, err := Load(mainPath, LoadOptions{})
			if err != nil {
				t.Fatalf("Load error = %v", err)
			}
			got := cfg.Get("OPT") != nil
			if got != tt.want {
				t.Errorf("OPT present = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestLoadImportPrecedenceLaterWins(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "a.env", "K=fromA\nA_ONLY=a\n")
	writeFile(t, dir, "b.env", "K=fromB\nB_ONLY=b\n")
	mainPath := writeFile(t, dir, ".env",
		"# @import(\"./a.env\")\n# @import(\"./b.env\")\n\nMAIN=m\n")

	cfg, err := Load(mainPath, LoadOptions{})
	if err != nil {
		t.Fatalf("Load error = %v", err)
	}
	item := cfg.Get("K")
	if item == nil || item.RawValue != "fromB" {
		t.Errorf("K = %+v, want later import (fromB) to win", item)
	}
	if cfg.Get("A_ONLY") == nil || cfg.Get("B_ONLY") == nil {
		t.Error("both imports must contribute their other keys")
	}
}

func TestLoadImportPrecedenceDirBaseFiles(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "inc.env", "K=imported\nINC=i\n")
	writeFile(t, dir, ".env.schema", "# @import(\"./inc.env\")\n\nSCHEMA=s\n")
	writeFile(t, dir, ".env", "K=own\n")

	cfg, err := Load(dir, LoadOptions{})
	if err != nil {
		t.Fatalf("Load error = %v", err)
	}
	item := cfg.Get("K")
	if item == nil || item.RawValue != "own" || item.Source != filepath.Join(dir, ".env") {
		t.Errorf("K = %+v, want own .env value to win over the imported one", item)
	}
	if cfg.Get("INC") == nil || cfg.Get("SCHEMA") == nil {
		t.Error("imported and own keys must both be present")
	}
}

func TestLoadImportCycle(t *testing.T) {
	tests := []struct {
		name    string
		files   map[string]string
		chainFr []string // substrings the cycle chain must contain, in order
	}{
		{
			name: "two-file cycle",
			files: map[string]string{
				"a.env": "# @import(\"./b.env\")\n\nA=a\n",
				"b.env": "# @import(\"./a.env\")\n\nB=b\n",
				".env":  "# @import(\"./a.env\")\n\nMAIN=m\n",
			},
			chainFr: []string{"a.env", "b.env", "a.env"},
		},
		{
			name: "self cycle",
			files: map[string]string{
				".env": "# @import(\"./.env\")\n\nMAIN=m\n",
			},
			chainFr: []string{".env", ".env"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, content := range tt.files {
				writeFile(t, dir, name, content)
			}
			_, err := Load(filepath.Join(dir, ".env"), LoadOptions{})
			if err == nil {
				t.Fatal("Load error = nil, want cycle error")
			}
			if !strings.Contains(err.Error(), "import cycle") {
				t.Fatalf("error %v does not report an import cycle", err)
			}
			// The chain is reported as absolute canonical paths.
			pos := -1
			for _, fr := range tt.chainFr {
				idx := strings.Index(err.Error()[pos+1:], fr)
				if idx < 0 {
					t.Fatalf("error %v does not contain chain element %q", err, fr)
				}
				pos += idx + 1
			}
		})
	}
}

func TestLoadImportDiamondDedup(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "d.env", "DK=1\n")
	writeFile(t, dir, "b.env", "# @import(\"./d.env\")\n\nBK=1\n")
	writeFile(t, dir, "c.env", "# @import(\"./d.env\")\n\nCK=1\n")
	mainPath := writeFile(t, dir, ".env",
		"# @import(\"./b.env\")\n# @import(\"./c.env\")\n\nMAIN=m\n")

	cfg, err := Load(mainPath, LoadOptions{})
	if err != nil {
		t.Fatalf("Load error = %v", err)
	}
	dPath := filepath.Join(dir, "d.env")
	if n := countOccurrences(cfg.Files, dPath); n != 1 {
		t.Errorf("cfg.Files contains d.env %d times, want 1 (dedup): %v", n, cfg.Files)
	}
	item := cfg.Get("DK")
	if item == nil || item.Source != dPath || !item.Imported {
		t.Errorf("DK = %+v, want single imported item from %q", item, dPath)
	}
	if cfg.Get("BK") == nil || cfg.Get("CK") == nil || cfg.Get("MAIN") == nil {
		t.Error("all contributing keys must be present")
	}
}

// TestLoadImportDiamondDifferentPicks is the bug-round-1 regression:
// a diamond with DIFFERING picks. A imports B(pick=X) + C(pick=Y); B
// and C both import D (unfiltered); D carries keys X and Y. Each edge
// must filter the UNFILTERED parse result of D, so X arrives via the B
// edge and Y via the C edge — the buggy dedup cache stored the first
// edge's filtered result and silently dropped Y.
func TestLoadImportDiamondDifferentPicks(t *testing.T) {
	dir := t.TempDir()
	dPath := writeFile(t, dir, "d.env", "X=1\nY=2\n")
	writeFile(t, dir, "b.env", "# @import(\"./d.env\")\n\nBK=b\n")
	writeFile(t, dir, "c.env", "# @import(\"./d.env\")\n\nCK=c\n")
	mainPath := writeFile(t, dir, ".env",
		"# @import(\"./b.env\", pick=X)\n# @import(\"./c.env\", pick=Y)\n\nMAIN=m\n")

	cfg, err := Load(mainPath, LoadOptions{})
	if err != nil {
		t.Fatalf("Load error = %v", err)
	}
	x := cfg.Get("X")
	if x == nil || x.RawValue != "1" || x.Source != dPath || !x.Imported {
		t.Errorf("X = %+v, want imported item 1 from %q (via the pick=X edge)", x, dPath)
	}
	y := cfg.Get("Y")
	if y == nil || y.RawValue != "2" || y.Source != dPath || !y.Imported {
		t.Errorf("Y = %+v, want imported item 2 from %q (via the pick=Y edge; "+
			"the dedup cache must not leak the first edge's filter)", y, dPath)
	}
	// Chain semantics hold: each edge's pick cuts its own subtree's
	// other keys (BK/CK do not survive their picks).
	if cfg.Get("BK") != nil || cfg.Get("CK") != nil {
		t.Errorf("BK/CK must be cut by their edges' picks: BK=%v CK=%v",
			cfg.Get("BK"), cfg.Get("CK"))
	}
	if cfg.Get("MAIN") == nil {
		t.Error("Get(MAIN) = nil, want own item")
	}
	// Dedup observability: d.env parsed once, recorded once.
	if n := countOccurrences(cfg.Files, dPath); n != 1 {
		t.Errorf("cfg.Files contains d.env %d times, want 1 (dedup): %v", n, cfg.Files)
	}
}

// TestLoadImportUnfilteredEdgeGetsFullTarget is the sharpening of the
// bug-round-1 finding: a filtered edge must not leak its filter to a
// later sibling edge. Here B(pick=X) resolves D first; the direct
// A→D edge WITHOUT filter must still see the FULL D (not D∩X) — filters
// can never "widen" across sibling edges, and an unfiltered edge gets
// everything.
func TestLoadImportUnfilteredEdgeGetsFullTarget(t *testing.T) {
	dir := t.TempDir()
	dPath := writeFile(t, dir, "d.env", "X=1\nY=2\n")
	writeFile(t, dir, "b.env", "# @import(\"./d.env\")\n\nBK=b\n")
	mainPath := writeFile(t, dir, ".env",
		"# @import(\"./b.env\", pick=X)\n# @import(\"./d.env\")\n\nMAIN=m\n")

	cfg, err := Load(mainPath, LoadOptions{})
	if err != nil {
		t.Fatalf("Load error = %v", err)
	}
	if cfg.Get("X") == nil {
		t.Error("Get(X) = nil, want present")
	}
	y := cfg.Get("Y")
	if y == nil || y.RawValue != "2" || y.Source != dPath || !y.Imported {
		t.Errorf("Y = %+v, want full D via the unfiltered direct edge "+
			"(the pick=X edge must not filter a sibling edge)", y)
	}
	if cfg.Get("BK") != nil {
		t.Error("BK must be cut by the pick=X edge")
	}
	if n := countOccurrences(cfg.Files, dPath); n != 1 {
		t.Errorf("cfg.Files contains d.env %d times, want 1 (dedup): %v", n, cfg.Files)
	}
}

func TestLoadImportRootDecoratorsExposed(t *testing.T) {
	dir := t.TempDir()
	// inc.env carries its own root decorator to check that imported
	// files' root decorators are recorded too (E2S3 reuse).
	writeFile(t, dir, "inc.env", "# @docs(x)\n\nINC=i\n")
	mainPath := writeFile(t, dir, ".env",
		"# header comment\n# @import(\"./inc.env\", allowMissing)\n\nMAIN=m\n")

	cfg, err := Load(mainPath, LoadOptions{})
	if err != nil {
		t.Fatalf("Load error = %v", err)
	}
	decs := cfg.RootDecorators[mainPath]
	if len(decs) != 1 {
		t.Fatalf("RootDecorators[%q] = %v, want one decorator", mainPath, decs)
	}
	d := decs[0]
	if d.Name != "import" || d.Kind != envspec.DecoratorCall {
		t.Errorf("decorator = %+v, want call-form @import", d)
	}
	// The imported file's root decorators are recorded too (E2S3 reuse).
	if _, ok := cfg.RootDecorators[filepath.Join(dir, "inc.env")]; !ok {
		t.Errorf("RootDecorators missing entry for imported file (keys: %v)",
			len(cfg.RootDecorators))
	}
}

func TestLoadImportItemLevelIgnored(t *testing.T) {
	dir := t.TempDir()
	incPath := writeFile(t, dir, "inc.env", "INCK=9\n")
	// The decorator sits above an item: an item decorator, not a root
	// decorator. @import is root-level only (Task-Log E2S2 step 0).
	mainPath := writeFile(t, dir, ".env", "KEY=1\n# @import(\"./inc.env\")\nKEY2=2\n")

	cfg, err := Load(mainPath, LoadOptions{})
	if err != nil {
		t.Fatalf("Load error = %v", err)
	}
	if cfg.Get("INCK") != nil {
		t.Errorf("INCK = %+v, want absent (item-level @import ignored)", cfg.Get("INCK"))
	}
	if _, ok := cfg.RootDecorators[incPath]; ok {
		t.Error("imported file must not be loaded for an item-level @import")
	}
}

func TestLoadImportParseErrors(t *testing.T) {
	tests := []struct {
		name      string
		decorator string
		wantErr   string
	}{
		{name: "missing path", decorator: `# @import()`, wantErr: "missing import path"},
		{name: "non-call form", decorator: `# @import=./inc.env`, wantErr: "call form"},
		{name: "unknown option", decorator: `# @import("./inc.env", bogus=1)`, wantErr: "unknown option"},
		{name: "pick and omit", decorator: `# @import("./inc.env", pick=A, omit=B)`, wantErr: "cannot be combined"},
		{name: "unexpected argument", decorator: `# @import("./inc.env", extra)`, wantErr: "unexpected argument"},
		{name: "unterminated quote", decorator: `# @import("./inc.env`, wantErr: "quote"},
		{name: "bad allowMissing value", decorator: `# @import("./inc.env", allowMissing=yes)`, wantErr: "invalid boolean"},
		{name: "bad enabled value", decorator: `# @import("./inc.env", enabled=)`, wantErr: "enabled"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, dir, "inc.env", "INC=i\n")
			mainPath := writeFile(t, dir, ".env", tt.decorator+"\n\nMAIN=m\n")
			_, err := Load(mainPath, LoadOptions{})
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("Load error = %v, want containing %q", err, tt.wantErr)
			}
			if !strings.Contains(err.Error(), ".env:") {
				t.Errorf("error %v does not carry file:line context", err)
			}
		})
	}
}

func TestLoadImportTrailingSlashOnFile(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "inc.env", "INC=i\n")
	mainPath := writeFile(t, dir, ".env", "# @import(\"./inc.env/\")\n\nMAIN=m\n")

	_, err := Load(mainPath, LoadOptions{})
	if err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("Load error = %v, want trailing-'/'-on-file error", err)
	}
}

func TestLoadImportAbsolutePath(t *testing.T) {
	dir := t.TempDir()
	absPath := writeFile(t, dir, "abs.env", "ABS=a\n")
	mainPath := writeFile(t, dir, ".env",
		fmt.Sprintf("# @import(%q)\n\nMAIN=m\n", absPath))

	cfg, err := Load(mainPath, LoadOptions{})
	if err != nil {
		t.Fatalf("Load error = %v", err)
	}
	item := cfg.Get("ABS")
	if item == nil || item.Source != absPath || !item.Imported {
		t.Errorf("ABS = %+v, want imported item from %q", item, absPath)
	}
}

func TestLoadImportNestedChain(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "c.env", "C=c\n")
	writeFile(t, dir, "b.env", "# @import(\"./c.env\")\n\nB=b\n")
	mainPath := writeFile(t, dir, ".env", "# @import(\"./b.env\")\n\nMAIN=m\n")

	cfg, err := Load(mainPath, LoadOptions{})
	if err != nil {
		t.Fatalf("Load error = %v", err)
	}
	for _, key := range []string{"MAIN", "B", "C"} {
		if cfg.Get(key) == nil {
			t.Errorf("Get(%q) = nil, want present via import chain", key)
		}
	}
	if n := countOccurrences(cfg.Files, filepath.Join(dir, "c.env")); n != 1 {
		t.Errorf("c.env recorded %d times, want 1: %v", n, cfg.Files)
	}
}

func TestParseImportDecoratorForms(t *testing.T) {
	tests := []struct {
		raw         string
		wantPath    string
		wantAllow   bool
		wantPick    []string
		wantOmit    []string
		wantEnabled enabledSpec
		wantErr     string
	}{
		{raw: `"./a.env"`, wantPath: "./a.env"},
		{raw: `./a.env`, wantPath: "./a.env"},
		{raw: `'./a.env'`, wantPath: "./a.env"},
		{raw: `"./a.env", allowMissing`, wantPath: "./a.env", wantAllow: true},
		{raw: `"./a.env", allowMissing=false`, wantPath: "./a.env"},
		{raw: `"./a.env", pick=K1,K2`, wantPath: "./a.env", wantPick: []string{"K1", "K2"}},
		{raw: `"./a.env", omit=K1`, wantPath: "./a.env", wantOmit: []string{"K1"}},
		{raw: `"./a.env", enabled`, wantPath: "./a.env", wantEnabled: enabledSpec{set: true, literal: true}},
		{raw: `"./a.env", enabled=false`, wantPath: "./a.env", wantEnabled: enabledSpec{set: true, literal: false}},
		{raw: `"./a.env", enabled=$FLAG`, wantPath: "./a.env", wantEnabled: enabledSpec{set: true, key: "FLAG"}},
		{raw: `"./a.env",`, wantPath: "./a.env"}, // trailing comma tolerated
		{raw: `"./a.env", pick=K1, K2, allowMissing`, wantPath: "./a.env",
			wantAllow: true, wantPick: []string{"K1", "K2"}},
		{raw: ``, wantErr: "missing import path"},
		{raw: `"./a.env", "./b.env"`, wantErr: "unexpected argument"},
	}
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			d := &envspec.Decorator{Name: "import", Kind: envspec.DecoratorCall, Raw: tt.raw}
			opts, err := parseImportDecorator(d)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("error = %v, want none", err)
			}
			if opts.path != tt.wantPath {
				t.Errorf("path = %q, want %q", opts.path, tt.wantPath)
			}
			if opts.allowMissing != tt.wantAllow {
				t.Errorf("allowMissing = %v, want %v", opts.allowMissing, tt.wantAllow)
			}
			if strings.Join(opts.pick, ",") != strings.Join(tt.wantPick, ",") {
				t.Errorf("pick = %v, want %v", opts.pick, tt.wantPick)
			}
			if strings.Join(opts.omit, ",") != strings.Join(tt.wantOmit, ",") {
				t.Errorf("omit = %v, want %v", opts.omit, tt.wantOmit)
			}
			if opts.enabled != tt.wantEnabled {
				t.Errorf("enabled = %+v, want %+v", opts.enabled, tt.wantEnabled)
			}
		})
	}
}
