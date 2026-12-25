// Package load implements the env-spec load pipeline (WP E2S1):
// data-source resolution, file discovery/classification, base auto-load
// order and the precedence merge into a merged Config.
//
// E2S1 covers the base files: `.env.schema` → `.env` → `.env.local`
// with precedence `.env.schema` < `.env` < `.env.local` (§5.3
// inspiration). currentEnv files (E2S3) remain a marked extension
// point; imports (WP E2S2) are implemented in import.go. Values stay
// unresolved (E2S4). The parser is reused unmodified from
// internal/envspec (import direction: load → envspec).
package load

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/ripmav/golock/internal/envspec"
)

// baseFileOrder is the base auto-load order for a directory data source
// (WP E2S1 scope item 3, §5.2 inspiration): lowest precedence first.
// Missing files are skipped.
var baseFileOrder = []string{".env.schema", ".env", ".env.local"}

// LoadOptions carries load-time options.
type LoadOptions struct {
	// Env is the `--env` fallback (WP E2S3 scope item 5): the current
	// environment used for `.env.<env>` + `.env.<env>.local` loading
	// when no `@currentEnv=$FLAG` decorator resolves; a `@currentEnv`
	// decorator OVERRIDES Env (§5.4).
	Env string
}

// Load resolves path to a data source and loads it into a merged Config
// (WP E2S1 scope items 1–5).
//
//   - File data source: the single file is parsed and merged; explicit
//     files load regardless of their classification. Its @import
//     decorators resolve against its own directory (WP E2S2).
//   - Directory data source: the base files are auto-loaded in
//     baseFileOrder, skipping missing ones, then merged with increasing
//     precedence.
//
// Parse errors of any loaded file are wrapped and returned (the error
// model is E2S6); items keep their raw values (resolution is E2S4).
func Load(path string, opts LoadOptions) (*Config, error) {
	src, err := NewSource(path)
	if err != nil {
		return nil, err
	}

	cfg := &Config{}
	switch src.Kind {
	case KindFile:
		if err := loadFile(cfg, src.Path); err != nil {
			return nil, err
		}
		// Imports of an explicit file are processed too (WP E2S2): they
		// resolve against the file's own directory.
		if err := processImports(cfg); err != nil {
			return nil, err
		}
	case KindDir:
		// NOTE (E2S1): dir loading deliberately uses baseFileOrder BY
		// NAME, not Source.Files(). The base order is a name-based
		// precedence order (.env.schema → .env → .env.local — .env.local
		// is ClassOverrides, but it is a base load file), not a class
		// filter; Files() is discovery/observability (classification of
		// ALL candidate files, incl. example/defaults/env-specific), and
		// E2S2/E2S3 will wire it into the load path (currentEnv files,
		// imports) without changing base semantics here.
		for _, name := range baseFileOrder {
			p := filepath.Join(src.Path, name)
			if !fileExists(p) {
				continue
			}
			if err := loadFile(cfg, p); err != nil {
				return nil, err
			}
		}
		// HOOK (E2S3 — currentEnv, WP E2S3; §5.2 steps 2–3): the current
		// env is early-resolved from `@currentEnv=$FLAG` (fallback: --env)
		// and the env files merged here, BEFORE imports (currentenv.go).
		cur := newCurrentEnvResolver(src.Path, cfg, opts)
		if err := cur.applyCurrentEnvStep(); err != nil {
			return nil, err
		}
		// HOOK (E2S2 — imports, WP E2S2): after the env files, all
		// collected imports are processed oldest file first; the
		// importing file keeps higher precedence (import.go).
		if err := processImports(cfg); err != nil {
			return nil, err
		}
		// HOOK (E2S3 — currentEnv, WP E2S3; §5.2 step 5): after imports
		// the flag is re-checked; the env files load again only when the
		// env changed.
		if err := cur.recheckAfterImports(); err != nil {
			return nil, err
		}
	}
	// WP E12S3 scope 4: reserved-namespace warning for _GOLOCK_* items
	// (§4.9) — after every merge path so imported and env-file items
	// are covered too.
	warnReservedNamespace(cfg)
	return cfg, nil
}

// processImports resolves the @import root decorators of all loaded
// files (WP E2S2; implementation in import.go).
func processImports(cfg *Config) error {
	return resolveAllImports(cfg)
}

// loadFile parses one file via envspec.Parse and merges its items into
// cfg (later files win per key; within a file later items win).
func loadFile(cfg *Config, path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("load: %s: %w", path, err)
	}
	file, err := envspec.Parse(string(data))
	if err != nil {
		return fmt.Errorf("load: %s: %w", path, err)
	}
	for _, node := range file.Nodes {
		ci, isItem := node.(*envspec.ConfigItem)
		if !isItem {
			continue
		}
		cfg.Set(&Item{
			Key:        ci.Key,
			RawValue:   ci.Value,
			Decorators: ci.Decorators,
			Source:     path,
		})
	}
	cfg.recordRootDecorators(path, file.RootDecorators)
	cfg.recordFile(path)
	return nil
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}
