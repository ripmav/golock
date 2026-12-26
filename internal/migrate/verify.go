package migrate

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/ripmav/golock/internal/encryption"
	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/resolve"
)

// verify mirrors the `golock load` pipeline on the (converted) project
// content — criterion 3. Every file is parsed with the golock grammar
// (a converted file that does not parse is a hard error: the writer or
// a conversion gap failed loudly), the items merge in load-precedence
// order and the resolve engine runs with the same resolver wiring as
// the CLI (golock() decryption through the key store, the cache()
// resolver, GOLOCK_* builtins).
//
// Recorded criterion-3 interpretation (WP E13S1): verification passes
// when the resolve succeeds OR its only errors concern items that
// inherently need user input after migration — re-entry marks and
// golock(prompt) placeholders, each reported prominently by the convert
// pass. Those errors are tolerated item by item (the item's value is
// neutralized to empty for the retry); every other error is hard and
// leaves the originals untouched. The verification prompter never
// prompts, so no placeholder write-back can ever touch a file.
func verify(dir string, contents map[string][]byte, order []string, store *encryption.Store, skipCache bool, tolerated map[string]string) error {
	cfg := &load.Config{}
	for _, name := range order {
		data, ok := contents[name]
		if !ok {
			continue
		}
		file, err := envspec.Parse(string(data))
		if err != nil {
			if pe, ok := errors.AsType[*envspec.ParseError](err); ok {
				return &SyntaxError{
					File:    name,
					Line:    pe.Line,
					Column:  pe.Column,
					Message: fmt.Sprintf("converted content does not parse: %s", pe.Message),
				}
			}
			return fmt.Errorf("migrate: %s: %w", name, err)
		}
		for _, it := range items(file) {
			cfg.Set(&load.Item{
				Key:        it.Key,
				RawValue:   it.Value,
				Decorators: it.Decorators,
				Source:     filepath.Join(dir, name),
			})
		}
	}
	engine := resolve.NewEngine(
		resolve.WithLock(resolve.LockOptions{Store: store, Prompt: noPrompt}),
		resolve.WithCache(resolve.CacheOptions{SkipCache: skipCache}),
	)
	for attempts := 0; ; attempts++ {
		_, err := engine.Resolve(cfg)
		if err == nil {
			return nil
		}
		key := firstResolveItemKey(err)
		if key != "" {
			if _, ok := tolerated[key]; ok {
				if attempts >= len(tolerated) {
					return fmt.Errorf("migrate: verification: %w", err)
				}
				// Neutralize the tolerated item: an empty literal always
				// resolves, so references to it stay satisfiable.
				cfg.Items[key].RawValue = ""
				continue
			}
		}
		return fmt.Errorf("migrate: verification: %w", err)
	}
}

// errNoPrompt marks the verification prompter's refusal: migration
// never interacts; a placeholder item is reported instead (it prompts
// on the first real golock load).
var errNoPrompt = errors.New("migration verification does not prompt (enter the value on the first 'golock load')")

// noPrompt is the verification prompter: every placeholder resolution
// fails fast, so no write-back is ever scheduled during verification.
func noPrompt(string) (string, error) { return "", errNoPrompt }

// firstResolveItemKey extracts the item key of the outermost
// `resolve: item "KEY": …` wrapper of a resolve error ("" when the
// error carries no item wrapper, e.g. a resolution cycle).
func firstResolveItemKey(err error) string {
	const marker = `item "`
	s := err.Error()
	_, after, ok := strings.Cut(s, marker)
	if !ok {
		return ""
	}
	rest := after
	before0, _, ok0 := strings.Cut(rest, `"`)
	if !ok0 {
		return ""
	}
	return before0
}
