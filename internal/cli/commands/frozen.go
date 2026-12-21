package commands

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/alecthomas/kong"
	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/errs"
	"github.com/ripmav/golock/internal/freeze"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/resolve"
	"github.com/ripmav/golock/internal/sensitivity"
)

// The frozen loading wiring of load/run (WP E6S3, §7.1): when frozen
// mode is active, load/run read the E6S2 frozen env artifact instead
// of loading and resolving a data source at runtime — no schema/.env
// reading, no resolver credentials, no prompts. A requested frozen
// file that is missing, wrongly encrypted or corrupt is a hard error;
// there is deliberately NO fallback to runtime resolution.

// Env vars controlling frozen loading (D9: golock-flavored names;
// clean-room, ADR 0002 — the varlock analogues are not recognized).
const (
	// UseFrozenEnvVar activates frozen loading for load/run (see
	// resolveFrozen for the value semantics).
	UseFrozenEnvVar = "_GOLOCK_USE_FROZEN_ENV"
	// LoadFilterEnvVar is the deferred --filter env fallback (E3S5
	// follow-up, not implemented as a feature yet). E6S3 is its first
	// consumer in the strict direction only: set + frozen → error
	// (§7.1: the filter is a runtime-resolution concept).
	LoadFilterEnvVar = "_GOLOCK_FILTER"
)

// frozenFlag is the --frozen flag of load/run (WP E6S3): a flag with
// an optional path value (clap-style `--frozen [PATH]`). It implements
// kong.MapperValue, so kong picks it up automatically — the E3S1 cli
// skeleton needs no parser changes.
type frozenFlag struct {
	// Given reports whether --frozen was present on the command line.
	Given bool
	// Path is the explicit frozen file path; "" when the flag was
	// given bare (the caller substitutes freeze.DefaultFileName).
	Path string
}

// Decode implements kong.MapperValue. Accepted forms:
//
//	--frozen        bare flag (Path stays "")
//	--frozen=PATH   explicit path
//	--frozen PATH   explicit path (the following plain token is consumed)
//
// A following token is only consumed as PATH when it is a plain token
// (no leading "-"); flag tokens, "--" and EOL leave the value empty,
// so `load --frozen --format json` and `run --frozen -- cmd ...` parse
// as expected. The space form is greedy: `run --frozen cmd` would
// consume cmd as the frozen path — the help text points to --frozen=PATH
// for the ambiguous case.
func (f *frozenFlag) Decode(ctx *kong.DecodeContext) error {
	f.Given = true
	if tok := ctx.Scan.Peek(); tok.Type == kong.FlagValueToken {
		ctx.Scan.Pop()
		f.Path, _ = tok.Value.(string)
		return nil
	}
	if tok := ctx.Scan.Peek(); tok.Type == kong.UntypedToken || tok.Type == kong.PositionalArgumentToken {
		if s, ok := tok.Value.(string); ok && s != "" && !strings.HasPrefix(s, "-") {
			ctx.Scan.Pop()
			f.Path = s
		}
	}
	return nil
}

// frozenEnv carries the injectable environment for frozen loading
// (tests inject their own lookups; the production defaults are
// os.Getenv/os.LookupEnv, wired by NewLoadCommand/NewRunCommand).
type frozenEnv struct {
	// getenv reads environment variables (_GOLOCK_USE_FROZEN_ENV,
	// _GOLOCK_FILTER and the blobcrypto key _GOLOCK_ENV_KEY).
	getenv func(string) string
	// lookup reports process.env values for boot-key overrides
	// (set, even when empty — §7.1).
	lookup func(string) (string, bool)
}

// resolveFrozen decides whether frozen loading is active and which
// file to read (WP E6S3 activation forms):
//
//   - --frozen given → active. --frozen=PATH / --frozen PATH selects
//     the file; the bare flag uses freeze.DefaultFileName
//     (.golock-frozen-env). The flag wins over the env var.
//   - _GOLOCK_USE_FROZEN_ENV (read when the flag is absent):
//     unset/empty/0/false → never; 1/true → default path; any other
//     value → the value is the path (relative to the working
//     directory). The true/false/0 spellings are case-insensitive,
//     mirroring _GOLOCK_REDACT_STDOUT.
func resolveFrozen(flag frozenFlag, env frozenEnv) (path string, active bool) {
	if flag.Given {
		if flag.Path != "" {
			return flag.Path, true
		}
		return freeze.DefaultFileName, true
	}
	value := env.getenv(UseFrozenEnvVar)
	switch strings.ToLower(value) {
	case "", "0", "false":
		return "", false
	case "1", "true":
		return freeze.DefaultFileName, true
	default:
		return value, true
	}
}

// checkFrozenRejections rejects the runtime-resolution inputs when
// frozen loading is active (§7.1: no schema/.env reading, resolution
// flags rejected, _GOLOCK_FILTER + frozen → error). sourceFlag names
// the data-source input for the error message ("positional PATH" for
// load, "--path" for run); filters are the --filter expressions (run
// has no --filter flag and passes nil).
func checkFrozenRejections(sourceFlag, sourcePath string, filters []string, envFallback string, env frozenEnv) error {
	switch {
	case sourcePath != "":
		return fmt.Errorf("frozen loading does not accept a data source (%s %q given): the frozen file replaces runtime resolution", sourceFlag, sourcePath)
	case len(filters) > 0:
		return fmt.Errorf("frozen loading does not accept --filter (no runtime resolution); drop the filter or drop frozen mode")
	case envFallback != "":
		return fmt.Errorf("frozen loading does not accept --env %q: the current env was selected at freeze time", envFallback)
	}
	if filter := env.getenv(LoadFilterEnvVar); filter != "" {
		return fmt.Errorf("frozen loading does not accept %s (no runtime resolution); unset %s or drop frozen mode", LoadFilterEnvVar, LoadFilterEnvVar)
	}
	return nil
}

// loadFrozen reads the frozen artifact at path and applies it. The
// returned config is a synthetic load.Config built from the document
// (it feeds the E4S2 redaction/scrubbing routes — see frozenConfig);
// the result is the frozen runtime result with boot overrides applied
// (freeze.Apply). Any error is hard — the caller must not fall back
// to runtime resolution (§7.1).
func loadFrozen(path string, env frozenEnv) (*load.Config, resolve.Result, []string, error) {
	doc, warnings, err := freeze.Read(path, env.getenv)
	if err != nil {
		return nil, nil, warnings, err
	}
	cfg, res, err := applyFrozenDoc(doc, env)
	if err != nil {
		return nil, nil, warnings, err
	}
	return cfg, res, warnings, nil
}

// applyFrozenDoc applies an already-read frozen document through the
// frozen runtime routes (WP E6S3; shared with the E6S4 __GOLOCK_ENV
// blob transport): freeze.Apply (boot overrides + validation) plus the
// synthetic redaction config. Boot validation errors are scrubbed
// (§6.2) — Apply computes every value even when it fails, so the
// result doubles as complete scrubbing material.
func applyFrozenDoc(doc *freeze.Document, env frozenEnv) (*load.Config, resolve.Result, error) {
	res, applyErr := freeze.Apply(doc, env.lookup)
	cfg := frozenConfig(doc)
	if applyErr != nil {
		return nil, nil, scrubbedError(cfg, res, applyErr)
	}
	return cfg, res, nil
}

// frozenConfig builds the synthetic load.Config that feeds the E4S2
// output/error routes (redactSecrets, scrubbedError, the stream
// replacements of run) from a frozen document. There is no runtime
// load: the recorded values are raw and resolved value at once, and
// the recorded isSensitive flags are pinned as explicit decorators
// (@sensitive / @public) so the sensitivity model reproduces the
// freeze-time determination (E4S1) without re-reading sources. The
// root-decorator settings stay empty: the freeze records the
// per-item outcome, not the root rules.
func frozenConfig(doc *freeze.Document) *load.Config {
	cfg := &load.Config{
		CurrentEnv: doc.Settings.CurrentEnv,
		Items:      make(map[string]*load.Item, len(doc.Config)),
	}
	for key, entry := range doc.Config {
		if entry == nil {
			continue // freeze.Apply reports the malformed entry.
		}
		item := &load.Item{
			Key:      key,
			RawValue: entry.Value,
			Source:   frozenSourcePath(doc, entry.Source),
		}
		if entry.IsSensitive {
			item.Decorators = []*envspec.Decorator{
				{Name: errs.SensitiveDecoratorName, Kind: envspec.DecoratorBare},
			}
		} else {
			item.Decorators = []*envspec.Decorator{
				{Name: sensitivity.PublicDecoratorName, Kind: envspec.DecoratorBare},
			}
		}
		cfg.Items[key] = item
	}
	return cfg
}

// frozenSourcePath renders an entry's relative source path against the
// document base path (observability only; the frozen routes never read
// the source files).
func frozenSourcePath(doc *freeze.Document, rel string) string {
	if rel == "" {
		return ""
	}
	return filepath.Join(doc.BasePath, rel)
}
