package codegen

import (
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/sensitivity"
)

// SelectKeys builds the emitter keys for one invocation from the
// schema config cfg:
//
//   - the invocation's filter (filter= selectors, E3S5 language) is
//     applied first when present;
//   - @internal keys are removed (functional analysis §4.6: internal
//     items are excluded from generated types);
//   - the E4S1 sensitivity determination (internal/sensitivity) marks
//     each remaining key Sensitive — the same model that drives
//     --agent redaction, scan and freeze, so SensitiveKeys is
//     consistent with the rest of golock (values are sensitive by
//     default; @public / @sensitive=false / root defaults remove it).
//
// The keys come back sorted by name (deterministic output). ok is
// false when nothing is left (no filter match, or only internal keys):
// the command then skips the emitter run with a warning instead of
// writing an empty file.
//
// Sensitivity plausibility diagnostics (Analyze warnings/errors, e.g.
// short values) are deliberately NOT surfaced: codegen reports the
// generation, not model diagnostics (the scan command makes the same
// choice).
func SelectKeys(cfg *load.Config, opts Options) (keys []Key, ok bool) {
	if opts.HasFilter && opts.Filter != nil {
		cfg = opts.Filter.Apply(cfg)
	}
	if cfg == nil || len(cfg.Items) == 0 {
		return nil, false
	}
	report := sensitivity.Analyze(cfg, sensitivity.Model{})
	// sortedItemKeys iterates deterministically, so the key list —
	// and with it the generated output — is stable.
	for _, key := range sortedItemKeys(cfg.Items) {
		res := report.Results[key]
		if res.Internal {
			continue
		}
		keys = append(keys, Key{Name: key, Sensitive: res.Sensitive})
	}
	return keys, len(keys) > 0
}
