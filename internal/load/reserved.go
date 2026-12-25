package load

import (
	"fmt"
	"sort"
	"strings"

	"github.com/ripmav/golock/internal/errs"
)

// WP E12S3 scope 4: reserved-namespace warning (§4.9). Schema/base
// items named `_GOLOCK_*` occupy the user-configuration namespace and
// are NOT environment items — golock warns (non-fatal) when a load
// merges such an item. The warning is diagnostic only; the items stay
// in the config (E2S3 precedence untouched). The blob exclusion of
// reserved prefixes is already implemented in internal/freeze
// (ReservedKeyPrefixes, E6S4); the types/provenance exclusion is a
// recorded follow-up (docs/tasks/E12S3.log.md).
//
// E2S6 finding (recorded in the task log): the errs.Warning class was
// defined but not wired into user output; load warnings travel as
// strings through Config.Warnings, which the CLI commands print to
// stderr ("warning: %s"). Minimal wiring: the warning is constructed
// as an errs.NewWarning (diagnostic class + location per the E2S6
// error model) and rendered into the string channel; the CLI output
// path is unchanged.

// reservedNamespacePrefix is the reserved user-configuration namespace
// (§4.9; one underscore). Note: `__GOLOCK_*` (two underscores, e.g. the
// `__GOLOCK_ENV` blob) is the internal namespace and is NOT warned
// about here — it is covered by the E6S4 freeze exclusion.
const reservedNamespacePrefix = "_GOLOCK_"

// warnReservedNamespace appends one warning per `_GOLOCK_*` item of the
// config (sorted by key for deterministic output), located at the
// item's source file.
func warnReservedNamespace(cfg *Config) {
	keys := make([]string, 0, len(cfg.Items))
	for key := range cfg.Items {
		if strings.HasPrefix(key, reservedNamespacePrefix) {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return
	}
	sort.Strings(keys)
	for _, key := range keys {
		it := cfg.Items[key]
		w := errs.NewWarning(
			fmt.Sprintf("item %q uses the reserved %s* namespace (user configuration, §4.9); not an environment item",
				key, reservedNamespacePrefix),
			errs.Location{File: it.Source, Item: key},
		)
		cfg.warnf("%s: %s", it.Source, w.Message())
	}
}
