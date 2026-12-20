package commands

import (
	"github.com/ripmav/golock/internal/errs"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/resolve"
)

// redactSecrets returns a copy of res with every sensitive value
// redacted (WP E3S2 scope item 4, --agent; §6.2 inspiration).
//
// Redaction reuses the tested errs.Scrubber (exact-string,
// longest-first matching): the resolved values of all `@sensitive`
// items (plus their raw values) are registered as secrets, then every
// output value is scrubbed — so a secret leaks neither on its own key
// nor embedded inside another value. Keys are not secrets and are
// never redacted.
//
// shortcut: the §6.2 mask shape (first 2 characters + ▒) is E4S2;
// E3S2 uses the errs scrubbing placeholder (***), which is safe for a
// secrets tool and requires no parallel redaction logic (E3S2 task
// log).
func redactSecrets(cfg *load.Config, res resolve.Result) resolve.Result {
	scrubber := errs.NewScrubber(collectSecrets(cfg, res)...)
	out := make(resolve.Result, len(res))
	for key, value := range res {
		out[key] = scrubber.Scrub(value)
	}
	return out
}

// collectSecrets gathers the secret values to register with the
// scrubber: for every config item carrying a `@sensitive` decorator,
// its resolved value and its raw value (when non-empty). Empty values
// are skipped (errs.NewScrubber drops them anyway).
func collectSecrets(cfg *load.Config, res resolve.Result) []string {
	if cfg == nil {
		return nil
	}
	var secrets []string
	for key, item := range cfg.Items {
		if !hasSensitiveDecorator(item) {
			continue
		}
		if v, ok := res[key]; ok && v != "" {
			secrets = append(secrets, v)
		}
		if item.RawValue != "" {
			secrets = append(secrets, item.RawValue)
		}
	}
	return secrets
}

// hasSensitiveDecorator reports whether item carries a `@sensitive`
// decorator (bare or with a value).
func hasSensitiveDecorator(item *load.Item) bool {
	if item == nil {
		return false
	}
	for _, dec := range item.Decorators {
		if dec != nil && dec.Name == errs.SensitiveDecoratorName {
			return true
		}
	}
	return false
}
