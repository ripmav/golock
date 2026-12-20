package errs

import (
	"github.com/ripmav/golock/internal/envspec"
)

// SensitiveDecoratorName is the decorator that marks an item's value as
// sensitive (secret). Items carrying `@sensitive` (bare or with a value,
// e.g. `@sensitive` / `@sensitive=true`) contribute their raw value to
// scrubbing.
const SensitiveDecoratorName = "sensitive"

// SensitiveSecrets collects the raw values of all ConfigItems in file
// that carry a `@sensitive` decorator, in source order. Values are
// returned unmodified; pass them to NewScrubber to redact them from
// error messages.
func SensitiveSecrets(file *envspec.File) []string {
	if file == nil {
		return nil
	}
	var secrets []string
	for _, node := range file.Nodes {
		item, ok := node.(*envspec.ConfigItem)
		if !ok {
			continue
		}
		for _, dec := range item.Decorators {
			if dec != nil && dec.Name == SensitiveDecoratorName {
				secrets = append(secrets, item.Value)
				break
			}
		}
	}
	return secrets
}
