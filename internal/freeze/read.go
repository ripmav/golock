package freeze

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"

	"github.com/ripmav/golock/internal/blobcrypto"
	"github.com/ripmav/golock/internal/resolve"
	"github.com/ripmav/golock/internal/typeconv"
)

// Runtime loading of the frozen artifact (WP E6S3): [Read] turns the
// file back into a [Document] (decrypting the E6S1 envelope when the
// file is encrypted; a plaintext file loads with a warning), and
// [Apply] turns the document into the runtime result — the recorded
// values are used as-is, so the frozen graph wins over the process
// environment (no runtime resolution) except for boot keys, whose
// process.env value overrides the recorded default (§7.1).
// [ParsePayload] (WP E6S4) is the format-contract half of Read, shared
// with the __GOLOCK_ENV blob transport.
//
// Failure policy (§7.1): a requested frozen file that is missing,
// wrongly encrypted, corrupt or format-incompatible is a HARD error —
// callers must never fall back to runtime resolution (the E6S4
// blob-injection transport adds one deliberate exception at a higher
// layer: a DRIFTED data source re-resolves, see CheckDrift).

// Read reads the frozen artifact at path and validates the document
// markers (frozen flag and [BlobFormatVersion], fail-closed per the
// E6S2 format contract). Encrypted files (blobcrypto envelope) are
// decrypted with the key from getenv ([blobcrypto.KeyEnvVar]); a
// missing or invalid key, a wrong key or a tampered file fail hard —
// there is no plaintext fallback. A plaintext (unencrypted) document
// loads with a warning on the returned warnings: the file contains
// secrets in clear text.
func Read(path string, getenv func(string) string) (*Document, []string, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("frozen: read %s: %w", path, err)
	}
	var warnings []string
	payload := raw
	if blobcrypto.IsEnvelope(raw) {
		key, err := blobcrypto.KeyFromEnv(getenv)
		if err != nil {
			return nil, nil, fmt.Errorf("frozen: %s is encrypted but no usable key is available: %w", path, err)
		}
		payload, err = key.Decrypt(raw)
		if err != nil {
			return nil, nil, fmt.Errorf(
				"frozen: %s: decryption failed (wrong %s or tampered file): %w", path, blobcrypto.KeyEnvVar, err)
		}
	} else {
		warnings = append(warnings, fmt.Sprintf(
			"%s is UNENCRYPTED (plaintext): the file contains secrets in clear text", path))
	}
	doc, err := ParsePayload(payload, path)
	if err != nil {
		return nil, nil, err
	}
	return doc, warnings, nil
}

// ParsePayload parses and validates an already-decrypted frozen
// document payload (WP E6S4: the __GOLOCK_ENV blob transport and
// [Read] share the format contract). The name appears in error
// messages (file path or env var name). Validation is fail-closed per
// the E6S2 format contract: the frozen marker must be true and
// [BlobFormatVersion] must match.
func ParsePayload(payload []byte, name string) (*Document, error) {
	var doc Document
	if err := json.Unmarshal(payload, &doc); err != nil {
		return nil, fmt.Errorf("frozen: %s: parse document: %w", name, err)
	}
	if !doc.Frozen {
		return nil, fmt.Errorf("frozen: %s: not a frozen document (frozen marker missing)", name)
	}
	if doc.BlobFormatVersion != BlobFormatVersion {
		return nil, fmt.Errorf(
			"frozen: %s: unsupported document format version %d (want %d)",
			name, doc.BlobFormatVersion, BlobFormatVersion)
	}
	return &doc, nil
}

// Apply builds the runtime result from a frozen document: every
// recorded value is used verbatim (the process environment is NOT
// consulted — frozen wins over runtime env, and the runtime env value
// for a frozen key is effectively cleared), except boot keys
// (`@dynamic=boot`): the process.env value — set, even when empty —
// overrides the recorded default and the effective value is validated
// against the recorded boot metadata (§7.1, E6S2 contract):
//
//   - `@required` boot keys need a non-empty value (from the
//     environment or the recorded default);
//   - the effective value is validated against the recorded type
//     (typeconv; empty values skip type validation per §4.4). The
//     recorded default is validated too (fail-closed): a freeze did
//     not type-check values (E6S2 scope note), so the boot is the
//     first place the type contract is enforced.
//
// All boot violations are collected and joined; values for the other
// keys are still computed, so callers can use the result as scrubbing
// material even when Apply fails.
func Apply(doc *Document, lookupEnv func(string) (string, bool)) (resolve.Result, error) {
	if doc == nil {
		return nil, errors.New("frozen: nil document")
	}
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	res := make(resolve.Result, len(doc.Config))
	var bootErrs []error
	for _, key := range sortedEntryKeys(doc.Config) {
		entry := doc.Config[key]
		if entry == nil {
			bootErrs = append(bootErrs, fmt.Errorf("frozen: config entry %s is null", quote(key)))
			continue
		}
		value, overridden := entry.Value, false
		if entry.Boot != nil {
			if v, ok := lookupEnv(key); ok {
				value, overridden = v, true
			}
			if err := validateBoot(key, entry.Boot, value, overridden); err != nil {
				bootErrs = append(bootErrs, err)
			}
		}
		res[key] = value
	}
	if len(bootErrs) > 0 {
		return res, errors.Join(bootErrs...)
	}
	return res, nil
}

// validateBoot checks one boot key's effective value against its
// recorded boot metadata (§7.1): the required policy and the type
// (empty values skip type validation, §4.4). The value is NOT
// rewritten: validation only, the raw text stays the result (the
// freeze records raw values; coercion is a documented follow-up).
func validateBoot(key string, boot *BootSpec, value string, overridden bool) error {
	source := "recorded default"
	if overridden {
		source = "environment value"
	}
	if boot.Required && value == "" {
		return fmt.Errorf("boot key %s: @required; set %s in the environment (the recorded default is empty)", quote(key), quote(key))
	}
	if value == "" {
		return nil // §4.4: empty values skip type validation.
	}
	conv, err := typeconv.NewRegistry().Build(typeconv.Spec{Name: boot.Type, Args: boot.TypeArgs})
	if err != nil {
		return fmt.Errorf("boot key %s: %s unusable: %w", quote(key), source, err)
	}
	if _, err := conv.Convert(value); err != nil {
		return fmt.Errorf("boot key %s: invalid %s for type %s: %w", quote(key), source, boot.Type, err)
	}
	return nil
}

// sortedEntryKeys lists document config keys in sorted order
// (deterministic error output).
func sortedEntryKeys(config map[string]*ConfigEntry) []string {
	keys := make([]string, 0, len(config))
	for key := range config {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}
