package commands

// The __GOLOCK_ENV blob transport (WP E6S4, §7.1
// "Alternativ-Transport", serverless-friendly): `freeze --out -`
// emits the encrypted frozen document; the launcher hands it to the
// runtime as the `__GOLOCK_ENV` env var together with
// `_GOLOCK_USE_INJECTED_ENV=1` and the decrypt key `_GOLOCK_ENV_KEY`.
// A nested golock run that sees the activation reads the blob and
// REUSES the recorded values — no schema/.env reading beyond the
// drift check, no resolution, no resolver credentials — unless the
// on-disk data source drifted from the recorded provenance
// (freeze.CheckDrift), in which case it re-resolves through the normal
// load+resolve pipeline.
//
// Clean-room decisions (E6S4, ADR 0002; flagged in the scope note):
//
//   - `@encryptInjectedEnv` (varlock: opt-in blob encryption) is
//     superseded: golock's injected blob is ALWAYS encrypted — the
//     key is mandatory (freeze `--out -` fails without
//     `_GOLOCK_ENV_KEY`; a plaintext blob is rejected on read). The
//     env var travels through serverless config where an unencrypted
//     secrets blob would be a leak.
//   - `@injectUndefinedAsEmpty` is covered by the frozen semantics:
//     recorded empty values are injected as "" (the E6S3 "cleared
//     keys" route), keys that are not in the graph are not injected at
//     all; there is no separate injection mechanism.
//   - Plaintext blobs are rejected (no --allow-plaintext analogue on
//     the transport): unlike the file route, the blob rides through
//     the process environment, which is observable to children and
//     platform tooling.

import (
	"fmt"
	"strings"

	"github.com/ripmav/golock/internal/blobcrypto"
	"github.com/ripmav/golock/internal/freeze"
	"github.com/ripmav/golock/internal/load"
	"github.com/ripmav/golock/internal/resolve"
)

// Env vars of the blob transport (D9: golock-flavored names; the
// varlock analogues `__VARLOCK_ENV`/`_VARLOCK_USE_INJECTED_ENV` are
// not recognized).
const (
	// UseInjectedEnvVar activates the blob injection for run (value
	// semantics: "1"/"true" case-insensitive → active; anything else,
	// including empty, → inactive).
	UseInjectedEnvVar = "_GOLOCK_USE_INJECTED_ENV"
	// InjectedEnvBlobVar carries the encrypted __GOLOCK_ENV blob
	// (blobcrypto envelope of the frozen document).
	InjectedEnvBlobVar = "__GOLOCK_ENV"
)

// injectedBlob reads the activation state and the blob (WP E6S4):
// active when _GOLOCK_USE_INJECTED_ENV is "1"/"true"
// (case-insensitive); the blob is the __GOLOCK_ENV value (may be
// empty — the caller reports the hard error).
func injectedBlob(env frozenEnv) (blob string, active bool) {
	switch strings.ToLower(env.getenv(UseInjectedEnvVar)) {
	case "1", "true":
		return env.getenv(InjectedEnvBlobVar), true
	default:
		return "", false
	}
}

// loadInjectedBlob decrypts and validates the injected blob and checks
// the data source for drift (WP E6S4). On success (no drift) the
// frozen routes produce the result exactly like the frozen file route
// (boot overrides, synthetic redaction config). Structural problems
// (missing/unencrypted/wrong-key/corrupt blob) are HARD errors — the
// blob is the frozen file's transport, the E6S3 fail-closed policy
// applies. Content drift is NOT an error here: driftReason is then
// non-empty and the caller re-resolves through load+resolve.
func loadInjectedBlob(env frozenEnv, srcPath, envFallback string) (cfg *load.Config, res resolve.Result, warnings []string, driftReason string, err error) {
	blob, _ := injectedBlob(env) // active is checked by the caller
	if !blobcrypto.IsEnvelope([]byte(blob)) {
		return nil, nil, nil, "", fmt.Errorf(
			"injected env: %s is set but not a %s blob envelope (the blob transport is always encrypted)",
			InjectedEnvBlobVar, "golock:blob")
	}
	key, err := blobcrypto.KeyFromEnv(env.getenv)
	if err != nil {
		return nil, nil, nil, "", fmt.Errorf("injected env: %s is encrypted but no usable key is available: %w", InjectedEnvBlobVar, err)
	}
	payload, err := key.Decrypt([]byte(blob))
	if err != nil {
		return nil, nil, nil, "", fmt.Errorf(
			"injected env: %s: decryption failed (wrong %s or tampered blob): %w", InjectedEnvBlobVar, blobcrypto.KeyEnvVar, err)
	}
	doc, err := freeze.ParsePayload(payload, InjectedEnvBlobVar)
	if err != nil {
		return nil, nil, nil, "", err
	}
	if drift, reason := freeze.CheckDrift(doc, srcPath, envFallback); drift {
		return nil, nil, nil, reason, nil
	}
	cfg, res, err = applyFrozenDoc(doc, env)
	return cfg, res, nil, "", err
}
