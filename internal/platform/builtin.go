package platform

import (
	"runtime"
	"strconv"
)

// IsBuiltinName reports whether name is one of the GOLOCK_* builtin
// reference names (§4.9; WP E12S3 scope 3). GOLOCK_RUNTIME is
// JS-specific and deliberately NOT a builtin (§4.9, out of scope);
// _GOLOCK_* items are the reserved user-configuration namespace, not
// builtins (the reserved-namespace warning lives in internal/load).
func IsBuiltinName(name string) bool {
	switch name {
	case "GOLOCK_ENV", "GOLOCK_IS_CI", "GOLOCK_BRANCH", "GOLOCK_PR_NUMBER",
		"GOLOCK_COMMIT_SHA", "GOLOCK_COMMIT_SHA_SHORT", "GOLOCK_PLATFORM",
		"GOLOCK_BUILD_URL", "GOLOCK_REPO", "GOLOCK_OS":
		return true
	default:
		return false
	}
}

// Builtin returns the value of the builtin reference name and true;
// ok is false for non-builtin names. An existing builtin with an empty
// computed value (e.g. GOLOCK_BRANCH locally) returns "" and true —
// builtins exist once referenced (§4.9 opt-in semantics), so the
// fallback resolver `${GOLOCK_BRANCH:-dev}` applies its default on the
// empty value.
func (i Info) Builtin(name string) (string, bool) {
	switch name {
	case "GOLOCK_ENV":
		return i.Env, true
	case "GOLOCK_IS_CI":
		return strconv.FormatBool(i.IsCI), true
	case "GOLOCK_BRANCH":
		return i.Branch, true
	case "GOLOCK_PR_NUMBER":
		return i.PRNumber, true
	case "GOLOCK_COMMIT_SHA":
		return i.CommitSHA, true
	case "GOLOCK_COMMIT_SHA_SHORT":
		return shortCommitSHA(i.CommitSHA), true
	case "GOLOCK_PLATFORM":
		return i.Platform, true
	case "GOLOCK_BUILD_URL":
		return i.BuildURL, true
	case "GOLOCK_REPO":
		return i.Repo, true
	case "GOLOCK_OS":
		// Normalized runtime.GOOS: the Go GOOS values for the supported
		// platforms (linux/darwin/windows) are already the lowercase
		// canonical names.
		return runtime.GOOS, true
	default:
		return "", false
	}
}

// shortCommitSHA returns the first 7 characters of the commit SHA
// (§4.9 VARLOCK_COMMIT_SHA_SHORT parity; the epic lists COMMIT_SHA
// only — the short form is a one-liner, noted deviation in WP E12S3).
// Shorter SHAs are returned in full; empty stays empty. Commit SHAs
// are hex, so the byte cut never splits a rune.
func shortCommitSHA(sha string) string {
	if len(sha) <= 7 {
		return sha
	}
	return sha[:7]
}
