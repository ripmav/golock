// The CLI backend (WP E10S3 decision 7): the bw CLI with bw's own
// auth (session, login or API-key config — golock manages no
// credentials here). One cached `bw list items` per instance feeds
// title inference for many references (organization= adds
// --organizationid for secrets-manager items); one cached `bw get
// item` per resolved item carries the value (the pass plugin's
// ls/show shape). Every argument is a single exec argv entry (no
// shell interpolation); stdin stays closed so bw never prompts. bw is
// not installed on the dev host: the surface is fixture-pinned
// (decision 15) — re-verify against bw's own help/docs before relying
// on a production CLI.

package bitwarden

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"unicode/utf8"

	"github.com/ripmav/golock/internal/plugin"
	"github.com/ripmav/golock/internal/resolve"
)

const bwCLI = "bw"

// bwExecTimeout caps one bw CLI invocation (the engine execResolver
// precedent: resolve.DefaultExecTimeout); without WaitDelay a
// pipe-holding grandchild can still extend the wait (the engine
// carries the same residual). An unexported var so tests can shrink
// it.
var bwExecTimeout = resolve.DefaultExecTimeout

// resolveCLI resolves one reference through the bw CLI.
func resolveCLI(inst *plugin.Instance, cipherRef, field string) (string, error) {
	items, err := cachedBWList(inst)
	if err != nil {
		return "", err
	}
	briefs := make([]cipherBrief, 0, len(items))
	for _, it := range items {
		briefs = append(briefs, it.brief())
	}
	id, err := findCipher("the bw listing", cipherRef, briefs)
	if err != nil {
		return "", err
	}
	raw, err := cachedBWGet(inst, id)
	if err != nil {
		return "", err
	}
	var item bwItem
	if err := json.Unmarshal([]byte(raw), &item); err != nil {
		return "", fmt.Errorf("the bw item response for %q is malformed", cipherRef)
	}
	value, ok := item.item().field(field)
	if !ok {
		return "", fieldError(cipherRef, field)
	}
	return value, nil
}

// bwItem is one bw item (the fields the plugin reads; unknown fields
// are ignored). bw's item JSON names custom fields "fields" (the
// secrets-manager API names them "customFields" — the same shape
// otherwise).
type bwItem struct {
	ID     string      `json:"id"`
	Name   string      `json:"name"`
	Login  *bwLogin    `json:"login"`
	Fields []namedJSON `json:"fields"`
}

type bwLogin struct {
	Username *string `json:"username"`
	Password *string `json:"password"`
}

func (it bwItem) brief() cipherBrief { return cipherBrief{id: it.ID, name: it.Name} }

func (it bwItem) item() secretItem {
	si := secretItem{custom: make([]namedValue, 0, len(it.Fields))}
	if it.Login != nil {
		si.username, si.password = it.Login.Username, it.Login.Password
	}
	for _, f := range it.Fields {
		si.custom = append(si.custom, namedValue{f.Name, f.Value})
	}
	return si
}

// cachedBWList returns the vault listing: one cached `bw list items`
// per instance per resolve pass (bounded bulk — the listing feeds
// inference for many references). An unconfigured bw session fails
// here, loud and located (decision 4: selected-but-unavailable).
func cachedBWList(inst *plugin.Instance) ([]bwItem, error) {
	raw, err := inst.Cache().GetOrSet(bwListCacheKey(inst.ID), snapshotTTL, func() (string, error) {
		return runBW(bwListArgs(inst)...)
	})
	if err != nil {
		return nil, err
	}
	var items []bwItem
	if err := json.Unmarshal([]byte(raw), &items); err != nil {
		return nil, errors.New("the bw listing returned malformed JSON")
	}
	return items, nil
}

// bwListArgs builds the listing argv: organization= adds
// --organizationid (the secrets-manager scoping); every argument is a
// single argv entry.
func bwListArgs(inst *plugin.Instance) []string {
	args := []string{"list", "items"}
	if org, _ := inst.Get(organizationArgKey); org != "" {
		args = append(args, "--organizationid", org)
	}
	return args
}

// cachedBWGet returns one item's JSON: one cached `bw get item` per
// (instance, item) per resolve pass.
func cachedBWGet(inst *plugin.Instance, itemID string) (string, error) {
	return inst.Cache().GetOrSet(bwGetCacheKey(inst.ID, itemID), snapshotTTL, func() (string, error) {
		out, err := runBW("get", "item", itemID)
		if err != nil {
			return "", err
		}
		var item bwItem
		if err := json.Unmarshal([]byte(out), &item); err != nil {
			return "", fmt.Errorf("the bw item response for %q is malformed JSON", itemID)
		}
		return strings.TrimRight(out, "\r\n"), nil
	})
}

// runBW execs the bw CLI: exec.LookPath at call time (a missing bw is
// a loud located error — decision 4: at RESOLVE time, not load), every
// argument a single argv entry (never shell-interpolated), the process
// environment inherited (bw's own auth reads it). stdin stays closed
// (Output with nil Stdin reads /dev/null): an unconfigured bw fails
// loudly instead of prompting mid-load. The invocation's process is
// killed at bwExecTimeout. The failing command's stderr is clipped into
// the error (bw diagnostics; a failing get produces no secret).
func runBW(args ...string) (string, error) {
	bin, err := exec.LookPath(bwCLI)
	if err != nil {
		return "", fmt.Errorf("the %q CLI was not found on PATH (install the Bitwarden CLI or adjust PATH): %w", bwCLI, err)
	}
	ctx := context.Background()
	if bwExecTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, bwExecTimeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	out, err := cmd.Output()
	if err != nil {
		desc := bwCLI + " " + strings.Join(args, " ")
		if ctx.Err() != nil {
			// The timeout fired (the process was killed); the
			// ExitError branch below would report a misleading
			// "exit -1".
			return "", fmt.Errorf("%q timed out after %s: %w", desc, bwExecTimeout, ctx.Err())
		}
		if ee, ok := errors.AsType[*exec.ExitError](err); ok {
			return "", fmt.Errorf("%q failed (exit %d): %s", desc, ee.ExitCode(), clipStderr(ee.Stderr))
		}
		return "", fmt.Errorf("%q failed: %w", desc, err)
	}
	return string(out), nil
}

// clipStderr shortens command stderr for error messages: at most ~200
// bytes, cut at a UTF-8 rune boundary, with a trailing ellipsis when
// truncated (the internal/resolve exec precedent — that copy and the
// pass plugin's are unexported).
func clipStderr(stderr []byte) string {
	const maxLen = 200
	if len(stderr) == 0 {
		return ""
	}
	s := string(stderr)
	if len(s) <= maxLen {
		return s
	}
	cut := maxLen
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}
