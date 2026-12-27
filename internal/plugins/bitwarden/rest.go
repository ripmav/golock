// The REST backend (WP E10S3 decision 6): the Bitwarden secrets-
// manager surface with a machine token — client_credentials exchange
// at /identity/connect/token, then cipher fetches under
// /api/ciphers. The access token is cached in the plugin's scoped
// cache (one fetch per resolve pass per instance, never per value);
// with organization= one cached listing feeds title inference. The
// exact endpoint/grant/scope shape is verified against Bitwarden's
// public API docs as behavioral reference (clean-room, ADR 0002); bw
// and a live server are not reachable from the dev host, so the
// surface is fixture-pinned (decision 15) — re-verify against the live
// docs before relying on a production endpoint.

package bitwarden

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ripmav/golock/internal/plugin"
)

const (
	// tokenPath is the machine-token endpoint (client_credentials
	// grant); ciphersPath/orgCiphersPath are the cipher surface.
	tokenPath      = "/identity/connect/token"
	ciphersPath    = "/api/ciphers"
	orgCiphersPath = "/api/ciphers/organizationid"
	tokenScope     = "api.ciphers.read"
	maxResponseB   = 1 << 20 // bound the response read; bodies are small
	maxListPages   = 100     // bound the pagination loop (server-driven otherwise)
)

// httpTimeout caps one REST request (the house precedent: the engine
// exec timeout — resolve.DefaultExecTimeout). TLS verification stays
// ON: no InsecureSkipVerify anywhere; server= changes the host, never
// the verification. An unexported var so tests can shrink it.
var httpTimeout = 30 * time.Second

// apiError is an HTTP non-2xx from the Bitwarden API: the operation
// and the status — never the response body (bodies can carry
// credential material; decision 9).
type apiError struct {
	op     string
	status int
}

func (e *apiError) Error() string {
	return fmt.Sprintf("%s failed (HTTP %d)", e.op, e.status)
}

// restCreds is the validated REST configuration of one instance.
type restCreds struct {
	server, clientID, clientSecret string
}

// restConfig reads the instance's REST configuration: the machine-
// token credentials (decision 5: $ITEM references, never inline —
// empty after $ITEM resolution is a loud error naming the argument,
// never the value) and the base URL (server= override, default
// Bitwarden cloud).
func restConfig(inst *plugin.Instance) (restCreds, error) {
	cfg := restCreds{}
	cfg.clientID, _ = inst.Get(clientIDArgKey)
	cfg.clientSecret, _ = inst.Get(clientSecretArgKey)
	if cfg.clientID == "" || cfg.clientSecret == "" {
		var missing []string
		if cfg.clientID == "" {
			missing = append(missing, clientIDArgKey)
		}
		if cfg.clientSecret == "" {
			missing = append(missing, clientSecretArgKey)
		}
		return restCreds{}, fmt.Errorf("instance %q: the rest backend needs machine-token credentials; %s resolved to an empty value", inst.ID, strings.Join(missing, " and "))
	}
	server, err := restServer(inst)
	if err != nil {
		return restCreds{}, err
	}
	cfg.server = server
	return cfg, nil
}

// restServer resolves the base URL: the server= argument (literal or
// $ITEM), then the Bitwarden cloud default. An http(s) URL with a host
// and nothing else — no userinfo (credentials in a URL are never
// accepted), no query, no fragment; the trailing slash is trimmed.
func restServer(inst *plugin.Instance) (string, error) {
	v, _ := inst.Get(serverArgKey)
	if v == "" {
		v = defaultServer
	}
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("instance %q: %s= must be an http(s) base URL (got %q)", inst.ID, serverArgKey, v)
	}
	return strings.TrimRight(v, "/"), nil
}

// resolveREST resolves one reference through the secrets-manager API.
func resolveREST(inst *plugin.Instance, cipherRef, field string) (string, error) {
	cfg, err := restConfig(inst)
	if err != nil {
		return "", err
	}
	token, err := cachedToken(inst, cfg)
	if err != nil {
		return "", err
	}
	client := newHTTPClient()
	org, _ := inst.Get(organizationArgKey)
	cipherID := cipherRef
	if org != "" {
		cipherID, err = cachedCipherID(inst, client, cfg, token, org, cipherRef)
		if err != nil {
			return "", err
		}
	}
	raw, err := cachedCipher(inst, client, cfg, token, cipherID, cipherRef)
	if err != nil {
		var ae *apiError
		if org == "" && errors.As(err, &ae) && ae.status == http.StatusNotFound {
			return "", fmt.Errorf("%q is not a known cipher id; title matching needs the %s= init argument: %w", cipherRef, organizationArgKey, err)
		}
		return "", err
	}
	var c restCipher
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		return "", fmt.Errorf("the cipher response for %q is malformed", cipherRef)
	}
	value, ok := c.item().field(field)
	if !ok {
		return "", fieldError(cipherRef, field)
	}
	return value, nil
}

// restCipher is one cipher of the secrets-manager API (the fields the
// plugin reads; unknown fields are ignored).
type restCipher struct {
	ID           string      `json:"id"`
	Name         string      `json:"name"`
	Login        *restLogin  `json:"login"`
	CustomFields []namedJSON `json:"customFields"`
}

type restLogin struct {
	Username *string `json:"username"`
	Password *string `json:"password"`
}

type namedJSON struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func (c restCipher) brief() cipherBrief { return cipherBrief{id: c.ID, name: c.Name} }

func (c restCipher) item() secretItem {
	it := secretItem{custom: make([]namedValue, 0, len(c.CustomFields))}
	if c.Login != nil {
		it.username, it.password = c.Login.Username, c.Login.Password
	}
	for _, f := range c.CustomFields {
		it.custom = append(it.custom, namedValue{f.Name, f.Value})
	}
	return it
}

// cipherListPage is one wrapped listing page; a bare JSON array is
// also accepted (fetchCipherListing).
type cipherListPage struct {
	Data              []restCipher `json:"data"`
	ContinuationToken string       `json:"continuationToken"`
}

// cachedToken returns the instance's access token: one machine-token
// exchange per resolve pass (the scoped cache — decision 6: never per
// value).
func cachedToken(inst *plugin.Instance, cfg restCreds) (string, error) {
	return inst.Cache().GetOrSet(tokenCacheKey(inst.ID), snapshotTTL, func() (string, error) {
		return fetchToken(newHTTPClient(), cfg.server, cfg.clientID, cfg.clientSecret)
	})
}

// fetchToken runs the client_credentials exchange and returns the
// access token. The request body carries the client secret; neither it
// nor any response body (a failure body can echo credentials) is ever
// quoted in an error.
func fetchToken(client *http.Client, server, clientID, clientSecret string) (string, error) {
	const op = "machine-token exchange"
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", clientID)
	form.Set("client_secret", clientSecret)
	form.Set("scope", tokenScope)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, server+tokenPath, strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("%s failed: %w", op, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("%s failed: %w", op, err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return "", fmt.Errorf("%s was rejected (HTTP %d): check the %s/%s machine-token credentials", op, resp.StatusCode, clientIDArgKey, clientSecretArgKey)
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		return "", &apiError{op: op, status: resp.StatusCode}
	}
	data, err := readBounded(resp.Body, maxResponseB, op)
	if err != nil {
		return "", err
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(data, &tok); err != nil {
		return "", fmt.Errorf("the %s endpoint returned malformed JSON", op)
	}
	if tok.AccessToken == "" {
		return "", errors.New("the machine-token exchange returned no access token")
	}
	return tok.AccessToken, nil
}

// cachedCipherID resolves the reference to a cipher id through one
// cached listing per instance (title inference; bounded bulk — the
// listing feeds many references).
func cachedCipherID(inst *plugin.Instance, client *http.Client, cfg restCreds, token, org, ref string) (string, error) {
	ciphers, err := cachedListing(inst, client, cfg, token, org)
	if err != nil {
		return "", err
	}
	briefs := make([]cipherBrief, 0, len(ciphers))
	for _, c := range ciphers {
		briefs = append(briefs, c.brief())
	}
	return findCipher("organization "+org, ref, briefs)
}

// cachedListing returns the organization's ciphers: one fetch (or
// pagination run) per instance per resolve pass, cached.
func cachedListing(inst *plugin.Instance, client *http.Client, cfg restCreds, token, org string) ([]restCipher, error) {
	raw, err := inst.Cache().GetOrSet(listCacheKey(inst.ID), snapshotTTL, func() (string, error) {
		ciphers, err := fetchCipherListing(client, cfg.server, token, org)
		if err != nil {
			return "", err
		}
		data, err := json.Marshal(ciphers)
		if err != nil {
			return "", err
		}
		return string(data), nil
	})
	if err != nil {
		return nil, err
	}
	var ciphers []restCipher
	if err := json.Unmarshal([]byte(raw), &ciphers); err != nil {
		return nil, errors.New("the cipher listing is malformed")
	}
	return ciphers, nil
}

// fetchCipherListing fetches the organization's ciphers, following the
// continuation token while the server issues one (bounded by
// maxListPages). A bare JSON array is accepted as a single page.
func fetchCipherListing(client *http.Client, server, token, org string) ([]restCipher, error) {
	op := fmt.Sprintf("cipher listing for organization %q", org)
	var out []restCipher
	continuation := ""
	for page := 1; ; page++ {
		if page > maxListPages {
			return nil, fmt.Errorf("the %s exceeded %d pages", op, maxListPages)
		}
		u := server + orgCiphersPath + "/" + url.PathEscape(org)
		if continuation != "" {
			u += "?continuationToken=" + url.QueryEscape(continuation)
		}
		data, err := getAPI(client, u, token, op)
		if err != nil {
			return nil, err
		}
		var arr []restCipher
		if err := json.Unmarshal(data, &arr); err == nil {
			return append(out, arr...), nil
		}
		var listed cipherListPage
		if err := json.Unmarshal(data, &listed); err != nil {
			return nil, fmt.Errorf("the %s returned malformed JSON", op)
		}
		out = append(out, listed.Data...)
		continuation = listed.ContinuationToken
		if continuation == "" {
			return out, nil
		}
	}
}

// cachedCipher returns one cipher's raw JSON: one fetch per (instance,
// cipher) per resolve pass, cached.
func cachedCipher(inst *plugin.Instance, client *http.Client, cfg restCreds, token, cipherID, ref string) (string, error) {
	return inst.Cache().GetOrSet(cipherCacheKey(inst.ID, cipherID), snapshotTTL, func() (string, error) {
		return fetchCipher(client, cfg.server, token, cipherID, ref)
	})
}

// fetchCipher fetches one cipher and validates its JSON shape (the
// error names the reference; the response body is never quoted).
func fetchCipher(client *http.Client, server, token, cipherID, ref string) (string, error) {
	op := fmt.Sprintf("cipher fetch for %q", ref)
	data, err := getAPI(client, server+ciphersPath+"/"+url.PathEscape(cipherID), token, op)
	if err != nil {
		return "", err
	}
	var c restCipher
	if err := json.Unmarshal(data, &c); err != nil {
		return "", fmt.Errorf("the %s returned malformed JSON", op)
	}
	return string(data), nil
}

// getAPI runs one authenticated GET and returns the bounded response
// body; a non-2xx becomes an *apiError (status only — the body is
// dropped unread, decision 9).
func getAPI(client *http.Client, urlStr, token, op string) ([]byte, error) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, urlStr, nil)
	if err != nil {
		return nil, fmt.Errorf("%s failed: %w", op, err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s failed: %w", op, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, &apiError{op: op, status: resp.StatusCode}
	}
	return readBounded(resp.Body, maxResponseB, op)
}

// readBounded reads a response body up to limit+1 bytes: the extra
// byte distinguishes "exactly at the limit" from "truncated" — a
// silent LimitReader truncation would surface as a malformed-JSON
// error blaming the wrong cause. The body is never quoted.
func readBounded(r io.Reader, limit int, op string) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil {
		return nil, fmt.Errorf("reading the %s response failed: %w", op, err)
	}
	if len(data) > limit {
		return nil, fmt.Errorf("the %s response exceeds the %d-byte size limit", op, limit)
	}
	return data, nil
}

func newHTTPClient() *http.Client {
	return &http.Client{Timeout: httpTimeout}
}
