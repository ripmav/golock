package proxy

// Transform schemes (WP E11S3, functional analysis §7.2).
//
// A rule's `transform={scheme=…}` option marks its credential as
// CONSUMED at the network boundary: the child only ever holds the
// item's placeholder, and the boundary authenticates the FINAL
// outbound request (after substitution) with the credential — so the
// child can never reproduce a valid signed request (it lacks both the
// credential and the substituted values).
//
// Scheme registry: RegisterProxyTransformScheme plugs a custom scheme
// in under a name; `transform={scheme=<name>}` selects it (validated
// at policy compile time — an unregistered scheme is a clear compile
// error). The built-in schemes (hmac-sha256, hmac-sha512,
// http-basic) register through the same public API. aws-sigv4 is a
// future plugin (BACKLOG — deliberately NOT shipped; a SigV4-shaped
// TEST scheme in the tests proves the registry + consumption path for
// signature-over-canonical-request schemes).
//
// Where transforms apply: the MITM leg only, after substitution and
// approval, before forwarding. The plain-HTTP leg never transforms
// (secrets and credential-derived headers never travel in the clear,
// §7.2: injection is for verified public TLS hosts only).

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
)

// TransformSignatureHeader is the header the built-in HMAC schemes
// (hmac-sha256, hmac-sha512) set on the final outbound request; the
// value is "<algorithm>=<hex signature>" (algorithm: sha256, sha512).
const TransformSignatureHeader = "X-Golock-Signature"

// init registers the built-in transform schemes through the public
// registry API (the same one plugins use). The registration failure
// paths are unreachable program errors (fresh names, non-nil apply),
// so init panics on them rather than running with a missing scheme.
func init() {
	register := func(name, description string, apply TransformSchemeApply) {
		if err := RegisterProxyTransformScheme(name, description, apply); err != nil {
			panic("proxy: registering built-in transform scheme: " + err.Error())
		}
	}
	register("hmac-sha256",
		"HMAC-SHA-256 over the canonical outbound request ("+TransformSignatureHeader+": sha256=<hex>)",
		hmacSchemeApply(sha256.New, "sha256"))
	register("hmac-sha512",
		"HMAC-SHA-512 over the canonical outbound request ("+TransformSignatureHeader+": sha512=<hex>)",
		hmacSchemeApply(sha512.New, "sha512"))
	register("http-basic",
		"HTTP Basic auth header from a \"user:password\" credential",
		httpBasicSchemeApply)
}

// hmacSchemeApply returns the apply function of an HMAC signature
// scheme: it computes the HMAC of the canonical outbound request
// (CanonicalRequest) with the transform credential and sets
// TransformSignatureHeader to "<prefix>=<hex>".
func hmacSchemeApply(newHash func() hash.Hash, prefix string) TransformSchemeApply {
	return func(out *OutboundRequest, secret string) error {
		mac := hmac.New(newHash, []byte(secret))
		_, _ = mac.Write([]byte(CanonicalRequest(out)))
		out.Header.Set(TransformSignatureHeader, prefix+"="+hex.EncodeToString(mac.Sum(nil)))
		return nil
	}
}

// httpBasicSchemeApply sets the Authorization header to HTTP Basic
// credentials built from the transform credential: the credential is
// read as "user:password" (split at the FIRST colon); a credential
// without a colon is the user with an empty password. The boundary
// owns the Authorization header for http-basic rules — any header the
// child sent (or that substitution placed) is overwritten.
func httpBasicSchemeApply(out *OutboundRequest, secret string) error {
	user, pass, _ := strings.Cut(secret, ":")
	encoded := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	out.Header.Set("Authorization", "Basic "+encoded)
	return nil
}

// CanonicalRequest builds the canonical request string the built-in
// HMAC schemes sign (clean-room definition, documented in
// docs/tasks/E11S3.log.md):
//
//	METHOD \n URI \n HOST \n BODY_SHA256
//
// METHOD is the upper-case method, URI is the final path plus the
// encoded query ("?" + RawQuery when non-empty), HOST is the dial
// target "host:port" (the verified CONNECT host), BODY_SHA256 is the
// lower-case hex SHA-256 of the final outbound body (the empty body
// hashes to the SHA-256 of the empty string).
//
// Headers are deliberately NOT part of the canonical request: wire
// framing and hop-by-hop headers added by the forward path would make
// the signature unverifiable at the origin. A scheme that needs a
// richer canonical form (SigV4-shaped: canonical headers, timestamps,
// credential scope) defines it in its own apply function and registers
// it through the plugin registry — that is the aws-sigv4 extension
// point (BACKLOG, not shipped).
func CanonicalRequest(out *OutboundRequest) string {
	bodyHash := sha256.Sum256(out.Body)
	return strings.Join([]string{out.Method, out.URI(), out.Host, hex.EncodeToString(bodyHash[:])}, "\n")
}

// OutboundRequest is the final outbound request handed to a transform
// scheme: everything the scheme may sign or authenticate, materialised
// AFTER substitution (the placeholder→secret replacement), in memory
// only. Single use per request; not safe for concurrent use.
type OutboundRequest struct {
	// Method is the upper-case HTTP method of the final request.
	Method string
	// Host is the dial target "host:port" — the verified CONNECT
	// host, not the (child-controlled) Host header.
	Host string
	// Path is the final request path (post-substitution).
	Path string
	// RawQuery is the final encoded query ("" = no query).
	RawQuery string
	// Header is the final request header map (post-substitution); a
	// scheme sets its authentication header(s) here. The map is the
	// live request header — schemes own the header(s) they document,
	// and must not touch any other header.
	Header http.Header
	// Body is the final request body bytes ("" = no body), bounded
	// by the server's body limit; oversized bodies are refused before
	// a scheme runs (a signature must cover the WHOLE body).
	Body []byte
}

// URI returns the path plus the encoded query ("?" + RawQuery when the
// query is non-empty).
func (o *OutboundRequest) URI() string {
	if o.RawQuery == "" {
		return o.Path
	}
	return o.Path + "?" + o.RawQuery
}

// TransformSchemeApply authenticates one final outbound request in
// place with the rule's transform credential (secret). It sets the
// scheme's authentication header(s) on out.Header (or otherwise marks
// the request) and MUST NOT modify out.Body, out.Path, out.RawQuery or
// out.Method — the body is forwarded as-is. Errors must be value-free
// (they reach the warn log); never include the credential.
type TransformSchemeApply func(out *OutboundRequest, secret string) error

// TransformSchemeInfo describes one registered transform scheme (the
// `proxy schemes` CLI listing).
type TransformSchemeInfo struct {
	// Name is the scheme's registry name (`transform={scheme=<name>}`).
	Name string
	// Description is a one-line human-readable description.
	Description string
}

// transformSchemeEntry is one registry entry.
type transformSchemeEntry struct {
	description string
	apply       TransformSchemeApply
}

// transformSchemes is the process-global scheme registry. Package-level
// state with a concrete, commented reason: the plugin API
// (RegisterProxyTransformScheme, functional analysis §7.2) must be
// reachable from any package that imports internal/proxy, and scheme
// registration happens at init time. Access is mutex-guarded; schemes
// themselves are expected to be pure.
var (
	transformMu     sync.RWMutex
	transformScheme map[string]transformSchemeEntry
)

// RegisterProxyTransformScheme registers a transform scheme under name
// (the plugin API). name must be a non-empty, not-yet-registered
// scheme name; description is the one-line listing text; apply is the
// authentication function. The built-in schemes register through this
// same function. A duplicate registration is an error (a plugin
// must not silently shadow a built-in or another plugin).
func RegisterProxyTransformScheme(name, description string, apply TransformSchemeApply) error {
	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("proxy: transform scheme name must not be empty")
	}
	if apply == nil {
		return fmt.Errorf("proxy: transform scheme %q: apply function is nil", name)
	}
	transformMu.Lock()
	defer transformMu.Unlock()
	if transformScheme == nil {
		transformScheme = map[string]transformSchemeEntry{}
	}
	if _, dup := transformScheme[name]; dup {
		return fmt.Errorf("proxy: transform scheme %q is already registered", name)
	}
	transformScheme[name] = transformSchemeEntry{description: description, apply: apply}
	return nil
}

// LookupProxyTransformScheme returns the apply function registered
// under name (false when no scheme is registered).
func LookupProxyTransformScheme(name string) (TransformSchemeApply, bool) {
	transformMu.RLock()
	defer transformMu.RUnlock()
	entry, ok := transformScheme[name]
	if !ok {
		return nil, false
	}
	return entry.apply, true
}

// ProxyTransformSchemeNames returns the registered scheme names,
// sorted (used in unknown-scheme error messages).
func ProxyTransformSchemeNames() []string {
	transformMu.RLock()
	defer transformMu.RUnlock()
	names := make([]string, 0, len(transformScheme))
	for name := range transformScheme {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// ProxyTransformSchemes returns the registered schemes with their
// descriptions, sorted by name (the `proxy schemes` listing).
func ProxyTransformSchemes() []TransformSchemeInfo {
	transformMu.RLock()
	defer transformMu.RUnlock()
	out := make([]TransformSchemeInfo, 0, len(transformScheme))
	for name, entry := range transformScheme {
		out = append(out, TransformSchemeInfo{Name: name, Description: entry.description})
	}
	slices.SortFunc(out, func(a, b TransformSchemeInfo) int {
		return strings.Compare(a.Name, b.Name)
	})
	return out
}

// applyTransforms applies every matched rule's transform at the
// network boundary (E11S3): each matched transform rule consumes its
// credential (the attached item's secret, or — for a detached rule —
// the first listed key) and authenticates the FINAL outbound request
// (after substitution) in place. It returns a value-free audit reason
// (the audit log never carries values) plus the full error for the
// warn log; both are empty/nil when no matched rule carries a
// transform or every transform applied. Fail-closed: any failure
// refuses the request.
func (s *Server) applyTransforms(r *http.Request, dec Decision, hostPort string) (auditReason string, err error) {
	var transformRules []*Rule
	for _, rule := range dec.Matched {
		if rule.Transform != nil {
			transformRules = append(transformRules, rule)
		}
	}
	if len(transformRules) == 0 {
		return "", nil
	}
	st := s.state()
	// The signature must cover the WHOLE final body: materialise it
	// (bounded) and restore the stream for the forward path.
	body, err := readFinalBody(r, s.bodyLimit)
	if err != nil {
		return "transform could not read the final request body", err
	}
	out := &OutboundRequest{
		Method:   r.Method,
		Host:     hostPort,
		Path:     r.URL.Path,
		RawQuery: r.URL.RawQuery,
		Header:   r.Header,
		Body:     body,
	}
	for _, rule := range transformRules {
		key := transformCredentialKey(rule)
		secret := st.secrets[key]
		if secret == "" {
			// The credential is consumed at the boundary; without it
			// there is nothing to sign with — refuse (fail-closed).
			return fmt.Sprintf("transform credential for item %q unavailable (rule %s)", key, rule.ID),
				fmt.Errorf("transform rule %s: the credential for item %q is unset or empty", rule.ID, key)
		}
		apply, ok := LookupProxyTransformScheme(rule.Transform.Scheme)
		if !ok {
			// The policy compile validates the scheme against the
			// registry; a miss here means the policy was compiled
			// against a different registry state — refuse.
			return fmt.Sprintf("unknown transform scheme %q (rule %s)", rule.Transform.Scheme, rule.ID),
				fmt.Errorf("transform rule %s: scheme %q is not registered", rule.ID, rule.Transform.Scheme)
		}
		if applyErr := apply(out, secret); applyErr != nil {
			// Scheme errors are value-free by contract, but the audit
			// reason stays structurally safe: only the scheme name and
			// the rule ID are recorded; the full detail goes to the
			// warn log alone.
			return fmt.Sprintf("transform scheme %q failed (rule %s)", rule.Transform.Scheme, rule.ID),
				fmt.Errorf("transform rule %s: scheme %q: %w", rule.ID, rule.Transform.Scheme, applyErr)
		}
	}
	return "", nil
}

// transformCredentialKey returns the item whose secret the rule's
// transform consumes: the attached item, or — for a detached rule —
// the first listed key (the compile validation guarantees one of the
// two exists; an empty result fails closed at the boundary).
func transformCredentialKey(rule *Rule) string {
	if rule.ItemKey != "" {
		return rule.ItemKey
	}
	if len(rule.Keys) > 0 {
		return rule.Keys[0]
	}
	return ""
}

// readFinalBody materialises the final outbound request body for the
// transform: it reads the body as it stands AFTER substitution
// (bounded by limit), refuses oversized bodies (a signature must cover
// the WHOLE body — fail closed) and restores the stream so the forward
// path sends exactly these bytes.
func readFinalBody(r *http.Request, limit int64) ([]byte, error) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, nil
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("proxy: reading the request body for the transform: %w", err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("proxy: the request body exceeds the %d byte transform body limit", limit)
	}
	r.Body = io.NopCloser(bytes.NewReader(data))
	return data, nil
}
