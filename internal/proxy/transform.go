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
	"net/url"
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
//
// Note: the credential travels the wire base64-ENCODED (the Basic
// scheme is not encryption). An echoing origin could carry the
// encoded form back; Policy.ScrubMap therefore also scrubs the
// base64-encoded credential of http-basic rules from response BODIES
// (defense in depth). Response headers stay out of scrub scope — an
// origin that echoes credentials in headers defeats the guarantee
// (documented limitation, docs/tasks/E11S3.log.md).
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
// The URI line is INJECTIVE (origin-verification contract): the
// (percent-decoded) path is percent-encoded with url.URL.EscapedPath,
// so no path can smuggle the "?" separator or a newline into the line
// structure — "/x%3Fy=1" (decoded path "/x?y=1") signs as
// "/x%3Fy=1", distinct from path "/x" + query "y=1". An origin
// verifier applies the same encoding to the path it received —
// escape(url.URL.Path) of the parsed request (percent-encode the
// DECODED path), NOT r.URL.EscapedPath() of the raw request line —
// plus the raw query.
//
// Headers are deliberately NOT part of the canonical request: wire
// framing and hop-by-hop headers added by the forward path would make
// the signature unverifiable at the origin. A scheme that needs a
// richer canonical form (SigV4-shaped: canonical headers, timestamps,
// credential scope) defines it in its own apply function and registers
// it through the plugin registry — that is the aws-sigv4 extension
// point (BACKLOG, not shipped).
//
// REPLAY LIMITATION (documented decision): the canonical form carries
// NO timestamp or nonce, so a captured signed request (wire capture,
// origin logs, an echoed header) replays indefinitely at the origin.
// This is not a leak and not a child-forgery vector (the child never
// sees the final outbound request), but the built-in schemes provide
// NO freshness. Freshness-sensitive users must use a scheme whose
// canonical form carries a timestamp and credential scope (the
// aws-sigv4 extension point, BACKLOG) and enforce the freshness window
// at the origin — that is the designed path, not a built-in option.
func CanonicalRequest(out *OutboundRequest) string {
	bodyHash := sha256.Sum256(out.Body)
	return strings.Join([]string{out.Method, canonicalURI(out), out.Host, hex.EncodeToString(bodyHash[:])}, "\n")
}

// canonicalURI renders the URI line of the canonical form injectively:
// the path is percent-encoded with url.URL.EscapedPath ("?" and control
// characters — including a "\n" that would shift the line structure —
// can never appear unescaped; "/" stays a path separator), then the raw
// query is appended after a "?" separator when non-empty. The encoding
// is injective on distinct (Path, RawQuery) pairs: the encoded path
// contains no unescaped "?", so the FIRST "?" is always the separator,
// and percent-decoding the encoded path recovers the original path
// byte-for-byte.
func canonicalURI(out *OutboundRequest) string {
	escaped := (&url.URL{Path: out.Path}).EscapedPath()
	if out.RawQuery == "" {
		return escaped
	}
	return escaped + "?" + out.RawQuery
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
// query is non-empty) in its LITERAL wire form. CanonicalRequest applies
// the injective percent-encoding of the path on top (see there); a
// plugin scheme that builds its own canonical form should apply
// url.URL.EscapedPath to out.Path as well if it needs the same
// injectivity.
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
// (after substitution) in place. st is the runtime-state snapshot the
// request was evaluated against (serveMITMRequest captures ONE
// snapshot per request: a hot reload between rule evaluation and
// transform must not mix one policy generation's rules with another
// generation's secrets). When several transform rules match, they
// apply in compile order and the LAST one wins on a header its scheme
// shares with an earlier rule (documented last-wins semantics; the
// compile-time co-match warning surfaces the likely misconfiguration).
// It returns a value-free audit reason (the audit log never carries
// values) plus the full error for the warn log; both are empty/nil
// when no matched rule carries a transform or every transform applied.
// Fail-closed: any failure refuses the request.
func (s *Server) applyTransforms(r *http.Request, dec Decision, hostPort string, st *runtimeState) (auditReason string, err error) {
	var transformRules []*Rule
	for _, rule := range dec.Matched {
		if rule.Transform != nil {
			transformRules = append(transformRules, rule)
		}
	}
	if len(transformRules) == 0 {
		return "", nil
	}
	// Sign == forward: Go's ReverseProxy rewrites the outbound query
	// with cleanQueryParams AFTER this function signed (it runs before
	// Rewrite), re-encoding queries that contain ";", an invalid "%"
	// escape, or more than 10000 parameters. A signature over the
	// pre-clean query would not verify at the origin, so such requests
	// are refused (fail closed) rather than signed over a query the
	// forward path would mutate. The error is value-free: the query may
	// carry substituted secrets.
	if queryWillBeMutatedByForwardPath(r.URL.RawQuery) {
		return "the request query would be re-encoded by the forward path after signing",
			fmt.Errorf("transform: the request query contains ';', an invalid %% escape or more than 10000 parameters; the forward path (httputil.ReverseProxy cleanQueryParams) would re-encode it after signing — refusing (fail closed)")
	}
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

// queryWillBeMutatedByForwardPath reports whether the forward path
// (httputil.ReverseProxy in Rewrite mode) rewrites the query after
// signing: Go's cleanQueryParams re-encodes the outbound query when it
// contains ";", an invalid "%" escape (a "%" not followed by two hex
// digits) or more than 10000 parameters, and returns it unchanged
// otherwise (mirrors net/http/httputil's cleanQueryParams, which is
// "kept in sync with net/url" and unexported — detection, not
// re-implementation). A GODEBUG urlmaxqueryparams setting forces the
// re-encode unconditionally; the default (unset) is what the gates and
// production runs use.
func queryWillBeMutatedByForwardPath(query string) bool {
	if strings.Count(query, "&")+1 > 10000 {
		return true
	}
	for i := 0; i < len(query); {
		switch query[i] {
		case ';':
			return true
		case '%':
			if i+2 >= len(query) || !isHexDigit(query[i+1]) || !isHexDigit(query[i+2]) {
				return true
			}
			i += 3
		default:
			i++
		}
	}
	return false
}

// isHexDigit reports whether c is a hex digit.
func isHexDigit(c byte) bool {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'f') || ('A' <= c && c <= 'F')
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
