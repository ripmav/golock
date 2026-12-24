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
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
)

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
