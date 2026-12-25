package proxy

import (
	"net"
	"strings"
)

// IsPublicHost reports whether host is eligible for secret injection
// (the §7.2 "verified public TLS host" gate).
//
// Clean-room decision (documented in docs/tasks/E11S1.log.md): a host
// is public when it is NOT any of
//
//   - an IP literal in a non-public range (see IsPublicIP),
//   - "localhost" or a name below it / a reserved local-use suffix
//     (".localhost", ".internal", ".local", ".onion", and the RFC 6761
//     special-use names ".test", ".invalid", ".example"),
//   - a single-label name (no dot): without a public suffix its
//     resolution is not verifiably public — fail safe.
//
// Everything else is treated as public: the name is not resolved here
// (resolution happens at dial time), but the upstream certificate is
// still verified against the system trust store, so a host that fails
// TLS verification is never injected into either. DNS-rebinding-grade
// verification (pinning the resolved IP at dial time) is documented
// follow-up hardening, not E11S1 scope.
func IsPublicHost(host string) bool {
	// normalizeHost is shared with MatchDomain so the public gate and
	// the block gate can never disagree on dotted/whitespace forms
	// ("evil.com..", " evil.com ", "127.0.0.1..").
	h := normalizeHost(host)
	if h == "" {
		return false
	}
	if ip := net.ParseIP(h); ip != nil {
		return IsPublicIP(ip)
	}
	for _, suffix := range []string{".localhost", ".internal", ".local", ".onion", ".test", ".invalid", ".example"} {
		// Subdomain matches only: the bare reserved names ("localhost",
		// "local", ...) have no dot and are refused by the single-label
		// rule below (a former `h == strings.TrimSuffix(suffix, ".")`
		// clause never matched — the suffixes have a leading dot — and
		// was removed as dead code).
		if strings.HasSuffix(h, suffix) {
			return false
		}
	}
	return strings.Contains(h, ".")
}

// IsPublicIP reports whether ip is a publicly routable address. The
// non-public set (fail-safe, all refused):
//
//   - unspecified (0.0.0.0, ::), loopback (127.0.0.0/8, ::1),
//     private (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7),
//     link-local unicast (169.254.0.0/16 — the cloud metadata range —
//     and fe80::/10),
//   - "this host on the link" / broadcast (0.0.0.0/8, 255.255.255.255),
//   - carrier-grade NAT (100.64.0.0/10, RFC 6598),
//   - multicast and reserved (including the IPv4 multicast range
//     224.0.0.0/4 and IPv6 ff00::/8),
//   - IPv4-in-IPv6 mapped addresses are checked in their IPv4 form.
func IsPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	switch {
	case ip.IsUnspecified(), ip.IsLoopback(), ip.IsPrivate(),
		ip.IsLinkLocalUnicast(), ip.IsLinkLocalMulticast(),
		ip.IsMulticast(), ip.IsInterfaceLocalMulticast():
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		// 0.0.0.0/8 ("this host on the link", RFC 1122) and the
		// limited broadcast address.
		if v4[0] == 0 || v4.Equal(net.IPv4bcast) {
			return false
		}
		// Carrier-grade NAT 100.64.0.0/10 (RFC 6598).
		if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
			return false
		}
	}
	return true
}
