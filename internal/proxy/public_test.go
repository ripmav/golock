package proxy

import (
	"net"
	"testing"
)

func TestIsPublicHost(t *testing.T) {
	t.Parallel()
	public := []string{
		"api.example.com",
		"example.com",
		"sub.domain.example.co.uk",
		"API.EXAMPLE.COM", // case-insensitive
		"example.com.",    // trailing root dot tolerated
		"evil.com..",      // multi-dot root dots tolerated (regression: bug review 1 round 2)
		" evil.com ",      // surrounding whitespace trimmed (regression: bug review 1 round 2)
		"8.8.8.8.",        // dotted IP tolerated
		"8.8.8.8..",       // multi-dot IP tolerated
		"8.8.8.8",
		"93.184.216.34",
		"2606:2800:220:1:248:1893:25c8:1946",
	}
	for _, h := range public {
		t.Run("public/"+h, func(t *testing.T) {
			t.Parallel()
			if !IsPublicHost(h) {
				t.Errorf("IsPublicHost(%q) = false, want true", h)
			}
		})
	}
	nonPublic := []string{
		// loopback / private / link-local literals
		"127.0.0.1",
		"127.0.0.1..", // multi-dot loopback: single-dot TrimSuffix left "127.0.0.1." which failed ParseIP and was treated as a public name (regression: bug review 1 round 2)
		" 127.0.0.1 ", // whitespace-padded loopback
		"127.8.8.8",
		"10.0.0.1",
		"172.16.0.1",
		"172.31.255.255",
		"192.168.1.1",
		"169.254.169.254", // cloud metadata
		"0.0.0.0",
		"100.64.0.1", // CGNAT
		"224.0.0.1",  // multicast
		"255.255.255.255",
		"::1",
		"fc00::1",
		"fd12:3456::1",
		"fe80::1",
		"::",
		// reserved local-use names
		"localhost",
		"LOCALHOST",
		// Bare reserved names (regression: the dead TrimSuffix clause
		// in IsPublicHost never matched them; the single-label rule
		// must keep refusing them).
		"local",
		"internal",
		"onion",
		"test",
		"invalid",
		"example",
		"foo.localhost",
		"db.internal",
		"printer.local",
		"thing.onion",
		"app.test",
		"x.invalid",
		"y.example",
		// single-label names are not verifiably public
		"myhost",
		// empty
		"",
	}
	for _, h := range nonPublic {
		t.Run("nonpublic/"+h, func(t *testing.T) {
			t.Parallel()
			if IsPublicHost(h) {
				t.Errorf("IsPublicHost(%q) = true, want false", h)
			}
		})
	}
}

func TestIsPublicIP(t *testing.T) {
	t.Parallel()
	tests := []struct {
		ip   string
		want bool
	}{
		{"8.8.8.8", true},
		{"93.184.216.34", true},
		{"100.63.255.255", true},   // just below CGNAT
		{"100.128.0.0", true},      // just above CGNAT
		{"100.64.0.0", false},      // CGNAT start
		{"100.127.255.255", false}, // CGNAT end
		{"127.0.0.1", false},
		{"10.1.2.3", false},
		{"172.15.255.255", true}, // just below private
		{"172.16.0.0", false},
		{"172.32.0.0", true}, // just above private
		{"192.168.0.1", false},
		{"169.254.1.1", false},
		{"0.1.2.3", false}, // 0.0.0.0/8
		{"224.0.0.1", false},
		{"255.255.255.255", false},
		{"2606:2800:220:1:248:1893:25c8:1946", true},
		{"::1", false},
		{"fc00::1", false},
		{"fe80::1", false},
		{"ff02::1", false},
		{"::", false},
	}
	for _, tc := range tests {
		t.Run(tc.ip, func(t *testing.T) {
			t.Parallel()
			ip := net.ParseIP(tc.ip)
			if ip == nil {
				t.Fatalf("test bug: %q is not an IP", tc.ip)
			}
			if got := IsPublicIP(ip); got != tc.want {
				t.Errorf("IsPublicIP(%q) = %v, want %v", tc.ip, got, tc.want)
			}
		})
	}
	if IsPublicIP(nil) {
		t.Error("IsPublicIP(nil) = true, want false")
	}
	// IPv4-in-IPv6 mapped addresses are checked in their v4 form.
	if IsPublicIP(net.ParseIP("::ffff:127.0.0.1")) {
		t.Error("mapped loopback accepted")
	}
	if !IsPublicIP(net.ParseIP("::ffff:8.8.8.8")) {
		t.Error("mapped public address rejected")
	}
}
