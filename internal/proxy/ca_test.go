package proxy

import (
	"crypto/x509"
	"encoding/pem"
	"net"
	"testing"
	"time"
)

func TestNewCA(t *testing.T) {
	t.Parallel()
	ca, err := NewCA()
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	cert := ca.Certificate()
	if !cert.IsCA {
		t.Error("CA certificate is not marked as a CA")
	}
	if cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Error("CA certificate lacks KeyUsageCertSign")
	}
	if time.Until(cert.NotAfter) < 29*24*time.Hour {
		t.Errorf("CA validity too short: NotAfter %v", cert.NotAfter)
	}
	// The PEM is the public part and parses back to the same cert.
	block, _ := pem.Decode(ca.PEM())
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatalf("CA PEM does not decode: %q", ca.PEM())
	}
	parsed, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parsing CA PEM: %v", err)
	}
	if !parsed.Equal(cert) {
		t.Error("CA PEM does not match the CA certificate")
	}
	// The private key is not part of the PEM.
	if len(ca.PEM()) == 0 {
		t.Error("empty CA PEM")
	}
	pool, err := ca.CertPool()
	if err != nil {
		t.Fatalf("CertPool: %v", err)
	}
	if pool == nil {
		t.Fatal("CertPool returned nil")
	}
}

func TestCAIssueLeaf(t *testing.T) {
	t.Parallel()
	ca, err := NewCA()
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	now := time.Now()
	leaf, err := ca.Issue("api.example.com", now.Add(-time.Hour), now.Add(72*time.Hour))
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if len(leaf.Certificate) != 2 {
		t.Fatalf("leaf chain length = %d, want 2 (leaf + CA)", len(leaf.Certificate))
	}
	x509Leaf, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatalf("parsing leaf: %v", err)
	}
	if len(x509Leaf.DNSNames) != 1 || x509Leaf.DNSNames[0] != "api.example.com" {
		t.Errorf("leaf DNS names = %v", x509Leaf.DNSNames)
	}
	if len(x509Leaf.IPAddresses) != 0 {
		t.Errorf("leaf has IP SANs for a DNS host: %v", x509Leaf.IPAddresses)
	}
	// The leaf verifies against the CA.
	pool, err := ca.CertPool()
	if err != nil {
		t.Fatalf("CertPool: %v", err)
	}
	if _, err := x509Leaf.Verify(x509.VerifyOptions{
		Roots:       pool,
		DNSName:     "api.example.com",
		CurrentTime: now,
	}); err != nil {
		t.Errorf("leaf does not verify against the CA: %v", err)
	}
	// Wrong DNS name must NOT verify.
	if _, err := x509Leaf.Verify(x509.VerifyOptions{
		Roots:       pool,
		DNSName:     "evil.example.com",
		CurrentTime: now,
	}); err == nil {
		t.Error("leaf verified for a different DNS name")
	}
}

func TestCAIssueIPHost(t *testing.T) {
	t.Parallel()
	ca, err := NewCA()
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	now := time.Now()
	leaf, err := ca.Issue("192.0.2.7", now.Add(-time.Hour), now.Add(72*time.Hour))
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	x509Leaf, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatalf("parsing leaf: %v", err)
	}
	if len(x509Leaf.IPAddresses) != 1 || !x509Leaf.IPAddresses[0].Equal(net.ParseIP("192.0.2.7")) {
		t.Errorf("leaf IP SANs = %v", x509Leaf.IPAddresses)
	}
	if len(x509Leaf.DNSNames) != 0 {
		t.Errorf("leaf has DNS SANs for an IP host: %v", x509Leaf.DNSNames)
	}
}

func TestCAIssueEmptyHost(t *testing.T) {
	t.Parallel()
	ca, err := NewCA()
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	if _, err := ca.Issue("", time.Now(), time.Now().Add(time.Hour)); err == nil {
		t.Error("expected an error for an empty host")
	}
}

func TestCertMinterCachesAndRemints(t *testing.T) {
	t.Parallel()
	ca, err := NewCA()
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	m := NewCertMinter(ca)
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return now }

	first, err := m.Get("api.example.com")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	second, err := m.Get("api.example.com")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if len(first.Certificate) != len(second.Certificate) ||
		string(first.Certificate[0]) != string(second.Certificate[0]) {
		t.Error("Get re-minted a fresh certificate although the cached one is valid")
	}

	// Advance into the renewal window: the next Get re-mints.
	now = now.Add(DefaultCertValidity - DefaultCertRenewBefore/2)
	third, err := m.Get("api.example.com")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(first.Certificate[0]) == string(third.Certificate[0]) {
		t.Error("Get did not re-mint a certificate inside the renewal window")
	}
	// The re-minted certificate is valid for another full window.
	x509Leaf, err := x509.ParseCertificate(third.Certificate[0])
	if err != nil {
		t.Fatalf("parsing re-minted leaf: %v", err)
	}
	if got := x509Leaf.NotAfter.Sub(now); got < 71*time.Hour {
		t.Errorf("re-minted validity = %v, want ~72h", got)
	}

	// A different host gets its own certificate.
	other, err := m.Get("other.example.com")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(third.Certificate[0]) == string(other.Certificate[0]) {
		t.Error("two hosts share one certificate")
	}
}

func TestHostname(t *testing.T) {
	t.Parallel()
	tests := []struct {
		addr string
		want string
	}{
		{"api.example.com:443", "api.example.com"},
		{"127.0.0.1:8443", "127.0.0.1"},
		{"[::1]:443", "::1"},
		{"::1", "::1"},
		{"plain.example.com", "plain.example.com"},
	}
	for _, tc := range tests {
		t.Run(tc.addr, func(t *testing.T) {
			t.Parallel()
			got, err := Hostname(tc.addr)
			if err != nil {
				t.Fatalf("Hostname(%q): %v", tc.addr, err)
			}
			if got != tc.want {
				t.Errorf("Hostname(%q) = %q, want %q", tc.addr, got, tc.want)
			}
		})
	}
	if _, err := Hostname(""); err == nil {
		t.Error("expected an error for an empty address")
	}
}
