// Package proxy implements the golock credential-broker proxy
// (WP E11S1, functional analysis §7.2).
//
// Design (clean-room per ADR 0002 / D1):
//
//   - The proxy is a MITM credential broker for untrusted child
//     processes. Children receive PLACEHOLDERS instead of secrets;
//     the real values are injected only at the network boundary, into
//     the connection to a verified public upstream host. Secrets live
//     in memory only — nothing sensitive is ever written to disk.
//   - Per run an ephemeral in-memory CA is generated (never
//     persisted); per-host leaf certificates (3 days, auto re-minted)
//     are minted from it for the MITM leg. Children are wired with
//     HTTP(S)_PROXY/NO_PROXY plus the CA certificate, so a child that
//     trusts the CA validates the per-host certificate.
//   - MITM applies to HTTP/1.1 only: the MITM leg advertises no ALPN
//     h2 and the upstream transport is HTTP/1.1-only.
//   - Injection happens only on verified public TLS hosts: private,
//     reserved, loopback, link-local and well-known local-use names
//     are refused (see IsPublicHost).
//
// The rules engine (attached @proxy / detached header rules),
// substitution targets, placeholders and egress modes live here too
// (rules.go, policy.go, placeholder.go, substitute.go). Approvals
// (E11S2) and transforms (E11S3 — transform.go: scheme registry +
// boundary consumption of the transform credential) are parsed in
// envspec and implemented here.
package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"time"
)

// CA is an ephemeral, in-memory certificate authority for one proxy
// run. The private key never leaves the process; only the certificate
// PEM is handed to children (via the CA env var).
type CA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte
}

// Default CA validity. The CA outlives the per-host leaf certificates
// (DefaultCertValidity); the run is short-lived, so a 30-day window is
// ample.
const (
	defaultCAValidity = 30 * 24 * time.Hour
	// clockSkew accounts for small clock differences between parent
	// and child.
	clockSkew = time.Hour
)

// NewCA generates a fresh ephemeral CA (ECDSA P-256, self-signed,
// in memory only).
func NewCA() (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("proxy: generating CA key: %w", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		Subject:               pkix.Name{CommonName: "golock ephemeral proxy CA"},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              now.Add(defaultCAValidity),
		SerialNumber:          randomSerial(),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("proxy: signing CA certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("proxy: parsing CA certificate: %w", err)
	}
	pem := certToPEM(cert)
	return &CA{cert: cert, key: key, certPEM: pem}, nil
}

// Certificate returns the CA certificate.
func (ca *CA) Certificate() *x509.Certificate { return ca.cert }

// PEM returns the CA certificate in PEM form (the public part only —
// safe to hand to children and safe to expose in env vars).
func (ca *CA) PEM() []byte { return ca.certPEM }

// CertPool returns an x509 pool containing only this CA (used by
// tests and by the upstream trust setup).
func (ca *CA) CertPool() (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.certPEM) {
		return nil, fmt.Errorf("proxy: appending CA certificate to pool")
	}
	return pool, nil
}

// Issue mints a per-host leaf certificate valid for the given window.
// The host becomes a DNS SAN, or an IP SAN when it is an IP literal.
func (ca *CA) Issue(host string, notBefore, notAfter time.Time) (tls.Certificate, error) {
	if host == "" {
		return tls.Certificate{}, fmt.Errorf("proxy: cannot mint a certificate for an empty host")
	}
	tmpl := &x509.Certificate{
		Subject:               pkix.Name{CommonName: host},
		DNSNames:              nil,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		SerialNumber:          randomSerial(),
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &ca.key.PublicKey, ca.key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("proxy: signing leaf certificate for %q: %w", host, err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der, ca.certPEMToDER()},
		PrivateKey:  ca.key,
	}, nil
}

// certPEMToDER returns the DER form of the CA certificate (for the
// leaf chain).
func (ca *CA) certPEMToDER() []byte { return ca.cert.Raw }

// randomSerial returns a random positive certificate serial number.
func randomSerial() *big.Int {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand.Read never fails on supported platforms; a
		// failure here would be fatal for the run.
		panic(fmt.Sprintf("proxy: crypto/rand unavailable: %v", err))
	}
	b[0] &= 0x7f // keep the serial positive
	return new(big.Int).SetBytes(b)
}

func certToPEM(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}
