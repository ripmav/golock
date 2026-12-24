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
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// CA is a certificate authority for proxy runs: ephemeral by default
// (in memory only; the private key never leaves the process) or
// persistent via --persist-ca (the key is written 0600 to disk — the
// documented security trade-off; see BundlePEM/LoadCAFromBundle).
// Only the certificate PEM is handed to children (via the CA env var).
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
	// persistedCAValidity is the validity of a --persist-ca CA: the
	// point of persisting is stable trust across runs, so the CA gets
	// a long window (documented trade-off — see
	// docs/tasks/E11S4.log.md).
	persistedCAValidity = 10 * 365 * 24 * time.Hour
	// clockSkew accounts for small clock differences between parent
	// and child.
	clockSkew = time.Hour
)

// NewCA generates a fresh ephemeral CA (ECDSA P-256, self-signed,
// in memory only).
func NewCA() (*CA, error) { return newCA("golock ephemeral proxy CA", defaultCAValidity) }

// NewPersistentCA generates a fresh PERSISTENT CA (same shape, long
// validity, distinct common name): the --persist-ca surface. The key
// is persisted by the caller (BundlePEM) — persisting the key is the
// documented security trade-off vs the ephemeral default.
func NewPersistentCA() (*CA, error) {
	return newCA("golock proxy CA (persistent)", persistedCAValidity)
}

// newCA generates a self-signed ECDSA P-256 CA.
func newCA(cn string, validity time.Duration) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("proxy: generating CA key: %w", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		Subject:               pkix.Name{CommonName: cn},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              now.Add(validity),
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

// BundlePEM returns the persistent-CA bundle: the PKCS#8 private key
// followed by the certificate (PEM). The bundle IS the trust anchor
// plus its signing capability — 0600 on disk, never printed, never
// placed in a child environment (the ephemeral default exists exactly
// to avoid persisting the key; --persist-ca is the documented
// opt-in trade-off).
func (ca *CA) BundlePEM() ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(ca.key)
	if err != nil {
		return nil, fmt.Errorf("proxy: encoding the CA key: %w", err)
	}
	var b []byte
	b = append(b, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})...)
	b = append(b, ca.certPEM...)
	return b, nil
}

// LoadCAFromBundle parses a persistent-CA bundle (BundlePEM) and
// verifies that the key and the certificate belong together (the
// public keys must match — a mismatched pair would mint certificates
// no child trusts).
func LoadCAFromBundle(data []byte) (*CA, error) {
	var keyDER, certDER []byte
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		switch block.Type {
		case "PRIVATE KEY":
			if keyDER == nil {
				keyDER = block.Bytes
			}
		case "CERTIFICATE":
			if certDER == nil {
				certDER = block.Bytes
			}
		}
	}
	if keyDER == nil || certDER == nil {
		return nil, fmt.Errorf("proxy: CA bundle must carry a PRIVATE KEY and a CERTIFICATE block")
	}
	key, err := x509.ParsePKCS8PrivateKey(keyDER)
	if err != nil {
		return nil, fmt.Errorf("proxy: parsing the CA key: %w", err)
	}
	ecKey, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("proxy: the CA bundle key is not ECDSA")
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, fmt.Errorf("proxy: parsing the CA certificate: %w", err)
	}
	if !cert.IsCA {
		return nil, fmt.Errorf("proxy: the CA bundle certificate is not a CA")
	}
	if err := cert.CheckSignatureFrom(cert); err != nil {
		return nil, fmt.Errorf("proxy: the CA bundle certificate is not self-signed: %w", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("proxy: encoding the CA public key: %w", err)
	}
	certPubDER, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("proxy: encoding the CA certificate key: %w", err)
	}
	if !bytes.Equal(pubDER, certPubDER) {
		return nil, fmt.Errorf("proxy: the CA bundle key and certificate do not match")
	}
	return &CA{cert: cert, key: ecKey, certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})}, nil
}

// PersistentCAFile returns the shared persistent-CA path under the
// state root: one CA per state root (not per project directory) — the
// point of --persist-ca is stable trust ACROSS runs and projects.
func PersistentCAFile(stateRoot string) string {
	return filepath.Join(stateRoot, "ca-persistent.pem")
}

// LoadOrCreatePersistentCA loads the persistent CA from path, or
// generates a fresh one and stores it (0600 — the bundle carries the
// signing key). created reports whether a new CA was generated (the
// caller surfaces it to the operator). The create is EXCLUSIVE and
// ATOMIC (bug review 1 round 1): the bundle is written to a temp file
// and published with an exclusive link (os.Link fails with EEXIST
// when the target exists), so concurrent creators cannot diverge
// (last-writer-wins would split the file from a running daemon's CA)
// and readers never observe a partial bundle; a loser of the link
// loads the winner's bundle.
func LoadOrCreatePersistentCA(path string) (ca *CA, created bool, err error) {
	data, rerr := os.ReadFile(path)
	switch {
	case rerr == nil:
		loaded, lerr := LoadCAFromBundle(data)
		if lerr != nil {
			return nil, false, fmt.Errorf("proxy: loading the persistent CA %s: %w", path, lerr)
		}
		return loaded, false, nil
	case !errors.Is(rerr, fs.ErrNotExist):
		return nil, false, fmt.Errorf("proxy: reading the persistent CA %s: %w", path, rerr)
	}
	ca, err = NewPersistentCA()
	if err != nil {
		return nil, false, err
	}
	bundle, err := ca.BundlePEM()
	if err != nil {
		return nil, false, err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, false, fmt.Errorf("proxy: creating the persistent CA directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return nil, false, fmt.Errorf("proxy: creating the persistent CA temporary file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // no-op after the successful link+remove below
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return nil, false, fmt.Errorf("proxy: setting the persistent CA mode: %w", err)
	}
	if _, err := tmp.Write(bundle); err != nil {
		_ = tmp.Close()
		return nil, false, fmt.Errorf("proxy: writing the persistent CA temporary file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return nil, false, fmt.Errorf("proxy: closing the persistent CA temporary file: %w", err)
	}
	if err := os.Link(tmpName, path); err != nil {
		if errors.Is(err, fs.ErrExist) {
			// A concurrent creator published first: its bundle is
			// complete (the link published it atomically) — load it.
			data, rerr := os.ReadFile(path)
			if rerr != nil {
				return nil, false, fmt.Errorf("proxy: reading the persistent CA %s: %w", path, rerr)
			}
			loaded, lerr := LoadCAFromBundle(data)
			if lerr != nil {
				return nil, false, fmt.Errorf("proxy: loading the persistent CA %s: %w", path, lerr)
			}
			return loaded, false, nil
		}
		return nil, false, fmt.Errorf("proxy: publishing the persistent CA %s: %w", path, err)
	}
	// The link published the bundle; drop the temp directory entry
	// (the content lives on under path, mode 0600 with the inode).
	return ca, true, nil
}
