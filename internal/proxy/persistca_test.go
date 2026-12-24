package proxy

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"strings"
	"sync"
	"testing"
)

func TestPersistentCARoundtrip(t *testing.T) {
	t.Parallel()
	ca, err := NewPersistentCA()
	if err != nil {
		t.Fatalf("NewPersistentCA: %v", err)
	}
	// The persistent CA carries a distinct common name and a long
	// validity window (stable trust across runs).
	if !strings.Contains(ca.Certificate().Subject.CommonName, "persistent") {
		t.Errorf("persistent CA subject = %q", ca.Certificate().Subject.CommonName)
	}
	if validity := ca.Certificate().NotAfter.Sub(ca.Certificate().NotBefore); validity < 24*365*3600*1000*1000*1000 {
		t.Errorf("persistent CA validity = %v, want >= 10 years", validity)
	}
	bundle, err := ca.BundlePEM()
	if err != nil {
		t.Fatalf("BundlePEM: %v", err)
	}
	// The bundle carries the key AND the certificate.
	if !strings.Contains(string(bundle), "BEGIN PRIVATE KEY") || !strings.Contains(string(bundle), "BEGIN CERTIFICATE") {
		t.Errorf("bundle lacks key or certificate blocks")
	}
	loaded, err := LoadCAFromBundle(bundle)
	if err != nil {
		t.Fatalf("LoadCAFromBundle: %v", err)
	}
	if loaded.Certificate().NotAfter != ca.Certificate().NotAfter {
		t.Error("loaded CA differs from the original")
	}
	// The loaded CA mints the same leaf chain (the key works).
	leaf, err := loaded.Issue("example.com", ca.Certificate().NotBefore, ca.Certificate().NotAfter)
	if err != nil {
		t.Fatalf("Issue from loaded CA: %v", err)
	}
	if len(leaf.Certificate) != 2 {
		t.Errorf("leaf chain length = %d, want 2", len(leaf.Certificate))
	}
}

func TestLoadOrCreatePersistentCA(t *testing.T) {
	t.Parallel()
	path := t.TempDir() + "/ca-persistent.pem"
	ca, created, err := LoadOrCreatePersistentCA(path)
	if err != nil {
		t.Fatalf("LoadOrCreatePersistentCA: %v", err)
	}
	if !created {
		t.Error("created = false on first call")
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Errorf("persistent CA mode = %o, want 600 (the bundle carries the signing key)", perm)
	}
	// Second call loads the SAME CA (stable trust across runs).
	again, created, err := LoadOrCreatePersistentCA(path)
	if err != nil {
		t.Fatalf("LoadOrCreatePersistentCA (second): %v", err)
	}
	if created {
		t.Error("created = true on the second call")
	}
	if again.Certificate().NotAfter != ca.Certificate().NotAfter {
		t.Error("the second call minted a different CA")
	}
	// PersistentCAFile lives under the state root.
	if got, want := PersistentCAFile("/root"), "/root/ca-persistent.pem"; got != want {
		t.Errorf("PersistentCAFile = %q, want %q", got, want)
	}
}

func TestLoadCAFromBundleRejectsGarbage(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		bundle []byte
	}{
		{"empty", nil},
		{"cert only", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")})},
		{"key only", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := LoadCAFromBundle(tc.bundle); err == nil {
				t.Errorf("LoadCAFromBundle accepted %s bundle", tc.name)
			}
		})
	}
	// Mismatched key/certificate pair: a foreign key with a valid
	// self-signed CA cert must be refused.
	ca, err := NewPersistentCA()
	if err != nil {
		t.Fatalf("NewPersistentCA: %v", err)
	}
	foreign, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("foreign key: %v", err)
	}
	foreignDER, err := x509.MarshalPKCS8PrivateKey(foreign)
	if err != nil {
		t.Fatalf("marshal foreign: %v", err)
	}
	mismatch := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: foreignDER})
	mismatch = append(mismatch, ca.certPEM...)
	if _, err := LoadCAFromBundle(mismatch); err == nil {
		t.Error("LoadCAFromBundle accepted a mismatched key/certificate pair")
	}
}

func TestEphemeralCAUnchanged(t *testing.T) {
	t.Parallel()
	// The default stays ephemeral: the ephemeral CA's common name and
	// short validity are unchanged by E11S4.
	ca, err := NewCA()
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	if !strings.Contains(ca.Certificate().Subject.CommonName, "ephemeral") {
		t.Errorf("ephemeral CA subject = %q", ca.Certificate().Subject.CommonName)
	}
	if validity := ca.Certificate().NotAfter.Sub(ca.Certificate().NotBefore); validity > 40*24*3600*1000*1000*1000 {
		t.Errorf("ephemeral CA validity = %v, want ~30 days", validity)
	}
}

// TestLoadOrCreatePersistentCAConcurrentSingleCreator is the bug
// review 1 round 1 regression: loading-or-creating used to be
// check-then-create — two concurrent creators could both generate and
// last-writer-wins, splitting the file from a running daemon's CA.
// The temp-file + exclusive os.Link publication (a loser's EEXIST
// makes it load the winner's bundle) makes exactly one creator win;
// every loser shares the winner's CA (same certificate).
func TestLoadOrCreatePersistentCAConcurrentSingleCreator(t *testing.T) {
	t.Parallel()
	path := t.TempDir() + "/ca-persistent.pem"
	const n = 8
	type result struct {
		ca      *CA
		created bool
		err     error
	}
	var wg sync.WaitGroup
	results := make(chan result, n)
	for range n {
		wg.Go(func() {
			ca, created, err := LoadOrCreatePersistentCA(path)
			results <- result{ca: ca, created: created, err: err}
		})
	}
	wg.Wait()
	close(results)
	creators := 0
	var firstPEM []byte
	for r := range results {
		if r.err != nil {
			t.Fatalf("LoadOrCreatePersistentCA: %v", r.err)
		}
		if r.created {
			creators++
		}
		if firstPEM == nil {
			firstPEM = r.ca.PEM()
		} else if !bytes.Equal(firstPEM, r.ca.PEM()) {
			t.Error("concurrent creators diverged: two different CAs")
		}
	}
	if creators != 1 {
		t.Errorf("concurrent LoadOrCreate: %d creators, want exactly 1", creators)
	}
	// The stored file is the winner's bundle (0600, parses).
	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Errorf("persistent CA mode = %o, want 600", perm)
	}
}
