package proxy

import (
	"testing"
)

func TestCertMinterCacheCap(t *testing.T) {
	t.Parallel()
	// Regression (bug review 1, LOW): the per-host certificate cache
	// was unbounded — a child contacting many unique hostnames drove
	// unbounded map growth and minting. The cache is now capped with
	// least-recently-used eviction.
	ca, err := NewCA()
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	m := NewCertMinter(ca)
	m.maxCache = 2

	c1, err := m.Get("a.example.com")
	if err != nil {
		t.Fatalf("Get a: %v", err)
	}
	if _, err := m.Get("b.example.com"); err != nil {
		t.Fatalf("Get b: %v", err)
	}
	// Touch b so a is the least recently used entry.
	if _, err := m.Get("b.example.com"); err != nil {
		t.Fatalf("Get b again: %v", err)
	}
	// The third host evicts a.
	c3, err := m.Get("c.example.com")
	if err != nil {
		t.Fatalf("Get c: %v", err)
	}
	if len(m.cache) > 2 {
		t.Errorf("cache size = %d, want at most the cap (2)", len(m.cache))
	}
	if _, ok := m.cache["a.example.com"]; ok {
		t.Error("the least recently used entry was not evicted")
	}
	// b and c stay cached.
	again, err := m.Get("c.example.com")
	if err != nil {
		t.Fatalf("Get c again: %v", err)
	}
	if string(again.Certificate[0]) != string(c3.Certificate[0]) {
		t.Error("cached certificate was not returned")
	}
	if _, err := m.Get("b.example.com"); err != nil {
		t.Fatalf("Get b: %v", err)
	}
	// a is re-minted after eviction (a fresh certificate, not the
	// evicted one).
	reA, err := m.Get("a.example.com")
	if err != nil {
		t.Fatalf("Get a after eviction: %v", err)
	}
	if string(reA.Certificate[0]) == string(c1.Certificate[0]) {
		t.Error("expected a re-minted certificate for the evicted host")
	}
}

func TestCertMinterDefaultCacheCap(t *testing.T) {
	t.Parallel()
	ca, err := NewCA()
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	m := NewCertMinter(ca)
	if m.maxCache != DefaultCertCacheMax {
		t.Errorf("maxCache = %d, want DefaultCertCacheMax (%d)", m.maxCache, DefaultCertCacheMax)
	}
}
