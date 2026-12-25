package proxy

import (
	"crypto/tls"
	"fmt"
	"net"
	"sync"
	"time"
)

// Per-host leaf certificate defaults (functional analysis §7.2:
// "per-host certificates (3 days, auto re-minted)").
const (
	// DefaultCertValidity is the leaf certificate lifetime: 3 days.
	DefaultCertValidity = 72 * time.Hour
	// DefaultCertRenewBefore re-mints a cached certificate once it is
	// within this window of expiring (auto re-minting).
	DefaultCertRenewBefore = 24 * time.Hour
	// DefaultCertCacheMax caps the per-host certificate cache: a
	// child contacting many unique hostnames must not grow the cache
	// (and the minting CPU) without bound. Once full, the least
	// recently used entry is evicted (re-minted on next use).
	DefaultCertCacheMax = 256
)

// CertMinter mints and caches per-host leaf certificates from the
// ephemeral CA. Certificates are held in memory only; the cache is
// capped (DefaultCertCacheMax entries, least-recently-used eviction)
// so a child cannot drive unbounded growth. A CertMinter is safe for
// concurrent use.
type CertMinter struct {
	ca          *CA
	mu          sync.Mutex
	cache       map[string]cachedLeaf
	maxCache    int
	validity    time.Duration
	renewBefore time.Duration
	now         func() time.Time
}

type cachedLeaf struct {
	cert     tls.Certificate
	expiry   time.Time
	lastUsed time.Time
}

// NewCertMinter returns a CertMinter with the default validity
// (DefaultCertValidity) and renewal window (DefaultCertRenewBefore).
func NewCertMinter(ca *CA) *CertMinter {
	return &CertMinter{
		ca:          ca,
		cache:       map[string]cachedLeaf{},
		maxCache:    DefaultCertCacheMax,
		validity:    DefaultCertValidity,
		renewBefore: DefaultCertRenewBefore,
		now:         time.Now,
	}
}

// Get returns the leaf certificate for host, minting it on first use
// and auto re-minting it once the cached certificate is within
// renewBefore of expiring.
func (m *CertMinter) Get(host string) (tls.Certificate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	if cached, ok := m.cache[host]; ok && now.Before(cached.expiry.Add(-m.renewBefore)) {
		cached.lastUsed = now
		m.cache[host] = cached
		return cached.cert, nil
	}
	if m.maxCache > 0 && len(m.cache) >= m.maxCache {
		m.evictLeastRecentlyUsed()
	}
	notBefore := now.Add(-clockSkew)
	notAfter := now.Add(m.validity)
	cert, err := m.ca.Issue(host, notBefore, notAfter)
	if err != nil {
		return tls.Certificate{}, err
	}
	m.cache[host] = cachedLeaf{cert: cert, expiry: notAfter, lastUsed: now}
	return cert, nil
}

// evictLeastRecentlyUsed removes the cached entry with the oldest
// lastUsed time (linear scan; the cache is capped small). Callers
// must hold m.mu.
func (m *CertMinter) evictLeastRecentlyUsed() {
	var oldestHost string
	var oldest time.Time
	first := true
	for host, cached := range m.cache {
		if first || cached.lastUsed.Before(oldest) {
			oldestHost, oldest, first = host, cached.lastUsed, false
		}
	}
	if !first {
		delete(m.cache, oldestHost)
	}
}

// Hostname returns the host part of a "host:port" address; a bare
// host (no port, e.g. "::1") is returned unchanged.
func Hostname(addr string) (string, error) {
	if addr == "" {
		return "", fmt.Errorf("proxy: empty address")
	}
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host, nil
	}
	return addr, nil
}
