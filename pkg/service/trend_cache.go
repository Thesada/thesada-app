package service

import (
	"sync"
	"time"
)

// trendMetricsTTL bounds how long a tenant's rule metrics are trusted. Rule writes
// through AlertService drop the entry at once, the TTL covers writes made elsewhere.
const trendMetricsTTL = time.Minute

var trendClock = time.Now

// trendMetricCache maps a tenant to the metrics its enabled trend rules watch, so a
// reading no rule can match costs no database round trip.
type trendMetricCache struct {
	mu      sync.Mutex
	gen     uint64 // bumped by every drop, so a load that overlapped a rule write is not stored
	entries map[string]trendMetricEntry
}

type trendMetricEntry struct {
	metrics map[string]struct{}
	at      time.Time
}

// get returns the tenant's metrics while the entry is fresh, and the generation a load must hand to put.
// in: tenant, now. out: metrics, generation, ok.
func (c *trendMetricCache) get(tenant string, now time.Time) (map[string]struct{}, uint64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[tenant]
	if !ok || now.Sub(e.at) >= trendMetricsTTL {
		return nil, c.gen, false
	}
	return e.metrics, c.gen, true
}

// put stores a load unless a rule write dropped an entry since its get.
// in: tenant, generation from get, metrics, load time. out: none.
func (c *trendMetricCache) put(tenant string, gen uint64, metrics map[string]struct{}, at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if gen != c.gen {
		return
	}
	if c.entries == nil {
		c.entries = make(map[string]trendMetricEntry)
	}
	c.entries[tenant] = trendMetricEntry{metrics: metrics, at: at}
}

// drop forgets the tenant. Rule writes call it once committed, so no load can store the state before.
// in: tenant. out: none.
func (c *trendMetricCache) drop(tenant string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	delete(c.entries, tenant)
}
