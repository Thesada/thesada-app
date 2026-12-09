package service

import (
	"testing"
	"time"
)

func TestTrendMetricCache_FreshEntryHitsUntilTheTTL(t *testing.T) {
	var c trendMetricCache
	now := time.Now()
	_, gen, ok := c.get("a", now)
	if ok {
		t.Fatal("empty cache answered a hit")
	}
	c.put("a", gen, map[string]struct{}{"temp": {}}, now)
	m, _, ok := c.get("a", now.Add(trendMetricsTTL-time.Millisecond))
	if _, watched := m["temp"]; !ok || !watched {
		t.Fatalf("fresh entry: ok=%v metrics=%v", ok, m)
	}
	if _, _, ok := c.get("a", now.Add(trendMetricsTTL)); ok {
		t.Fatal("entry still trusted at the TTL")
	}
	if _, _, ok := c.get("b", now); ok {
		t.Fatal("tenant b answered from tenant a's entry")
	}
}

func TestTrendMetricCache_DropForgetsTheTenant(t *testing.T) {
	var c trendMetricCache
	now := time.Now()
	_, gen, _ := c.get("a", now)
	c.put("a", gen, nil, now)
	_, gen, _ = c.get("b", now)
	c.put("b", gen, nil, now)
	c.drop("a")
	if _, _, ok := c.get("a", now); ok {
		t.Fatal("dropped tenant still cached")
	}
	if _, _, ok := c.get("b", now); !ok {
		t.Fatal("drop of a also dropped b")
	}
}

// A load that began before a rule write must not store what it read.
func TestTrendMetricCache_LoadOverlappingAWriteIsNotStored(t *testing.T) {
	var c trendMetricCache
	now := time.Now()
	_, gen, _ := c.get("a", now)
	c.drop("a")
	c.put("a", gen, nil, now)
	if _, _, ok := c.get("a", now); ok {
		t.Fatal("a load older than the rule write was stored")
	}
	_, gen, _ = c.get("a", now)
	c.put("a", gen, nil, now)
	if _, _, ok := c.get("a", now); !ok {
		t.Fatal("a load after the write was not stored")
	}
}

// A rule write in one tenant leaves loads in every other tenant cacheable,
// also for a tenant with no entry yet.
func TestTrendMetricCache_DropInOneTenantKeepsOtherLoads(t *testing.T) {
	var c trendMetricCache
	now := time.Now()
	_, gen, _ := c.get("b", now)
	c.drop("a")
	c.put("b", gen, nil, now)
	if _, _, ok := c.get("b", now); !ok {
		t.Fatal("tenant a's rule write discarded tenant b's load")
	}
	_, gen, _ = c.get("a", now)
	c.drop("a")
	c.drop("a")
	c.put("a", gen, nil, now)
	if _, _, ok := c.get("a", now); ok {
		t.Fatal("a load older than two rule writes was stored")
	}
}
