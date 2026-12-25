package dns

import (
	"sync"
	"time"

	"github.com/miekg/dns"
)

type cacheEntry struct {
	msg      *dns.Msg
	inserted time.Time
	expires  time.Time
}

// Cache is a bounded TTL cache for upstream DNS replies.
type Cache struct {
	mu      sync.Mutex
	entries map[string]cacheEntry
	max     int
	hits    uint64
	misses  uint64
}

// NewCache creates a cache with at most max entries.
func NewCache(max int) *Cache {
	if max <= 0 {
		max = 4096
	}
	return &Cache{entries: make(map[string]cacheEntry, 256), max: max}
}

func cacheKey(name string, qtype uint16) string {
	return NormalizeDomain(name) + "|" + dns.TypeToString[qtype]
}

// Get returns a deep copy of a live cached reply.
func (c *Cache) Get(name string, qtype uint16, now time.Time) (*dns.Msg, bool) {
	key := cacheKey(name, qtype)
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if !ok {
		c.misses++
		return nil, false
	}
	if !now.Before(e.expires) {
		delete(c.entries, key)
		c.misses++
		return nil, false
	}
	c.hits++
	// Rewrite TTLs to the remaining cache lifetime so clients do not keep
	// stale answers longer than the upstream allowed.
	remaining := uint32(e.expires.Sub(now).Seconds())
	if remaining == 0 {
		remaining = 1
	}
	msg := e.msg.Copy()
	clampTTL(msg, remaining)
	return msg, true
}

// Put stores a reply for ttl seconds. Only positive TTLs are cached.
func (c *Cache) Put(name string, qtype uint16, msg *dns.Msg, ttl time.Duration, now time.Time) {
	if msg == nil || ttl <= 0 {
		return
	}
	if ttl > time.Hour {
		ttl = time.Hour
	}
	cp := msg.Copy()
	cp.Id = 0
	key := cacheKey(name, qtype)
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= c.max {
		c.evictLocked(now)
	}
	c.entries[key] = cacheEntry{msg: cp, inserted: now, expires: now.Add(ttl)}
}

func (c *Cache) evictLocked(now time.Time) {
	// Drop expired entries first.
	for k, e := range c.entries {
		if !now.Before(e.expires) {
			delete(c.entries, k)
		}
	}
	if len(c.entries) < c.max {
		return
	}
	// Still full: drop the oldest ~10% to avoid O(n) eviction per insert.
	drop := c.max / 10
	if drop < 1 {
		drop = 1
	}
	type kv struct {
		k string
		t time.Time
	}
	items := make([]kv, 0, len(c.entries))
	for k, e := range c.entries {
		items = append(items, kv{k, e.inserted})
	}
	for i := 0; i < len(items) && drop > 0; i++ {
		oldest := i
		for j := i + 1; j < len(items); j++ {
			if items[j].t.Before(items[oldest].t) {
				oldest = j
			}
		}
		items[i], items[oldest] = items[oldest], items[i]
		delete(c.entries, items[i].k)
		drop--
	}
}

// Stats returns cache hit/miss counters and the current entry count.
func (c *Cache) Stats() (hits, misses uint64, size int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits, c.misses, len(c.entries)
}

// Clear removes every cached entry.
func (c *Cache) Clear() {
	c.mu.Lock()
	c.entries = make(map[string]cacheEntry, 256)
	c.mu.Unlock()
}

// clampTTL caps every answer/authority/additional record TTL at max seconds.
func clampTTL(msg *dns.Msg, max uint32) {
	for _, section := range [][]dns.RR{msg.Answer, msg.Ns, msg.Extra} {
		for _, rr := range section {
			h := rr.Header()
			if h.Rrtype == dns.TypeOPT {
				continue
			}
			if ttl := h.Ttl; ttl > max {
				h.Ttl = max
			}
		}
	}
}

// answerTTL picks the cache lifetime from the smallest answer TTL. NXDOMAIN
// responses use the SOA minimum or 60 seconds.
func answerTTL(msg *dns.Msg, now time.Time) time.Duration {
	if msg == nil {
		return 0
	}
	if msg.Rcode == dns.RcodeNameError {
		for _, rr := range msg.Ns {
			if soa, ok := rr.(*dns.SOA); ok && soa.Hdr.Ttl > 0 {
				return clampDuration(time.Duration(soa.Hdr.Ttl) * time.Second)
			}
		}
		return 30 * time.Second
	}
	if msg.Rcode != dns.RcodeSuccess {
		return 0
	}
	var min uint32
	seen := false
	for _, rr := range msg.Answer {
		h := rr.Header()
		if h.Rrtype == dns.TypeOPT {
			continue
		}
		if !seen || h.Ttl < min {
			min = h.Ttl
			seen = true
		}
	}
	if !seen || min == 0 {
		return 0 // zero-TTL answers are intentionally not cached
	}
	return clampDuration(time.Duration(min) * time.Second)
}

func clampDuration(d time.Duration) time.Duration {
	if d < 5*time.Second {
		return 5 * time.Second
	}
	if d > time.Hour {
		return time.Hour
	}
	return d
}
