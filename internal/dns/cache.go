package dns

import (
	"container/list"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type cacheEntry struct {
	key     string
	msg     *dns.Msg
	expires time.Time
}

// Cache is a bounded O(1) LRU + TTL cache for upstream DNS replies.
type Cache struct {
	mu      sync.Mutex
	entries map[string]*list.Element
	order   *list.List
	max     int
	hits    uint64
	misses  uint64
}

// NewCache creates a cache with at most max entries (default 10,000).
func NewCache(max int) *Cache {
	if max <= 0 {
		max = 10000
	}
	return &Cache{
		entries: make(map[string]*list.Element, 256),
		order:   list.New(),
		max:     max,
	}
}

func cacheKey(name string, qtype uint16) string {
	return NormalizeDomain(name) + "|" + dns.TypeToString[qtype]
}

// Get returns a deep copy of a live cached reply in O(1) time.
func (c *Cache) Get(name string, qtype uint16, now time.Time) (*dns.Msg, bool) {
	key := cacheKey(name, qtype)
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.entries[key]
	if !ok {
		c.misses++
		return nil, false
	}
	e := el.Value.(*cacheEntry)
	if !now.Before(e.expires) {
		delete(c.entries, key)
		c.order.Remove(el)
		c.misses++
		return nil, false
	}
	c.hits++
	c.order.MoveToFront(el)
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

// Put stores a reply for ttl seconds in O(1) amortized time.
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
	if el, ok := c.entries[key]; ok {
		e := el.Value.(*cacheEntry)
		e.msg = cp
		e.expires = now.Add(ttl)
		c.order.MoveToFront(el)
		return
	}
	for len(c.entries) >= c.max {
		back := c.order.Back()
		if back == nil {
			break
		}
		old := back.Value.(*cacheEntry)
		delete(c.entries, old.key)
		c.order.Remove(back)
	}
	el := c.order.PushFront(&cacheEntry{key: key, msg: cp, expires: now.Add(ttl)})
	c.entries[key] = el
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
	c.entries = make(map[string]*list.Element, 256)
	c.order.Init()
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
// responses use the SOA minimum or 30 seconds.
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
