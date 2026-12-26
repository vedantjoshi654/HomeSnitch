package enrich

import (
	"container/list"
	"net"
	"sync"
	"time"
)

type dnsIPItem struct {
	ip      string
	domain  string
	expires time.Time
}

// IPDomainCache maintains a bounded O(1) LRU mapping from resolved external IPs
// to the most recently queried domain name so flow records and TopDestinations
// display human-readable hostnames alongside GeoIP/ASN data.
type IPDomainCache struct {
	mu    sync.Mutex
	max   int
	order *list.List
	items map[string]*list.Element
}

// NewIPDomainCache allocates a reverse-DNS flow correlation cache.
func NewIPDomainCache(max int) *IPDomainCache {
	if max <= 0 {
		max = 16384
	}
	return &IPDomainCache{
		max:   max,
		order: list.New(),
		items: make(map[string]*list.Element, 256),
	}
}

// Record stores an IP -> domain mapping valid for ttl.
func (c *IPDomainCache) Record(ipStr, domain string, ttl time.Duration, now time.Time) {
	if c == nil || ipStr == "" || domain == "" {
		return
	}
	ip := net.ParseIP(ipStr)
	if ip == nil || isLANIP(ip) {
		return
	}
	if ttl < 60*time.Second {
		ttl = 60 * time.Second
	}
	if ttl > 24*time.Hour {
		ttl = 24 * time.Hour
	}
	if now.IsZero() {
		now = time.Now()
	}
	key := ip.String()
	exp := now.Add(ttl)

	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		it := el.Value.(*dnsIPItem)
		it.domain = domain
		it.expires = exp
		c.order.MoveToFront(el)
		return
	}
	for len(c.items) >= c.max {
		back := c.order.Back()
		if back == nil {
			break
		}
		old := back.Value.(*dnsIPItem)
		delete(c.items, old.ip)
		c.order.Remove(back)
	}
	el := c.order.PushFront(&dnsIPItem{ip: key, domain: domain, expires: exp})
	c.items[key] = el
}

// Lookup returns the cached domain for ipStr, or "" if absent/expired.
func (c *IPDomainCache) Lookup(ipStr string, now time.Time) string {
	if c == nil || ipStr == "" {
		return ""
	}
	if now.IsZero() {
		now = time.Now()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[ipStr]
	if !ok {
		return ""
	}
	it := el.Value.(*dnsIPItem)
	if now.After(it.expires) {
		delete(c.items, ipStr)
		c.order.Remove(el)
		return ""
	}
	c.order.MoveToFront(el)
	return it.domain
}
