package enrich

import (
	"strings"
	"testing"
	"time"

	"github.com/homesnitch/homesnitch/internal/model"
)

func TestIPDomainCacheLRUAndExpiration(t *testing.T) {
	var nilCache *IPDomainCache
	nilCache.Record("8.8.8.8", "dns.google", time.Minute, time.Now())
	if got := nilCache.Lookup("8.8.8.8", time.Now()); got != "" {
		t.Fatalf("nil cache lookup = %q", got)
	}

	c := NewIPDomainCache(2)
	now := time.Unix(1_700_000_000, 0)

	// LAN / private / invalid IPs are never mapped.
	c.Record("192.168.1.50", "router.local", 5*time.Minute, now)
	c.Record("10.0.0.1", "gw.local", 5*time.Minute, now)
	c.Record("not-an-ip", "bad.local", 5*time.Minute, now)
	if got := c.Lookup("192.168.1.50", now); got != "" {
		t.Fatalf("private IP unexpectedly cached: %q", got)
	}

	// TTL < 60s is clamped to 60s.
	c.Record("203.0.113.10", "first.example", 5*time.Second, now)
	c.Record("203.0.113.20", "second.example", 2*time.Minute, now)
	// Touch first.example so second.example becomes the LRU victim.
	if got := c.Lookup("203.0.113.10", now.Add(30*time.Second)); got != "first.example" {
		t.Fatalf("lookup after 30s = %q, want first.example (clamped TTL)", got)
	}
	c.Record("2001:db8::99", "ipv6.example", 2*time.Minute, now)
	if got := c.Lookup("203.0.113.20", now); got != "" {
		t.Fatalf("LRU victim 203.0.113.20 not evicted: %q", got)
	}
	if got := c.Lookup("2001:db8::99", now); got != "ipv6.example" {
		t.Fatalf("IPv6 lookup = %q, want ipv6.example", got)
	}

	// Past clamped 60s TTL, first.example expires cleanly.
	if got := c.Lookup("203.0.113.10", now.Add(65*time.Second)); got != "" {
		t.Fatalf("expired IP still returned %q", got)
	}
}

func TestPlainDeviceSummaryIncludesDomainHint(t *testing.T) {
	dev := model.Device{
		PrimaryMAC:  "aa:bb:cc:dd:ee:01",
		CurrentIP:   "192.168.1.44",
		PolicyClass: model.ClassC,
		CustomName:  "Kitchen Hub",
	}
	sum := model.DeviceSummary{
		Device:      dev,
		BytesOut24h: 2048,
		BytesIn24h:  8192,
	}
	top := []model.Destination{
		{DstIP: "198.51.100.7", DstPort: 443, Country: "US", ASNOrg: "Cloud Co", Domain: "api.smart-hub.example", Bytes: 10240},
	}
	txt := PlainDeviceSummary(dev, sum, top)
	if !strings.Contains(txt, "api.smart-hub.example") {
		t.Fatalf("expected PlainDeviceSummary to include domain hint, got:\n%s", txt)
	}
}
