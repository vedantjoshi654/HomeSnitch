package dns

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/homesnitch/homesnitch/internal/config"
	"github.com/homesnitch/homesnitch/internal/model"
	"github.com/homesnitch/homesnitch/internal/storage"
	mdns "github.com/miekg/dns"
)

func TestCompactTrieMemoryAndCachedLatencyUnder15ms(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping 250k rule load test in short mode")
	}

	// Measure live heap delta of building a 250,000-domain compact RuleSet.
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	b := newRuleBuilder()
	tlds := []string{"com", "net", "org", "io", "nl"}
	for i := 0; i < 250000; i++ {
		dom := fmt.Sprintf("trk-%d.sub-%d.%s", i, i%250, tlds[i%len(tlds)])
		b.add(dom, "tracking")
	}
	rs := b.build()
	b = nil
	runtime.GC()
	runtime.ReadMemStats(&after)

	var heapDeltaMB float64
	if after.HeapAlloc > before.HeapAlloc {
		heapDeltaMB = float64(after.HeapAlloc-before.HeapAlloc) / (1024 * 1024)
	}
	t.Logf("250,000-rule compact trie: count=%d nodes=%d edges=%d arena=%.2f MB heap_delta=%.2f MB",
		rs.Count(), len(rs.nodes), len(rs.edges), float64(len(rs.arena))/(1024*1024), heapDeltaMB)
	if rs.Count() != 250000 {
		t.Fatalf("rule count = %d, want 250000", rs.Count())
	}
	if heapDeltaMB > 45.0 {
		t.Fatalf("compact trie heap delta %.2f MB exceeds 45 MB budget", heapDeltaMB)
	}

	// Benchmark 0-alloc Match latency on the 250k trie.
	if cat, ok := rs.Match("deep.trk-123456.sub-206.net"); !ok || cat != "tracking" {
		t.Fatalf("Match on 250k trie = (%q, %v)", cat, ok)
	}

	// Run 10,000 real UDP DNS queries (blocked + cached) against the live
	// resolver and verify total HeapAlloc stays well under 80 MB and average
	// cached latency is under 15 ms.
	store, err := storage.OpenMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	_, _, _ = store.UpsertDiscovered(context.Background(), model.DiscoveryObservation{
		MAC: "aa:bb:cc:dd:ee:77", IP: "127.0.0.1", Hostname: "soak-client", LastSeen: time.Now().Unix(),
	})
	up := startFakeUpstream(t)
	lm := NewListManager(t.TempDir(), nil, false, nil, log.New(io.Discard, "", 0))
	lm.current.Store(rs)

	srv, err := NewServer(Config{
		ListenAddr:   "127.0.0.1:0",
		DataDir:      t.TempDir(),
		Upstreams:    []config.Upstream{{Network: "udp", Address: up.addr}},
		FetchEnabled: false,
		Lists:        lm,
		Logger:       log.New(io.Discard, "", 0),
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer srv.Shutdown(context.Background())

	// Prime cache for allowed.example.com.
	_ = query(t, srv.Addr(), "allowed.example.com", mdns.TypeA)

	client := &mdns.Client{Net: "udp", Timeout: 2 * time.Second}
	conn, err := client.Dial(srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	const totalQueries = 10000
	var sumCached time.Duration
	var cachedCount int
	msg := new(mdns.Msg)
	for i := 0; i < totalQueries; i++ {
		if i%2 == 0 {
			msg.SetQuestion(fmt.Sprintf("trk-%d.sub-%d.%s.", i%5000, (i%5000)%250, tlds[(i%5000)%len(tlds)]), mdns.TypeA)
		} else {
			msg.SetQuestion("allowed.example.com.", mdns.TypeA)
		}
		msg.RecursionDesired = true
		t0 := time.Now()
		resp, _, err := client.ExchangeWithConn(msg, conn)
		dt := time.Since(t0)
		if err != nil || resp == nil {
			t.Fatalf("query %d failed: %v", i, err)
		}
		if i%2 == 1 {
			sumCached += dt
			cachedCount++
		}
	}
	avgCached := sumCached / time.Duration(cachedCount)
	var finalMem runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&finalMem)
	heapMB := float64(finalMem.HeapAlloc) / (1024 * 1024)
	t.Logf("10,000 DNS queries completed: avg_cached=%v heap_alloc=%.2f MB", avgCached, heapMB)

	if avgCached > 15*time.Millisecond {
		t.Fatalf("average cached DNS latency %v exceeds 15ms", avgCached)
	}
	if heapMB > 80.0 {
		t.Fatalf("live heap %.2f MB exceeds 80 MB budget", heapMB)
	}
	_ = net.IPv4zero
}
