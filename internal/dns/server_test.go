package dns

import (
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/homesnitch/homesnitch/internal/config"
	"github.com/homesnitch/homesnitch/internal/model"
	"github.com/homesnitch/homesnitch/internal/storage"
	mdns "github.com/miekg/dns"
)

type fakeUpstream struct {
	srv    *mdns.Server
	pc     net.PacketConn
	addr   string
	mu     sync.Mutex
	counts map[string]int
}

func startFakeUpstream(t *testing.T) *fakeUpstream {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeUpstream{pc: pc, addr: pc.LocalAddr().String(), counts: map[string]int{}}
	f.srv = &mdns.Server{PacketConn: pc, Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		q := r.Question[0]
		name := NormalizeDomain(q.Name)
		f.mu.Lock()
		f.counts[name]++
		f.mu.Unlock()
		m := new(mdns.Msg)
		m.SetReply(r)
		m.RecursionAvailable = true
		switch {
		case name == "nx.example.com":
			m.Rcode = mdns.RcodeNameError
			m.Ns = append(m.Ns, &mdns.SOA{
				Hdr:     mdns.RR_Header{Name: "example.com.", Rrtype: mdns.TypeSOA, Class: mdns.ClassINET, Ttl: 60},
				Ns:      "ns.example.com.",
				Mbox:    "hostmaster.example.com.",
				Serial:  1,
				Refresh: 60,
				Retry:   60,
				Expire:  600,
				Minttl:  60,
			})
		case q.Qtype == mdns.TypeA:
			m.Answer = append(m.Answer, &mdns.A{
				Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 300},
				A:   net.ParseIP("203.0.113.10").To4(),
			})
		}
		_ = w.WriteMsg(m)
	})}
	started := make(chan struct{})
	go func() {
		close(started)
		_ = f.srv.ActivateAndServe()
	}()
	<-started
	t.Cleanup(func() { _ = f.srv.Shutdown() })
	return f
}

func (f *fakeUpstream) count(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.counts[name]
}

func query(t *testing.T, addr, name string, qtype uint16) *mdns.Msg {
	t.Helper()
	m := new(mdns.Msg)
	m.SetQuestion(mdns.Fqdn(name), qtype)
	m.RecursionDesired = true
	c := &mdns.Client{Net: "udp", Timeout: 3 * time.Second}
	resp, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatalf("query %s: %v", name, err)
	}
	return resp
}

func answerA(t *testing.T, resp *mdns.Msg) string {
	t.Helper()
	for _, rr := range resp.Answer {
		if a, ok := rr.(*mdns.A); ok {
			return a.A.String()
		}
	}
	return ""
}

func waitForDNSLog(t *testing.T, store *storage.Store, deviceID, domain, action string) model.DNSLog {
	t.Helper()
	ctx := context.Background()
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		logs, err := store.RecentDNS(ctx, deviceID, 100)
		if err == nil {
			for _, l := range logs {
				if l.Domain == domain && l.Action == action {
					return l
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for DNS log %s %s %s", deviceID, domain, action)
	return model.DNSLog{}
}

func boolPtr(b bool) *bool { return &b }

func TestServerEndToEnd(t *testing.T) {
	ctx := context.Background()
	store, err := storage.OpenMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	dev, _, err := store.UpsertDiscovered(ctx, model.DiscoveryObservation{
		MAC: "aa:bb:cc:dd:ee:01", IP: "127.0.0.1", Hostname: "test-laptop", LastSeen: time.Now().Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "lists"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Cache file for the custom source; downloads are disabled in this test.
	if err := os.WriteFile(filepath.Join(dir, "lists", "fixture.txt"),
		[]byte("0.0.0.0 ads.example.com\n0.0.0.0 tracker.example.net\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	up := startFakeUpstream(t)
	var effectiveOverride func(model.Device) uint32
	srv, err := NewServer(Config{
		ListenAddr:   "127.0.0.1:0",
		DataDir:      dir,
		Upstreams:    []config.Upstream{{Network: "udp", Address: up.addr}},
		FetchEnabled: false,
		Logger:       log.New(io.Discard, "", 0),
		Sources:      []Source{{Name: "fixture", Category: "ads", Format: FormatHosts}},
		EffectiveFlags: func(d model.Device) uint32 {
			if effectiveOverride != nil {
				return effectiveOverride(d)
			}
			return d.ComputeManualFlags()
		},
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := srv.Shutdown(sctx); err != nil {
			t.Errorf("shutdown: %v", err)
		}
	}()
	addr := srv.Addr()
	if addr == "" {
		t.Fatal("server has no address")
	}

	// 1. Blocked domain: sinkholed, never forwarded.
	resp := query(t, addr, "ads.example.com", mdns.TypeA)
	if got := answerA(t, resp); got != "0.0.0.0" {
		t.Fatalf("blocked A answer = %q, want 0.0.0.0", got)
	}
	if n := up.count("ads.example.com"); n != 0 {
		t.Fatalf("blocked domain reached upstream %d times", n)
	}
	logRows := waitForDNSLog(t, store, dev.ID, "ads.example.com", "blocked")
	if logRows.Category != "ads" || logRows.QType != "A" {
		t.Fatalf("blocked log = %+v", logRows)
	}
	// AAAA sinkhole.
	resp = query(t, addr, "ads.example.com", mdns.TypeAAAA)
	foundAAAA := false
	for _, rr := range resp.Answer {
		if aaaa, ok := rr.(*mdns.AAAA); ok && aaaa.AAAA.Equal(net.IPv6zero) {
			foundAAAA = true
		}
	}
	if !foundAAAA {
		t.Fatalf("blocked AAAA answer missing ::, got %v", resp.Answer)
	}

	// 2. Allowed domain: upstream answer, cached for the second query.
	resp = query(t, addr, "clean.example.com", mdns.TypeA)
	if got := answerA(t, resp); got != "203.0.113.10" {
		t.Fatalf("allowed answer = %q", got)
	}
	resp = query(t, addr, "clean.example.com", mdns.TypeA)
	if got := answerA(t, resp); got != "203.0.113.10" {
		t.Fatalf("cached answer = %q", got)
	}
	if n := up.count("clean.example.com"); n != 1 {
		t.Fatalf("upstream saw %d queries, want 1 (second should be cached)", n)
	}
	cleanLog := waitForDNSLog(t, store, dev.ID, "clean.example.com", "allowed")
	if cleanLog.Category != "clean" {
		t.Fatalf("clean category = %q", cleanLog.Category)
	}
	// NXDOMAIN is forwarded and logged as allowed.
	resp = query(t, addr, "nx.example.com", mdns.TypeA)
	if resp.Rcode != mdns.RcodeNameError {
		t.Fatalf("nx rcode = %d", resp.Rcode)
	}
	waitForDNSLog(t, store, dev.ID, "nx.example.com", "allowed")

	// 3. Per-device allow override bypasses the blocklist.
	if err := store.AddDomainOverride(ctx, dev.ID, "ads.example.com", "allow"); err != nil {
		t.Fatal(err)
	}
	srv.InvalidateOverrides(dev.ID)
	resp = query(t, addr, "ads.example.com", mdns.TypeA)
	if got := answerA(t, resp); got != "203.0.113.10" {
		t.Fatalf("allow override answer = %q", got)
	}
	if n := up.count("ads.example.com"); n != 1 {
		t.Fatalf("allow override upstream count = %d, want 1", n)
	}
	allowLog := waitForDNSLog(t, store, dev.ID, "ads.example.com", "allowed")
	if allowLog.Category != "ads" {
		t.Fatalf("allow override category = %q, want ads", allowLog.Category)
	}

	// 4. Per-device block override blocks a normally allowed domain.
	if err := store.AddDomainOverride(ctx, dev.ID, "clean2.example.com", "block"); err != nil {
		t.Fatal(err)
	}
	srv.InvalidateOverrides(dev.ID)
	resp = query(t, addr, "clean2.example.com", mdns.TypeA)
	if got := answerA(t, resp); got != "0.0.0.0" {
		t.Fatalf("block override answer = %q", got)
	}
	if n := up.count("clean2.example.com"); n != 0 {
		t.Fatalf("blocked override reached upstream %d times", n)
	}
	manualLog := waitForDNSLog(t, store, dev.ID, "clean2.example.com", "blocked")
	if manualLog.Category != "manual" {
		t.Fatalf("manual block category = %q", manualLog.Category)
	}

	// 5. Active bypass window allows listed domains and logs them as bypassed.
	now := time.Now().Unix()
	if err := store.SetBypass(ctx, dev.ID, now+60); err != nil {
		t.Fatal(err)
	}
	srv.InvalidateIP("127.0.0.1")
	resp = query(t, addr, "tracker.example.net", mdns.TypeA)
	if got := answerA(t, resp); got != "203.0.113.10" {
		t.Fatalf("bypass answer = %q", got)
	}
	if n := up.count("tracker.example.net"); n != 1 {
		t.Fatalf("bypass upstream count = %d", n)
	}
	bypassLog := waitForDNSLog(t, store, dev.ID, "tracker.example.net", "bypassed")
	if bypassLog.Category != "ads" {
		t.Fatalf("bypass category = %q", bypassLog.Category)
	}
	// A manual block override still wins during a bypass window.
	resp = query(t, addr, "clean2.example.com", mdns.TypeA)
	if got := answerA(t, resp); got != "0.0.0.0" {
		t.Fatalf("manual block during bypass = %q, want sinkhole", got)
	}
	// Expired bypass blocks again.
	if err := store.SetBypass(ctx, dev.ID, now-1); err != nil {
		t.Fatal(err)
	}
	srv.InvalidateIP("127.0.0.1")
	resp = query(t, addr, "tracker.example.net", mdns.TypeA)
	if got := answerA(t, resp); got != "0.0.0.0" {
		t.Fatalf("post-bypass answer = %q, want sinkhole", got)
	}
	waitForDNSLog(t, store, dev.ID, "tracker.example.net", "blocked")

	// 6. Quarantine blocks everything, including allow-overridden domains.
	if _, err := store.UpdateDevicePolicy(ctx, dev.ID, model.PolicyPatch{IsQuarantined: boolPtr(true)}); err != nil {
		t.Fatal(err)
	}
	srv.InvalidateIP("127.0.0.1")
	resp = query(t, addr, "anything.example.com", mdns.TypeA)
	if got := answerA(t, resp); got != "0.0.0.0" {
		t.Fatalf("quarantine answer = %q", got)
	}
	qlog := waitForDNSLog(t, store, dev.ID, "anything.example.com", "blocked")
	if qlog.Category != "quarantine" {
		t.Fatalf("quarantine category = %q", qlog.Category)
	}
	if n := up.count("anything.example.com"); n != 0 {
		t.Fatalf("quarantined query reached upstream %d times", n)
	}
	// EffectiveFlags callback (schedule quarantine) is honored too.
	if _, err := store.UpdateDevicePolicy(ctx, dev.ID, model.PolicyPatch{IsQuarantined: boolPtr(false)}); err != nil {
		t.Fatal(err)
	}
	effectiveOverride = func(model.Device) uint32 { return model.FlagDropAll }
	srv.InvalidateIP("127.0.0.1")
	resp = query(t, addr, "scheduled.example.com", mdns.TypeA)
	if got := answerA(t, resp); got != "0.0.0.0" {
		t.Fatalf("scheduled quarantine answer = %q", got)
	}
	slog := waitForDNSLog(t, store, dev.ID, "scheduled.example.com", "blocked")
	if slog.Category != "quarantine" {
		t.Fatalf("scheduled quarantine category = %q", slog.Category)
	}

	stats := srv.Stats()
	if stats.TotalQueries == 0 || stats.Blocked == 0 || stats.Bypassed == 0 || stats.Allowed == 0 {
		t.Fatalf("stats = %+v", stats)
	}
	if stats.Rules < len(BuiltinTelemetryRules())+2 {
		t.Fatalf("rules = %d", stats.Rules)
	}
}

func TestServerWritesLogsOnShutdown(t *testing.T) {
	ctx := context.Background()
	store, err := storage.OpenMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	dev, _, err := store.UpsertDiscovered(ctx, model.DiscoveryObservation{
		MAC: "aa:bb:cc:dd:ee:02", IP: "127.0.0.1", Hostname: "shutdown-test", LastSeen: time.Now().Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	up := startFakeUpstream(t)
	srv, err := NewServer(Config{
		ListenAddr:   "127.0.0.1:0",
		DataDir:      t.TempDir(),
		Upstreams:    []config.Upstream{{Network: "udp", Address: up.addr}},
		FetchEnabled: false,
		Logger:       log.New(io.Discard, "", 0),
		Sources:      []Source{},
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	resp := query(t, srv.Addr(), "shutdown.example.com", mdns.TypeA)
	if got := answerA(t, resp); got != "203.0.113.10" {
		t.Fatalf("answer = %q", got)
	}
	sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	logs, err := store.RecentDNS(ctx, dev.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, l := range logs {
		if l.Domain == "shutdown.example.com" && l.Action == "allowed" {
			found = true
		}
	}
	if !found {
		t.Fatalf("log not flushed on shutdown: %v", logs)
	}
	if srv.Stats().DroppedLogs != 0 {
		t.Fatalf("dropped logs = %d", srv.Stats().DroppedLogs)
	}
	// Second shutdown must be a harmless no-op.
	if err := srv.Shutdown(sctx); err != nil {
		t.Fatalf("second shutdown: %v", err)
	}
}

func TestCacheRespectsTTL(t *testing.T) {
	c := NewCache(2)
	now := time.Unix(1_800_000_000, 0)
	msg := new(mdns.Msg)
	msg.SetQuestion("cache.example.", mdns.TypeA)
	msg.Response = true
	msg.Answer = append(msg.Answer, &mdns.A{
		Hdr: mdns.RR_Header{Name: "cache.example.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 120},
		A:   net.ParseIP("198.51.100.7").To4(),
	})
	c.Put("cache.example", mdns.TypeA, msg, 30*time.Second, now)

	got, ok := c.Get("cache.example.", mdns.TypeA, now.Add(10*time.Second))
	if !ok {
		t.Fatal("expected cache hit at +10s")
	}
	if got.Answer[0].Header().Ttl != 20 {
		t.Fatalf("cached TTL = %d, want 20 remaining seconds", got.Answer[0].Header().Ttl)
	}
	// Mutating the returned copy must not corrupt the cache.
	got.Answer[0].Header().Ttl = 999
	got2, ok := c.Get("CACHE.EXAMPLE", mdns.TypeA, now.Add(11*time.Second))
	if !ok || got2.Answer[0].Header().Ttl != 19 {
		t.Fatalf("cache entry mutated through copy: %+v", got2)
	}
	if _, ok := c.Get("cache.example", mdns.TypeA, now.Add(31*time.Second)); ok {
		t.Fatal("expected cache miss after TTL expiry")
	}
	hits, misses, _ := c.Stats()
	if hits != 2 || misses != 1 {
		t.Fatalf("hits/misses = %d/%d", hits, misses)
	}
	// Zero or negative TTL is never cached.
	c.Put("zero.example", mdns.TypeA, msg, 0, now)
	if _, ok := c.Get("zero.example", mdns.TypeA, now); ok {
		t.Fatal("zero-TTL entry was cached")
	}
	// Eviction keeps the cache bounded.
	for i := 0; i < 20; i++ {
		name := "fill" + strings.Repeat("x", i%5) + ".example"
		c.Put(name, mdns.TypeA, msg, time.Minute, now.Add(time.Duration(i)*time.Second))
	}
	_, _, size := c.Stats()
	if size > 2 {
		t.Fatalf("cache size = %d exceeds max 2", size)
	}
}

func TestUpstreamTCPFallbackOnTruncation(t *testing.T) {
	// Serve UDP that replies with TC=1 and TCP with the full answer on the
	// same port.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		_ = pc.Close()
		t.Skipf("could not bind TCP on the same test port: %v", err)
	}
	tcpQueries := make(chan string, 4)
	udpSrv := &mdns.Server{PacketConn: pc, Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(r)
		m.Truncated = true
		_ = w.WriteMsg(m)
	})}
	tcpSrv := &mdns.Server{Listener: ln, Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		select {
		case tcpQueries <- NormalizeDomain(r.Question[0].Name):
		default:
		}
		m := new(mdns.Msg)
		m.SetReply(r)
		m.Answer = append(m.Answer, &mdns.A{
			Hdr: mdns.RR_Header{Name: r.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
			A:   net.ParseIP("192.0.2.55").To4(),
		})
		_ = w.WriteMsg(m)
	})}
	go func() { _ = udpSrv.ActivateAndServe() }()
	go func() { _ = tcpSrv.ActivateAndServe() }()
	defer func() {
		_ = udpSrv.Shutdown()
		_ = tcpSrv.Shutdown()
	}()

	store, err := storage.OpenMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	up := startFakeUpstream(t)
	_ = up
	srv, err := NewServer(Config{
		ListenAddr:   "127.0.0.1:0",
		DataDir:      t.TempDir(),
		Upstreams:    []config.Upstream{{Network: "udp", Address: addr}},
		FetchEnabled: false,
		Logger:       log.New(io.Discard, "", 0),
		Sources:      []Source{},
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	// Wait briefly for the fake upstream servers to start accepting.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		conn, derr := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if derr == nil {
			_ = conn.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	reply, err := exchangeOne(func() *mdns.Msg {
		m := new(mdns.Msg)
		m.SetQuestion("large.example.", mdns.TypeA)
		m.RecursionDesired = true
		return m
	}(), config.Upstream{Network: "udp", Address: addr})
	if err != nil {
		t.Fatalf("exchangeOne: %v", err)
	}
	if len(reply.Answer) != 1 || answerA(t, reply) != "192.0.2.55" {
		t.Fatalf("TCP fallback reply = %v", reply.Answer)
	}
	select {
	case name := <-tcpQueries:
		if name != "large.example" {
			t.Fatalf("TCP query name = %q", name)
		}
	case <-time.After(time.Second):
		t.Fatal("no TCP retry observed after truncated UDP answer")
	}
	_ = srv
}

func TestServerCNAMECloakCanaryAndDoHUpstream(t *testing.T) {
	ctx := context.Background()
	store, err := storage.OpenMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	dev, _, err := store.UpsertDiscovered(ctx, model.DiscoveryObservation{
		MAC: "aa:bb:cc:dd:ee:09", IP: "127.0.0.1", Hostname: "cloak-client", LastSeen: time.Now().Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Fake DoH upstream returning a CNAME cloak for metrics.example.com -> track.badtracker.example
	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var q mdns.Msg
		if err := q.Unpack(raw); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp := new(mdns.Msg)
		resp.SetReply(&q)
		resp.RecursionAvailable = true
		name := NormalizeDomain(q.Question[0].Name)
		if name == "metrics.shop.example" {
			resp.Answer = append(resp.Answer,
				&mdns.CNAME{
					Hdr:    mdns.RR_Header{Name: q.Question[0].Name, Rrtype: mdns.TypeCNAME, Class: mdns.ClassINET, Ttl: 60},
					Target: "trk.google-analytics.com.",
				},
				&mdns.A{
					Hdr: mdns.RR_Header{Name: "trk.google-analytics.com.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
					A:   net.ParseIP("198.51.100.42").To4(),
				},
			)
		} else if q.Question[0].Qtype == mdns.TypeA {
			resp.Answer = append(resp.Answer, &mdns.A{
				Hdr: mdns.RR_Header{Name: q.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
				A:   net.ParseIP("203.0.113.88").To4(),
			})
		}
		wire, _ := resp.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(wire)
	}))
	defer dohSrv.Close()

	upstreams, err := config.Upstreams(dohSrv.URL)
	if err != nil || len(upstreams) != 1 || !upstreams[0].HTTPS {
		t.Fatalf("config.Upstreams DoH = %+v err=%v", upstreams, err)
	}
	anomalyCh := make(chan string, 4)
	srv, err := NewServer(Config{
		ListenAddr:   "127.0.0.1:0",
		DataDir:      t.TempDir(),
		Upstreams:    upstreams,
		FetchEnabled: false,
		Logger:       log.New(io.Discard, "", 0),
		Sources:      []Source{},
		OnDNSAnomaly: func(_ model.Device, domain, reason string) {
			anomalyCh <- domain + ":" + reason
		},
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer srv.Shutdown(context.Background())

	// 1. Clean domain resolves over DoH upstream.
	resp := query(t, srv.Addr(), "clean-doh.example", mdns.TypeA)
	if got := answerA(t, resp); got != "203.0.113.88" {
		t.Fatalf("DoH upstream answer = %q", got)
	}

	// 2. CNAME-cloaked tracker is caught and sinkholed.
	resp = query(t, srv.Addr(), "metrics.shop.example", mdns.TypeA)
	if got := answerA(t, resp); got != "0.0.0.0" {
		t.Fatalf("CNAME-cloaked answer = %q, want 0.0.0.0", got)
	}
	l := waitForDNSLog(t, store, dev.ID, "metrics.shop.example", "blocked")
	if l.Category != "cname-cloak" {
		t.Fatalf("CNAME cloak category = %q, want cname-cloak", l.Category)
	}
	select {
	case msg := <-anomalyCh:
		if !strings.Contains(msg, "CNAME cloak") {
			t.Fatalf("unexpected anomaly msg: %q", msg)
		}
	case <-time.After(time.Second):
		t.Fatal("OnDNSAnomaly not called for CNAME cloak")
	}

	// 3. Browser DoH canary receives NXDOMAIN.
	resp = query(t, srv.Addr(), "use-application-dns.net", mdns.TypeA)
	if resp.Rcode != mdns.RcodeNameError {
		t.Fatalf("canary rcode = %d, want NXDOMAIN", resp.Rcode)
	}
}

func TestServerBlocksListedDomainsForUndiscoveredClientIP(t *testing.T) {
	ctx := context.Background()
	store, err := storage.OpenMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	up := startFakeUpstream(t)
	srv, err := NewServer(Config{
		ListenAddr:   "127.0.0.1:0",
		DataDir:      t.TempDir(),
		Upstreams:    []config.Upstream{{Network: "udp", Address: up.addr}},
		FetchEnabled: false,
		Logger:       log.New(io.Discard, "", 0),
		Sources:      []Source{},
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer srv.Shutdown(context.Background())

	// Client 127.0.0.1 has NO device row yet, yet sinkhole + canary still protect it.
	for _, dom := range []string{"app-measurement.com", "doubleclick.net", "metrics.google-analytics.com"} {
		resp := query(t, srv.Addr(), dom, mdns.TypeA)
		if got := answerA(t, resp); got != "0.0.0.0" {
			t.Fatalf("undiscovered client query %q = %q, want 0.0.0.0", dom, got)
		}
		if n := up.count(dom); n != 0 {
			t.Fatalf("blocked query %q leaked to upstream (%d)", dom, n)
		}
	}
	canary := query(t, srv.Addr(), "use-application-dns.net", mdns.TypeA)
	if canary.Rcode != mdns.RcodeNameError {
		t.Fatalf("undiscovered client canary rcode = %d, want NXDOMAIN", canary.Rcode)
	}
	clean := query(t, srv.Addr(), "clean.example.org", mdns.TypeA)
	if got := answerA(t, clean); got != "203.0.113.10" {
		t.Fatalf("clean query for undiscovered client = %q, want 203.0.113.10", got)
	}
	st := srv.Stats()
	if st.Blocked < 3 || st.Allowed < 1 || st.TotalQueries < 4 {
		t.Fatalf("unexpected DNS stats: %+v", st)
	}
}
