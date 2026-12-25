package daemon

import (
	"context"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/homesnitch/homesnitch/internal/config"
	"github.com/homesnitch/homesnitch/internal/ebpf"
	"github.com/homesnitch/homesnitch/internal/model"
	mdns "github.com/miekg/dns"
)

// testUpstream is a tiny local resolver that answers every A query with
// 203.0.113.77 so daemon tests never depend on the internet.
type testUpstream struct {
	pc   net.PacketConn
	addr string
	mu   sync.Mutex
	seen map[string]int
}

func startTestUpstream(t *testing.T) *testUpstream {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u := &testUpstream{pc: pc, addr: pc.LocalAddr().String(), seen: map[string]int{}}
	srv := &mdns.Server{PacketConn: pc, Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		q := r.Question[0]
		name := mdns.Fqdn(q.Name)
		if len(name) > 1 {
			name = name[:len(name)-1]
		}
		u.mu.Lock()
		u.seen[name]++
		u.mu.Unlock()
		m := new(mdns.Msg)
		m.SetReply(r)
		m.RecursionAvailable = true
		if q.Qtype == mdns.TypeA {
			m.Answer = append(m.Answer, &mdns.A{
				Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
				A:   net.ParseIP("203.0.113.77").To4(),
			})
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return u
}

func (u *testUpstream) count(name string) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.seen[name]
}

func queryA(t *testing.T, addr, name string) string {
	t.Helper()
	m := new(mdns.Msg)
	m.SetQuestion(mdns.Fqdn(name), mdns.TypeA)
	m.RecursionDesired = true
	c := &mdns.Client{Net: "udp", Timeout: 3 * time.Second}
	resp, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatalf("query %s: %v", name, err)
	}
	for _, rr := range resp.Answer {
		if a, ok := rr.(*mdns.A); ok {
			return a.A.String()
		}
	}
	return ""
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(40 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func newTestDaemon(t *testing.T, dir, upstreamAddr string) *Daemon {
	t.Helper()
	cfg := config.Default()
	cfg.Iface = "loopback"
	cfg.DataDir = dir
	cfg.HTTPAddr = "127.0.0.1:0"
	cfg.DNSAddr = "127.0.0.1:0"
	cfg.UpstreamDNS = upstreamAddr
	cfg.NoEBPF = true
	cfg.NoListFetch = true
	d, err := New(context.Background(), Options{Config: cfg, Version: "test", Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func startDaemon(t *testing.T, d *Daemon) (context.CancelFunc, <-chan error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	waitFor(t, "dns listener", d.DNSListening)
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(6 * time.Second):
			t.Error("daemon did not stop within 6s")
		}
		_ = d.Close()
	})
	return cancel, done
}

func TestDaemonDNSListPolicyAndAlerts(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	// Install real MaxMind test databases in <data>/geoip so enrichment is
	// exercised through the daemon on real .mmdb lookup code.
	geo := filepath.Join(dir, "geoip")
	if err := os.MkdirAll(geo, 0o755); err != nil {
		t.Fatal(err)
	}
	for src, dst := range map[string]string{
		"GeoLite2-City.mmdb": "GeoIP2-City-Test.mmdb",
		"GeoLite2-ASN.mmdb":  "GeoLite2-ASN-Test.mmdb",
	} {
		b, err := os.ReadFile(filepath.Join("..", "enrich", "testdata", dst))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(geo, src), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	up := startTestUpstream(t)
	d := newTestDaemon(t, dir, up.addr)
	startDaemon(t, d)

	// DNS attribution device at the loopback client address.
	dev, _, err := d.Store().UpsertDiscovered(ctx, model.DiscoveryObservation{
		MAC: "aa:bb:cc:dd:ee:30", IP: "127.0.0.1", Hostname: "dns-client", PolicyClass: model.ClassD, LastSeen: time.Now().Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	// Second device for datapath policy sync (not the host IP).
	polDev, _, err := d.Store().UpsertDiscovered(ctx, model.DiscoveryObservation{
		MAC: "aa:bb:cc:dd:ee:31", IP: "10.99.0.7", Hostname: "iot-plug", PolicyClass: model.ClassD, LastSeen: time.Now().Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	addr := d.DNSAddr()
	if addr == "" || !d.DNSListening() {
		t.Fatalf("dns not listening: addr=%q listening=%v err=%v", addr, d.DNSListening(), d.DNSError())
	}

	// 1. Built-in telemetry seed is sinkholed without any download and logged.
	if got := queryA(t, addr, "www.google-analytics.com"); got != "0.0.0.0" {
		t.Fatalf("telemetry answer = %q, want 0.0.0.0", got)
	}
	if n := up.count("www.google-analytics.com"); n != 0 {
		t.Fatalf("blocked telemetry reached upstream %d times", n)
	}
	waitFor(t, "blocked telemetry DNS log", func() bool {
		logs, err := d.Store().RecentDNS(ctx, dev.ID, 20)
		if err != nil {
			return false
		}
		for _, l := range logs {
			if l.Domain == "www.google-analytics.com" && l.Action == "blocked" && l.Category == "telemetry" {
				return true
			}
		}
		return false
	})

	// 2. Allowed domain is answered by the upstream and logged as clean.
	if got := queryA(t, addr, "clean.example.test"); got != "203.0.113.77" {
		t.Fatalf("clean answer = %q, want 203.0.113.77", got)
	}
	waitFor(t, "allowed DNS log", func() bool {
		logs, _ := d.Store().RecentDNS(ctx, dev.ID, 20)
		for _, l := range logs {
			if l.Domain == "clean.example.test" && l.Action == "allowed" && l.Category == "clean" {
				return true
			}
		}
		return false
	})

	// 3. DoH endpoint lookup raises one external_dns alert (de-duplicated).
	if got := queryA(t, addr, "dns.google"); got != "203.0.113.77" {
		t.Fatalf("dns.google answer = %q", got)
	}
	waitFor(t, "external_dns alert", func() bool {
		alerts, _, err := d.Store().ListAlerts(ctx, model.AlertFilter{DeviceID: dev.ID, Limit: 50})
		if err != nil {
			return false
		}
		for _, a := range alerts {
			if a.AlertType == model.AlertExternalDNS && a.Metadata["channel"] == "doh" && a.Metadata["domain"] == "dns.google" {
				return true
			}
		}
		return false
	})
	// A second DoH lookup within the hour does not create another alert.
	if got := queryA(t, addr, "cloudflare-dns.com"); got != "203.0.113.77" {
		t.Fatalf("cloudflare-dns.com answer = %q", got)
	}
	_ = queryA(t, addr, "dns.quad9.net")
	time.Sleep(250 * time.Millisecond)
	alerts, _, err := d.Store().ListAlerts(ctx, model.AlertFilter{DeviceID: dev.ID, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	extCount := 0
	for _, a := range alerts {
		if a.AlertType == model.AlertExternalDNS {
			extCount++
		}
	}
	if extCount != 1 {
		t.Fatalf("external_dns alerts = %d, want 1 (hourly de-dupe)", extCount)
	}

	// 4. Quarantine blocks everything via DNS.
	q := true
	if _, err := d.Store().UpdateDevicePolicy(ctx, dev.ID, model.PolicyPatch{IsQuarantined: &q}); err != nil {
		t.Fatal(err)
	}
	d.DNSServer().InvalidateIP("127.0.0.1")
	if got := queryA(t, addr, "clean.example.test"); got != "0.0.0.0" {
		t.Fatalf("quarantined answer = %q, want 0.0.0.0", got)
	}
	waitFor(t, "quarantine DNS log", func() bool {
		logs, _ := d.Store().RecentDNS(ctx, dev.ID, 30)
		for _, l := range logs {
			if l.Domain == "clean.example.test" && l.Action == "blocked" && l.Category == "quarantine" {
				return true
			}
		}
		return false
	})

	// 5. An active schedule of the device's class quarantines it through the
	// DNS policy callback even with manual quarantine switched off.
	q = false
	if _, err := d.Store().UpdateDevicePolicy(ctx, dev.ID, model.PolicyPatch{IsQuarantined: &q}); err != nil {
		t.Fatal(err)
	}
	d.DNSServer().InvalidateIP("127.0.0.1")
	if got := queryA(t, addr, "clean.example.test"); got != "203.0.113.77" {
		t.Fatalf("unquarantined answer = %q, want upstream answer", got)
	}
	sched, err := d.Store().CreateSchedule(ctx, model.Schedule{
		Name: "Test quarantine", TargetType: "class", TargetID: "D", Action: "quarantine",
		StartHHMM: "00:00", EndHHMM: "00:00", DaysMask: 127, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	// syncPolicies reloads schedules and pushes effective flags for the other
	// Class D device to the datapath.
	d.syncPolicies(ctx)
	noop, ok := d.Datapath().(*ebpf.NoopDatapath)
	if !ok {
		t.Fatalf("datapath type = %T, want *ebpf.NoopDatapath", d.Datapath())
	}
	if got := noop.Policies["10.99.0.7"]; got&model.FlagDropAll == 0 {
		t.Fatalf("policies = %v, want DropAll for 10.99.0.7", noop.Policies)
	}
	d.DNSServer().InvalidateIP("127.0.0.1")
	if got := queryA(t, addr, "clean.example.test"); got != "0.0.0.0" {
		t.Fatalf("schedule-quarantined answer = %q, want sinkhole", got)
	}
	waitFor(t, "schedule quarantine DNS log", func() bool {
		logs, _ := d.Store().RecentDNS(ctx, dev.ID, 40)
		n := 0
		for _, l := range logs {
			if l.Domain == "clean.example.test" && l.Action == "blocked" && l.Category == "quarantine" {
				n++
			}
		}
		return n >= 2
	})
	eff := d.effectiveFlags(polDev, time.Now())
	if eff&model.FlagDropAll == 0 {
		t.Fatalf("effective flags = 0x%x, want DropAll set", eff)
	}
	// Deleting the schedule removes the restriction on the next sync.
	if err := d.Store().DeleteSchedule(ctx, sched.ID); err != nil {
		t.Fatal(err)
	}
	d.syncPolicies(ctx)
	if got := noop.Policies["10.99.0.7"]; got&model.FlagDropAll != 0 {
		t.Fatalf("DropAll still present after schedule deletion: 0x%x", got)
	}
	if got := d.effectiveFlags(polDev, time.Now()); got&model.FlagDropAll != 0 {
		t.Fatalf("effective still has DropAll after schedule deletion: 0x%x", got)
	}
	d.DNSServer().InvalidateIP("127.0.0.1")
	if got := queryA(t, addr, "clean.example.test"); got != "203.0.113.77" {
		t.Fatalf("post-schedule answer = %q, want upstream answer", got)
	}

	// 6. GeoIP enrichment works through the daemon with real .mmdb files.
	cases := []struct{ ip, country, org string }{
		{"81.2.69.142", "GB", ""},
		{"1.128.0.1", "", "Telstra Pty Ltd"},
		{"192.168.1.50", "LAN", "Local network"},
		{"198.51.100.9", "", ""},
	}
	for _, tc := range cases {
		rec := model.TrafficRecord{DstIP: tc.ip}
		d.enrichTraffic(&rec)
		if rec.Country != tc.country || rec.ASNOrg != tc.org {
			t.Errorf("enrichTraffic(%s) = (%q, %q), want (%q, %q)", tc.ip, rec.Country, rec.ASNOrg, tc.country, tc.org)
		}
	}

	// 7. DNS counters moved.
	st := d.DNSServer().Stats()
	if st.TotalQueries == 0 || st.Blocked == 0 || st.Allowed == 0 || st.Rules == 0 {
		t.Fatalf("dns stats = %+v", st)
	}
	if info := d.Info(); info["dns_listening"] != true || info["dns_addr"] != addr {
		t.Fatalf("info = %v", info)
	}
}

func TestEnrichTrafficWithoutDatabases(t *testing.T) {
	up := startTestUpstream(t)
	d := newTestDaemon(t, t.TempDir(), up.addr)
	defer d.Close()
	rec := model.TrafficRecord{DstIP: "8.8.8.8"}
	d.enrichTraffic(&rec)
	if rec.Country != "" || rec.ASNOrg != "" {
		t.Fatalf("no-db public enrich = (%q, %q), want empty so storage records Unresolved", rec.Country, rec.ASNOrg)
	}
	rec = model.TrafficRecord{DstIP: "10.0.0.5"}
	d.enrichTraffic(&rec)
	if rec.Country != "LAN" || rec.ASNOrg != "Local network" {
		t.Fatalf("private enrich = (%q, %q)", rec.Country, rec.ASNOrg)
	}
}
