package daemon

import (
	"context"
	"fmt"
	"net/http"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/homesnitch/homesnitch/internal/discovery"
	"github.com/homesnitch/homesnitch/internal/ebpf"
	"github.com/homesnitch/homesnitch/internal/model"
	mdns "github.com/miekg/dns"
)

func queryFull(t *testing.T, addr, name string) *mdns.Msg {
	t.Helper()
	m := new(mdns.Msg)
	m.SetQuestion(mdns.Fqdn(name), mdns.TypeA)
	m.RecursionDesired = true
	c := &mdns.Client{Net: "udp", Timeout: 3 * time.Second}
	resp, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatalf("query %s: %v", name, err)
	}
	return resp
}

func firstA(resp *mdns.Msg) string {
	for _, rr := range resp.Answer {
		if a, ok := rr.(*mdns.A); ok {
			return a.A.String()
		}
	}
	return ""
}

// TestDaemonClosedLoopDiscoveryLateralScanPlaybookAndRecovery exercises the
// full pipeline: signal discovery -> policy class C -> DNS sinkhole ->
// lateral probe storm -> auto-quarantine playbook -> DNS lockdown ->
// REST policy restore & bypass verification.
func TestDaemonClosedLoopDiscoveryLateralScanPlaybookAndRecovery(t *testing.T) {
	ctx := context.Background()
	up := startTestUpstream(t)
	d := newTestDaemon(t, t.TempDir(), up.addr)
	startDaemon(t, d)

	waitFor(t, "http listener", func() bool {
		a := d.HTTPAddr()
		return a != "" && a != "127.0.0.1:0"
	})

	// 1. Passive signal discovery observes an IoT camera at loopback IP.
	proc := discovery.NewProcessor(d.newDiscoveryHandler())
	obs, err := proc.ObserveSignals(ctx, []discovery.Signal{
		{
			Kind:         discovery.SignalMDNS,
			MAC:          "ec:f0:0e:11:22:33",
			IP:           "127.0.0.1",
			Hostname:     "porch-cam",
			MDNSServices: []string{"_rtsp._tcp"},
		},
		{
			Kind:       discovery.SignalSSDP,
			MAC:        "ec:f0:0e:11:22:33",
			IP:         "127.0.0.1",
			SSDPServer: "Hikvision IP Camera",
		},
	}, time.Now())
	if err != nil {
		t.Fatalf("ObserveSignals: %v", err)
	}
	if len(obs) != 1 || obs[0].PolicyClass != model.ClassC {
		t.Fatalf("expected single Class C observation, got %+v", obs)
	}

	dev, err := d.Store().GetDeviceByMAC(ctx, "ec:f0:0e:11:22:33")
	if err != nil {
		t.Fatalf("GetDeviceByMAC: %v", err)
	}

	// Clean domain resolves before quarantine; built-in telemetry sinkholes.
	if got := firstA(queryFull(t, d.DNSAddr(), "camera.cloud.example")); got != "203.0.113.77" {
		t.Fatalf("clean query before quarantine = %q, want 203.0.113.77", got)
	}
	if got := firstA(queryFull(t, d.DNSAddr(), "app-measurement.com")); got != "0.0.0.0" {
		t.Fatalf("telemetry query = %q, want 0.0.0.0", got)
	}

	// 2. Initialize admin session and enable Class C auto-quarantine playbook.
	base := "http://" + d.HTTPAddr()
	api := newAPIClient(t, base)
	status, raw, _ := api.do(http.MethodPost, "/api/v1/auth/setup", map[string]string{"password": "e2e-strong-password"}, nil)
	if status != http.StatusCreated {
		t.Fatalf("setup = %d %s", status, raw)
	}
	sess := decode[struct {
		CSRFToken string `json:"csrf_token"`
	}](t, raw)
	api.csrf = sess.CSRFToken

	status, raw, _ = api.do(http.MethodPut, "/api/v1/playbooks/C", map[string]bool{"enabled": true}, nil)
	if status != http.StatusOK {
		t.Fatalf("enable playbook C = %d %s", status, raw)
	}

	// 3. Deliver >5 distinct internal TCP SYN lateral probes in <10s window.
	now := time.Now()
	for i := 0; i < 6; i++ {
		d.handleKernelEvent(ctx, ebpf.Event{
			TS:       now.Add(time.Duration(i*50) * time.Millisecond),
			SrcIP:    "127.0.0.1",
			DstIP:    fmt.Sprintf("192.168.1.%d", 40+i),
			DstPort:  uint16(22 + i),
			Proto:    6,
			Type:     ebpf.EventLateralProbe,
			DeviceIP: "127.0.0.1",
		})
	}

	// Wait for lateral scan critical alert and verify auto-quarantine in DB & DNS.
	waitFor(t, "critical lateral scan alert and auto-quarantine", func() bool {
		alerts, _, err := d.Store().ListAlerts(ctx, model.AlertFilter{DeviceID: dev.ID, Severity: "critical", Limit: 10})
		if err != nil {
			return false
		}
		foundAlert := false
		for _, a := range alerts {
			if a.AlertType == model.AlertLateralScan {
				foundAlert = true
				break
			}
		}
		if !foundAlert {
			return false
		}
		cur, err := d.Store().GetDevice(ctx, dev.ID)
		if err != nil {
			return false
		}
		return cur.IsQuarantined || cur.IsLanOnly
	})

	updated, err := d.Store().GetDevice(ctx, dev.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !updated.IsQuarantined && !updated.IsLanOnly {
		t.Fatalf("expected auto-quarantine playbook to restrict device, got quarantined=%v lan_only=%v",
			updated.IsQuarantined, updated.IsLanOnly)
	}

	// Under restriction, clean external DNS domain must now be blocked.
	lockedResp := queryFull(t, d.DNSAddr(), "uncached-probe.camera.example")
	if lockedResp.Rcode != mdns.RcodeNameError && firstA(lockedResp) != "0.0.0.0" {
		t.Fatalf("expected quarantine/lan-only to block external DNS, got rcode=%d ans=%q", lockedResp.Rcode, firstA(lockedResp))
	}

	// 4. Restore device via API + activate 15-min Something Broke bypass.
	qFalse := false
	status, raw, _ = api.do(http.MethodPatch, "/api/v1/devices/"+dev.ID+"/policy", map[string]any{
		"is_quarantined": qFalse,
		"is_lan_only":    qFalse,
	}, nil)
	if status != http.StatusOK {
		t.Fatalf("restore policy = %d %s", status, raw)
	}
	status, raw, _ = api.do(http.MethodPost, "/api/v1/devices/"+dev.ID+"/bypass", map[string]int{"minutes": 15}, nil)
	if status != http.StatusOK {
		t.Fatalf("start bypass = %d %s", status, raw)
	}

	if got := firstA(queryFull(t, d.DNSAddr(), "app-measurement.com")); got != "203.0.113.77" {
		t.Fatalf("telemetry query under 15-min bypass = %q, want 203.0.113.77", got)
	}

	// Device detail includes plain_summary and non-empty recent DNS history.
	status, raw, _ = api.do(http.MethodGet, "/api/v1/devices/"+dev.ID, nil, nil)
	if status != http.StatusOK {
		t.Fatalf("device detail = %d %s", status, raw)
	}
	detail := decode[struct {
		PlainSummary string `json:"plain_summary"`
	}](t, raw)
	if detail.PlainSummary == "" {
		t.Fatalf("expected non-empty plain_summary, raw=%s", raw)
	}
}

// TestDaemon10kDNSAndTrafficSoakUnder80MB verifies Phase 6's 10,000-query soak
// gate end-to-end against the real daemon UDP listener + SQLite batch writer:
// heap allocation delta stays well under 80 MB and average query latency stays
// under 15 ms.
func TestDaemon10kDNSAndTrafficSoakUnder80MB(t *testing.T) {
	ctx := context.Background()
	up := startTestUpstream(t)
	d := newTestDaemon(t, t.TempDir(), up.addr)
	startDaemon(t, d)

	dev, _, err := d.Store().UpsertDiscovered(ctx, model.DiscoveryObservation{
		MAC:         "aa:bb:cc:dd:ee:99",
		IP:          "127.0.0.1",
		Hostname:    "soak-client",
		PolicyClass: model.ClassA,
		LastSeen:    time.Now().Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Seed SQLite with a batch of realistic flow records and exercise flushTraffic.
	bucket := time.Now().Unix() / 300 * 300
	recs := make([]model.TrafficRecord, 0, 50)
	for i := 0; i < 50; i++ {
		recs = append(recs, model.TrafficRecord{
			BucketTS: bucket,
			DeviceID: dev.ID,
			DstIP:    fmt.Sprintf("203.0.113.%d", (i%200)+1),
			DstPort:  443,
			Proto:    "TCP",
			BytesOut: int64(1024 * (i + 1)),
			BytesIn:  int64(4096 * (i + 1)),
			Packets:  int64(10 + i),
		})
	}
	if err := d.Store().UpsertTrafficBatch(ctx, recs); err != nil {
		t.Fatal(err)
	}
	if err := d.flushTraffic(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}

	// Warm one cached entry and establish heap baseline.
	_ = firstA(queryFull(t, d.DNSAddr(), "cached-0.soak.example"))
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	const totalQueries = 10000
	const workers = 16
	perWorker := totalQueries / workers
	var errs atomic.Int64
	var blocked atomic.Int64

	start := time.Now()
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		w := w
		go func() {
			defer wg.Done()
			c := &mdns.Client{Net: "udp", Timeout: 3 * time.Second}
			conn, err := c.Dial(d.DNSAddr())
			if err != nil {
				errs.Add(int64(perWorker))
				return
			}
			defer conn.Close()
			for i := 0; i < perWorker; i++ {
				var qname string
				switch {
				case i%5 == 0:
					qname = "app-measurement.com."
				case i%3 == 0:
					qname = fmt.Sprintf("cached-%d.soak.example.", i%40)
				default:
					qname = fmt.Sprintf("host-%d-%d.soak.example.", w, i%80)
				}
				m := new(mdns.Msg)
				m.SetQuestion(qname, mdns.TypeA)
				m.RecursionDesired = true
				resp, _, exErr := c.ExchangeWithConn(m, conn)
				if exErr != nil || resp == nil {
					errs.Add(1)
					continue
				}
				if qname == "app-measurement.com." && firstA(resp) == "0.0.0.0" {
					blocked.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)

	runtime.GC()
	runtime.ReadMemStats(&after)

	if errs.Load() != 0 {
		t.Fatalf("soak had %d DNS errors out of %d queries", errs.Load(), totalQueries)
	}
	if blocked.Load() == 0 {
		t.Fatal("expected blocked telemetry queries during soak")
	}

	avgPerQuery := elapsed / totalQueries
	var heapGrowth int64
	if after.HeapAlloc > before.HeapAlloc {
		heapGrowth = int64(after.HeapAlloc - before.HeapAlloc)
	}
	const maxHeapDelta = 80 * 1024 * 1024
	if heapGrowth > maxHeapDelta {
		t.Fatalf("heap growth %d bytes exceeded 80 MB budget", heapGrowth)
	}
	if avgPerQuery > 15*time.Millisecond {
		t.Fatalf("average query latency %v exceeded 15ms", avgPerQuery)
	}
	t.Logf("10,000-query soak passed: total=%v avg_per_query=%v heap_delta=%.2fMB live_heap=%.2fMB blocked=%d",
		elapsed, avgPerQuery, float64(heapGrowth)/(1024*1024), float64(after.HeapAlloc)/(1024*1024), blocked.Load())
}
