package anomaly

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/homesnitch/homesnitch/internal/model"
	"github.com/homesnitch/homesnitch/internal/policy"
	"github.com/homesnitch/homesnitch/internal/storage"
)

func TestLateralScanTriggersAlertAndAutoQuarantine(t *testing.T) {
	ctx := context.Background()
	store, err := storage.OpenMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	cam, _, err := store.UpsertDiscovered(ctx, model.DiscoveryObservation{
		MAC: "aa:bb:cc:11:22:33", IP: "192.168.1.60", Hostname: "porch-cam",
		PolicyClass: model.ClassC, LastSeen: time.Now().Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetPlaybook(ctx, model.ClassC, true); err != nil {
		t.Fatal(err)
	}
	pol := policy.NewEngine(store, time.Now)

	var mu sync.Mutex
	var alerts []model.Alert
	var changed int
	det := NewDetector(store, pol, func(_ context.Context, a model.Alert) {
		mu.Lock()
		alerts = append(alerts, a)
		mu.Unlock()
	}, func(context.Context) {
		mu.Lock()
		changed++
		mu.Unlock()
	})

	base := time.Unix(1_800_000_000, 0)
	// First 5 distinct probes stay below threshold (> 5).
	for i := 1; i <= 5; i++ {
		if det.RecordLateralProbe(ctx, cam, "192.168.1.10", uint16(20+i), base.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("probe %d triggered early", i)
		}
	}
	// 6th distinct probe inside 10s triggers critical alert + auto-quarantine.
	if !det.RecordLateralProbe(ctx, cam, "192.168.1.11", 22, base.Add(6*time.Second)) {
		t.Fatal("6th distinct probe inside 10s did not trigger")
	}
	mu.Lock()
	if len(alerts) != 1 || alerts[0].AlertType != model.AlertLateralScan || alerts[0].Severity != "critical" {
		t.Fatalf("alerts = %+v", alerts)
	}
	if alerts[0].Metadata["auto_quarantined"] != true || changed != 1 {
		t.Fatalf("expected auto_quarantine=true and changed=1, got meta=%+v changed=%d", alerts[0].Metadata, changed)
	}
	mu.Unlock()

	updated, err := store.GetDevice(ctx, cam.ID)
	if err != nil || !updated.IsQuarantined {
		t.Fatalf("device not quarantined in store: %+v err=%v", updated, err)
	}

	// Class A devices should not trigger the IoT/guest lateral scan alert.
	laptop := model.Device{ID: "laptop-1", PolicyClass: model.ClassA, Hostname: "macbook"}
	for i := 1; i <= 8; i++ {
		if det.RecordLateralProbe(ctx, laptop, "192.168.1.20", uint16(100+i), base.Add(time.Duration(i)*time.Second)) {
			t.Fatal("Class A device triggered lateral scan")
		}
	}
}

func TestBeaconingPeriodicVsJitter(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	var alerts []model.Alert
	det := NewDetector(nil, nil, func(_ context.Context, a model.Alert) {
		mu.Lock()
		alerts = append(alerts, a)
		mu.Unlock()
	}, nil)

	dev := model.Device{ID: "dev-beacon", Hostname: "smart-plug", PolicyClass: model.ClassC}
	start := time.Unix(1_800_000_000, 0)

	// 12 samples spaced strictly every 30s -> CV == 0 -> alerts.
	for i := 0; i < 12; i++ {
		det.RecordFlowSample(ctx, dev, "203.0.113.50", 443, start.Add(time.Duration(i)*30*time.Second))
	}
	mu.Lock()
	if len(alerts) != 1 || alerts[0].AlertType != model.AlertBeaconing {
		t.Fatalf("periodic beaconing alerts = %+v, want 1", alerts)
	}
	mu.Unlock()

	// High-jitter flow (irregular intervals) must NOT trigger beaconing.
	jitter := []int{0, 12, 57, 68, 140, 155, 290, 310, 420, 435, 610, 625, 790}
	for _, s := range jitter {
		if det.RecordFlowSample(ctx, dev, "203.0.113.99", 443, start.Add(time.Duration(s)*time.Second)) {
			t.Fatal("high-jitter flow triggered false positive beaconing")
		}
	}
	// NTP port 123 and private IPs must be ignored.
	for i := 0; i < 15; i++ {
		if det.RecordFlowSample(ctx, dev, "203.0.113.77", 123, start.Add(time.Duration(i)*30*time.Second)) {
			t.Fatal("NTP port 123 triggered beaconing")
		}
		if det.RecordFlowSample(ctx, dev, "192.168.1.1", 443, start.Add(time.Duration(i)*30*time.Second)) {
			t.Fatal("LAN IP triggered beaconing")
		}
	}
}

func TestUploadSpikeAndNewCountryBaseline(t *testing.T) {
	ctx := context.Background()
	store, err := storage.OpenMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := time.Unix(1_800_000_000, 0)
	curHour := now.Unix() - (now.Unix() % 3600)

	// Device created 72h ago (passes 24h & 48h history gates).
	cam, _, err := store.UpsertDiscovered(ctx, model.DiscoveryObservation{
		MAC: "aa:bb:cc:33:44:55", IP: "192.168.1.77", Hostname: "indoor-cam",
		PolicyClass: model.ClassC, FirstSeen: now.Unix() - 72*3600, LastSeen: now.Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Seed 48 hours of normal ~1 MB/hr outbound traffic to US (and roll up).
	var batch []model.TrafficRecord
	for h := 48; h >= 1; h-- {
		ts := curHour - int64(h)*3600
		batch = append(batch, model.TrafficRecord{
			BucketTS: ts, DeviceID: cam.ID, DstIP: "198.51.100.10", DstPort: 443, Proto: "TCP",
			Country: "US", ASNOrg: "Cloud Host", BytesOut: 1024 * 1024, BytesIn: 512 * 1024, Packets: 100,
		})
	}
	// Seed current hour: 40 MB upload spike to a brand-new country RU with 500 packets.
	batch = append(batch, model.TrafficRecord{
		BucketTS: curHour, DeviceID: cam.ID, DstIP: "203.0.113.200", DstPort: 443, Proto: "TCP",
		Country: "RU", ASNOrg: "Mystery ASN", BytesOut: 40 * 1024 * 1024, BytesIn: 1000, Packets: 500,
	})
	if err := store.UpsertTrafficBatch(ctx, batch); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RollupAndPrune(ctx, now.Unix()); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var alerts []model.Alert
	det := NewDetector(store, nil, func(_ context.Context, a model.Alert) {
		mu.Lock()
		alerts = append(alerts, a)
		mu.Unlock()
	}, nil)
	if err := det.EvaluatePeriodic(ctx, now); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	var gotSpike, gotCountry bool
	for _, a := range alerts {
		if a.AlertType == model.AlertUploadSpike {
			gotSpike = true
		}
		if a.AlertType == model.AlertNewCountry && a.Metadata["country_code"] == "RU" {
			gotCountry = true
		}
	}
	if !gotSpike || !gotCountry {
		t.Fatalf("expected upload_spike and new_country(RU), got %+v", alerts)
	}
}

func TestHighEntropyDNSAnomaly(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	var alerts []model.Alert
	det := NewDetector(nil, nil, func(_ context.Context, a model.Alert) {
		mu.Lock()
		alerts = append(alerts, a)
		mu.Unlock()
	}, nil)
	dev := model.Device{ID: "dev-dns", Hostname: "infected-box", PolicyClass: model.ClassD}
	now := time.Unix(1_800_000_000, 0)

	// CDN hashes must not alert.
	for i := 0; i < 6; i++ {
		if det.InspectDNSDomain(ctx, dev, "d1a2b3c4d5e6f7g8h9i0j1k2l3m4.cloudfront.net", now.Add(time.Duration(i)*time.Second)) {
			t.Fatal("benign cloudfront CDN domain alerted")
		}
	}
	// 5 high-entropy tunneling queries trigger dns_anomaly.
	samples := []string{
		"xk9q2m8v4p1z7r5n3w6t0y2b8c4f.evilc2.example",
		"m3n8p2q7r5t1v9w4x6z0b3c5d7f9.evilc2.example",
		"a7b4c9d2e6f1g8h3j5k0m2n4p7q9.evilc2.example",
		"z9y4x1w6v3u8t2s5r7q0p4n8m1k3.evilc2.example",
		"q2w8e4r9t1y6u3i5o0p7a2s8d4f6.evilc2.example",
	}
	triggered := false
	for i, s := range samples {
		if det.InspectDNSDomain(ctx, dev, s, now.Add(time.Duration(i)*time.Second)) {
			triggered = true
		}
	}
	if !triggered {
		t.Fatal("expected high-entropy DNS anomaly alert")
	}
	mu.Lock()
	if len(alerts) != 1 || alerts[0].AlertType != model.AlertDNSAnomaly {
		t.Fatalf("alerts = %+v", alerts)
	}
	mu.Unlock()
}
