package storage

import (
	"context"
	"testing"
	"time"

	"github.com/homesnitch/homesnitch/internal/model"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestOpenWALAndConfig(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	var mode string
	if err := s.DB().QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if mode != "wal" {
		t.Fatalf("journal_mode = %q, want wal", mode)
	}
	var fk int
	if err := s.DB().QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&fk); err != nil {
		t.Fatal(err)
	}
	if fk != 1 {
		t.Fatalf("foreign_keys = %d", fk)
	}
	if err := s.SetConfig(ctx, "admin_pin_hash", "hash"); err != nil {
		t.Fatal(err)
	}
	if v, err := s.GetConfig(ctx, "admin_pin_hash"); err != nil || v != "hash" {
		t.Fatalf("GetConfig = %q, %v", v, err)
	}
	if err := s.SetConfig(ctx, "admin_pin_hash", "hash2"); err != nil {
		t.Fatal(err)
	}
	if v, _ := s.GetConfig(ctx, "admin_pin_hash"); v != "hash2" {
		t.Fatalf("upsert failed: %q", v)
	}
}

func testObs(mac, ip, host, fp string) model.DiscoveryObservation {
	return model.DiscoveryObservation{
		MAC: mac, IP: ip, Hostname: host, DHCPFingerprint: fp,
		Vendor: "Acme", DHCPVendorClass: "android-dhcp-14", PolicyClass: model.ClassA,
		DeviceType: "Phone", MDNSServices: []string{"_googlecast._tcp"},
	}
}

func TestUpsertDiscoveredPreservesOwnerFields(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Now().Unix()
	obs := testObs("3C:22:FB:00:00:01", "192.168.1.10", "pixel-8", "1,3,6,15")
	obs.FirstSeen, obs.LastSeen = now-100, now-50
	d, created, err := s.UpsertDiscovered(ctx, obs)
	if err != nil || !created {
		t.Fatalf("first upsert: created=%v err=%v", created, err)
	}
	if d.PolicyClass != model.ClassA || !d.BlockTelemetry || d.ManualFlags&model.FlagExtDNS == 0 {
		t.Fatalf("defaults wrong: %+v", d)
	}
	newName := "Alice's phone"
	q := true
	if _, err := s.UpdateDevicePolicy(ctx, d.ID, model.PolicyPatch{CustomName: &newName, IsQuarantined: &q}); err != nil {
		t.Fatal(err)
	}
	// Refreshing discovery must not overwrite custom name, class, or quarantine.
	obs2 := testObs("3c:22:fb:00:00:01", "192.168.1.11", "new-hostname", "1,3,6,15,26")
	obs2.PolicyClass = model.ClassD
	obs2.DeviceType = "Unknown"
	obs2.MDNSServices = []string{"_airplay._tcp"}
	obs2.FirstSeen, obs2.LastSeen = now+10, now+20
	d2, created, err := s.UpsertDiscovered(ctx, obs2)
	if err != nil || created {
		t.Fatalf("second upsert: created=%v err=%v", created, err)
	}
	if d2.ID != d.ID || d2.CustomName != newName || d2.PolicyClass != model.ClassA || !d2.IsQuarantined {
		t.Fatalf("owner fields overwritten: %+v", d2)
	}
	if d2.CurrentIP != "192.168.1.11" || d2.Hostname != "new-hostname" || d2.LastSeen != now+20 {
		t.Fatalf("identity not refreshed: %+v", d2)
	}
	if len(d2.MDNSServices) != 2 {
		t.Fatalf("services not merged: %v", d2.MDNSServices)
	}
	// Quarantine is stronger than Local-Only.
	if _, err := s.UpdateDevicePolicy(ctx, d.ID, model.PolicyPatch{IsLanOnly: &q}); err != nil {
		t.Fatal(err)
	}
	d3, _ := s.GetDevice(ctx, d.ID)
	if d3.IsLanOnly || !d3.IsQuarantined {
		t.Fatalf("quarantine+lan_only should normalize to quarantine only: %+v", d3)
	}
}

func TestSummariesTrafficAndRollup(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := int64(1_800_000_000) // aligned to hour and 5-min bucket
	d, _, err := s.UpsertDiscovered(ctx, testObs("aa:bb:cc:dd:ee:01", "192.168.1.20", "laptop", "1,2,3"))
	if err != nil {
		t.Fatal(err)
	}
	d2, _, err := s.UpsertDiscovered(ctx, testObs("aa:bb:cc:dd:ee:02", "192.168.1.21", "tv", "1,2,4"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertTrafficBatch(ctx, []model.TrafficRecord{
		{BucketTS: now - 7200, DeviceID: d.ID, DstIP: "1.1.1.1", DstPort: 443, Proto: "TCP", BytesOut: 1000, BytesIn: 500, Packets: 10},
		{BucketTS: now - 3600, DeviceID: d.ID, DstIP: "1.1.1.1", DstPort: 443, Proto: "TCP", BytesOut: 2000, BytesIn: 800, Packets: 20},
		{BucketTS: now - 3600, DeviceID: d.ID, DstIP: "8.8.8.8", DstPort: 53, Proto: "UDP", BytesOut: 100, BytesIn: 200, Packets: 4},
		{BucketTS: now - 60, DeviceID: d.ID, DstIP: "1.1.1.1", DstPort: 443, Proto: "TCP", BytesOut: 500, BytesIn: 500, Packets: 5},
		{BucketTS: now - 60, DeviceID: d2.ID, DstIP: "9.9.9.9", DstPort: 443, Proto: "TCP", BytesOut: 700, BytesIn: 300, Packets: 7},
		// Older than 30 days: must be pruned, but rolled up first.
		{BucketTS: now - 40*86400, DeviceID: d2.ID, DstIP: "9.9.9.9", DstPort: 443, Proto: "TCP", BytesOut: 50, BytesIn: 50, Packets: 1},
	}); err != nil {
		t.Fatal(err)
	}
	// Conflict adds deltas rather than replacing.
	if err := s.UpsertTrafficBatch(ctx, []model.TrafficRecord{
		{BucketTS: now - 3600, DeviceID: d.ID, DstIP: "1.1.1.1", DstPort: 443, Proto: "TCP", BytesOut: 1, BytesIn: 1, Packets: 1},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertDNSLogs(ctx, []model.DNSLog{
		{TS: now - 100, DeviceID: d.ID, Domain: "doubleclick.net", QType: "A", Category: "ads", Action: "blocked"},
		{TS: now - 90, DeviceID: d.ID, Domain: "example.com", QType: "A", Category: "clean", Action: "allowed"},
		{TS: now - 80, DeviceID: d.ID, Domain: "ads.example", QType: "A", Category: "ads", Action: "bypassed"},
		{TS: now - 40*86400, DeviceID: d.ID, Domain: "ancient.example", QType: "A", Category: "clean", Action: "allowed"},
	}); err != nil {
		t.Fatal(err)
	}
	sums, err := s.ListDeviceSummaries(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(sums) != 2 {
		t.Fatalf("summaries = %d", len(sums))
	}
	var got model.DeviceSummary
	for _, x := range sums {
		if x.ID == d.ID {
			got = x
		}
	}
	if got.BytesOut24h != 3601 || got.BytesIn24h != 2001 || got.BlockedDNS24h != 1 || got.TotalDNS24h != 3 || got.BypassedDNS24h != 1 {
		t.Fatalf("summary totals wrong: %+v", got)
	}
	hourly, err := s.HourlyTraffic(ctx, d.ID, now-24*3600)
	if err != nil {
		t.Fatal(err)
	}
	if len(hourly) != 2 {
		t.Fatalf("hourly rows = %d: %+v", len(hourly), hourly)
	}
	dests, err := s.TopDestinations(ctx, d.ID, now-24*3600, 10)
	if err != nil || len(dests) != 2 || dests[0].DstIP != "1.1.1.1" || dests[0].Bytes != 5302 {
		t.Fatalf("top destinations = %+v, %v", dests, err)
	}

	res, err := s.RollupAndPrune(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if res.TrafficPruned != 1 || res.DNSPruned != 1 {
		t.Fatalf("prune result = %+v", res)
	}
	// Completed hours only: the 60s-old bucket belongs to the current hour.
	rolled, err := s.HourlyTotals(ctx, d.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rolled) != 2 {
		t.Fatalf("rolled hours = %d: %+v", len(rolled), rolled)
	}
	if rolled[0].BytesOut != 1000 || rolled[1].BytesOut != 2601 || rolled[1].BytesIn != 1501 {
		t.Fatalf("rollup values wrong: %+v", rolled)
	}
	// Pruned old bucket no longer exists in raw stats.
	var oldCount int
	if err := s.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM traffic_stats WHERE bucket_ts < ?`, now-30*86400).Scan(&oldCount); err != nil {
		t.Fatal(err)
	}
	if oldCount != 0 {
		t.Fatalf("old buckets remain: %d", oldCount)
	}
	// Second rollup is idempotent for completed hours.
	if _, err := s.RollupAndPrune(ctx, now); err != nil {
		t.Fatal(err)
	}
	rolled2, _ := s.HourlyTotals(ctx, d.ID, 0)
	if len(rolled2) != 2 || rolled2[1].BytesOut != 2601 {
		t.Fatalf("rollup not idempotent: %+v", rolled2)
	}
}

func TestMergeDevicesPreservesHistory(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Now().Unix()
	primary, _, _ := s.UpsertDiscovered(ctx, testObs("aa:bb:cc:00:00:01", "192.168.1.30", "primary", "fp"))
	secondaryObs := testObs("02:aa:bb:cc:00:02", "192.168.1.31", "primary", "fp")
	secondary, _, _ := s.UpsertDiscovered(ctx, secondaryObs)
	// Same traffic key in both devices must add.
	for _, id := range []string{primary.ID, secondary.ID} {
		if err := s.UpsertTrafficBatch(ctx, []model.TrafficRecord{
			{BucketTS: now - 60, DeviceID: id, DstIP: "1.1.1.1", DstPort: 443, Proto: "TCP", BytesOut: 100, BytesIn: 10, Packets: 2},
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.InsertDNSLogs(ctx, []model.DNSLog{
		{TS: now - 10, DeviceID: secondary.ID, Domain: "doubleclick.net", QType: "A", Category: "ads", Action: "blocked"},
		{TS: now - 9, DeviceID: secondary.ID, Domain: "example.com", QType: "A", Category: "clean", Action: "allowed"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.AddDomainOverride(ctx, secondary.ID, "example.com", "allow"); err != nil {
		t.Fatal(err)
	}
	alertID, err := s.InsertAlert(ctx, model.Alert{DeviceID: secondary.ID, AlertType: model.AlertNewDevice, Severity: "info", Title: "t", PlainMessage: "m"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.MergeDevices(ctx, primary.ID, secondary.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetDevice(ctx, secondary.ID); err != ErrNotFound {
		t.Fatalf("secondary still exists: %v", err)
	}
	bySecondaryMAC, err := s.GetDeviceByMAC(ctx, secondaryObs.MAC)
	if err != nil || bySecondaryMAC.ID != primary.ID {
		t.Fatalf("secondary MAC not mapped to primary: %+v %v", bySecondaryMAC, err)
	}
	macs, _ := s.ListDeviceMACs(ctx, primary.ID)
	if len(macs) != 2 {
		t.Fatalf("primary MACs = %v", macs)
	}
	dests, _ := s.TopDestinations(ctx, primary.ID, now-3600, 10)
	if len(dests) != 1 || dests[0].BytesOut != 200 || dests[0].Packets != 4 {
		t.Fatalf("merged traffic wrong: %+v", dests)
	}
	logs, _ := s.RecentDNS(ctx, primary.ID, 10)
	if len(logs) != 2 {
		t.Fatalf("merged DNS logs = %+v", logs)
	}
	ov, _ := s.ListDomainOverrides(ctx, primary.ID)
	if len(ov) != 1 || ov[0].Domain != "example.com" {
		t.Fatalf("merged overrides = %+v", ov)
	}
	alert, _ := s.GetAlert(ctx, alertID)
	if alert.DeviceID != primary.ID {
		t.Fatalf("alert not re-parented: %+v", alert)
	}
	if err := s.MergeDevices(ctx, primary.ID, primary.ID); err == nil {
		t.Fatal("self merge should fail")
	}
}

func TestAlertsSchedulesReceiptAndBundle(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Now().Unix()
	d, _, _ := s.UpsertDiscovered(ctx, testObs("aa:bb:cc:00:00:10", "192.168.1.40", "pixel", "fp"))
	// Place one blocked query at 01:00 local time so the night-talker receipt
	// is independent of when the test suite runs.
	nowT := time.Unix(now, 0).In(time.Local)
	night := time.Date(nowT.Year(), nowT.Month(), nowT.Day(), 1, 0, 0, 0, time.Local)
	if night.After(nowT) {
		night = night.AddDate(0, 0, -1)
	}
	if err := s.InsertDNSLogs(ctx, []model.DNSLog{
		{TS: now - 100, DeviceID: d.ID, Domain: "doubleclick.net", QType: "A", Category: "ads", Action: "blocked"},
		{TS: now - 90, DeviceID: d.ID, Domain: "google-analytics.com", QType: "A", Category: "trackers", Action: "blocked"},
		{TS: now - 80, DeviceID: d.ID, Domain: "example.com", QType: "A", Category: "clean", Action: "allowed"},
		{TS: now - 70, DeviceID: d.ID, Domain: "bypass.example", QType: "A", Category: "ads", Action: "bypassed"},
		{TS: night.Unix(), DeviceID: d.ID, Domain: "night.example", QType: "A", Category: "ads", Action: "blocked"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertTrafficBatch(ctx, []model.TrafficRecord{{BucketTS: now - 60, DeviceID: d.ID, DstIP: "1.1.1.1", DstPort: 443, Proto: "TCP", BytesOut: 500, BytesIn: 100, Packets: 3}}); err != nil {
		t.Fatal(err)
	}
	bd, err := s.BypassDomains(ctx, d.ID, now-3600)
	if err != nil || len(bd) != 1 || bd[0].Domain != "bypass.example" || bd[0].Count != 1 {
		t.Fatalf("bypass domains = %+v, %v", bd, err)
	}
	if err := s.AddDomainOverride(ctx, d.ID, "Bypass.Example.", "allow"); err != nil {
		t.Fatal(err)
	}
	ov, _ := s.ListDomainOverrides(ctx, d.ID)
	if len(ov) != 1 || ov[0].Domain != "bypass.example" || ov[0].Action != "allow" {
		t.Fatalf("override = %+v", ov)
	}

	id1, _ := s.InsertAlert(ctx, model.Alert{DeviceID: d.ID, AlertType: model.AlertNewDevice, Severity: "info", Title: "New", PlainMessage: "A new device joined.", Metadata: map[string]any{"mac": d.PrimaryMAC}})
	id2, _ := s.InsertAlert(ctx, model.Alert{AlertType: model.AlertExternalDNS, Severity: "warning", Title: "DNS", PlainMessage: "Bypassed."})
	alerts, total, err := s.ListAlerts(ctx, model.AlertFilter{DeviceID: d.ID})
	if err != nil || total != 1 || len(alerts) != 1 || alerts[0].ID != id1 || alerts[0].Metadata["mac"] != d.PrimaryMAC {
		t.Fatalf("alerts filter = %+v total=%d err=%v", alerts, total, err)
	}
	if err := s.MarkAlertRead(ctx, id2); err != nil {
		t.Fatal(err)
	}
	unread, _ := s.UnreadAlertCount(ctx)
	if unread != 1 {
		t.Fatalf("unread = %d", unread)
	}
	unreadAlerts, _, _ := s.ListAlerts(ctx, model.AlertFilter{UnreadOnly: true})
	if len(unreadAlerts) != 1 || unreadAlerts[0].ID != id1 {
		t.Fatalf("unread filter = %+v", unreadAlerts)
	}

	sc, err := s.CreateSchedule(ctx, model.Schedule{Name: "School nights", TargetType: "class", TargetID: "A", Action: "lan_only", StartHHMM: "21:00", EndHHMM: "07:00", DaysMask: 31, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateSchedule(ctx, model.Schedule{Name: "bad", TargetType: "device", TargetID: d.ID, Action: "lan_only", StartHHMM: "9pm", EndHHMM: "07:00"}); err == nil {
		t.Fatal("invalid schedule accepted")
	}
	list, _ := s.ListSchedules(ctx)
	if len(list) != 1 || list[0].ID != sc.ID || !list[0].Enabled {
		t.Fatalf("schedules = %+v", list)
	}

	rc, err := s.WeeklyReceipt(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if rc.BlockedTotal != 3 || rc.AllowedTotal != 1 || rc.BypassedTotal != 1 || rc.BytesSavedEstimate != 3*EstimatedBytesPerBlockedRequest {
		t.Fatalf("receipt totals = %+v", rc)
	}
	if len(rc.TopBlockedDomains) != 3 || len(rc.TopNightTalkers) != 1 || len(rc.PerDevice) != 1 {
		t.Fatalf("receipt detail = %+v", rc)
	}
	if rc.PerDevice[0].BlockedTotal != 3 || rc.PerDevice[0].HygieneScore < 0 || rc.PerDevice[0].HygieneScore > 100 {
		t.Fatalf("per-device receipt wrong: %+v", rc.PerDevice[0])
	}

	if err := s.SetPlaybook(ctx, model.ClassC, true); err != nil {
		t.Fatal(err)
	}
	if !s.Playbook(ctx, model.ClassC) {
		t.Fatal("playbook not persisted")
	}
	if err := s.DeleteSchedule(ctx, sc.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteSchedule(ctx, sc.ID); err != ErrNotFound {
		t.Fatalf("second delete = %v", err)
	}
}

func TestImportedBundleRollbackOnBadRow(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	_, _, _ = s.UpsertDiscovered(ctx, testObs("aa:bb:cc:00:00:20", "192.168.1.50", "pixel", "fp"))
	b := model.ConfigBundle{
		SchemaVersion: 1,
		Devices: []model.BundleDevice{
			{PrimaryMAC: "aa:bb:cc:00:00:20", CustomName: "Good Name", PolicyClass: model.ClassB, BlockTelemetry: false},
		},
		Schedules: []model.Schedule{
			{Name: "valid", TargetType: "class", TargetID: "A", Action: "lan_only", StartHHMM: "22:00", EndHHMM: "06:00", DaysMask: 127, Enabled: true},
			{Name: "invalid", TargetType: "class", TargetID: "Z", Action: "lan_only", StartHHMM: "22:00", EndHHMM: "06:00", DaysMask: 127, Enabled: true},
		},
	}
	if err := s.ImportBundle(ctx, b); err == nil {
		t.Fatal("bundle with invalid schedule should fail")
	}
	d, _ := s.GetDeviceByMAC(ctx, "aa:bb:cc:00:00:20")
	if d.CustomName == "Good Name" {
		t.Fatalf("partial import was not rolled back: %+v", d)
	}
	list, _ := s.ListSchedules(ctx)
	if len(list) != 0 {
		t.Fatalf("partial schedule import was not rolled back: %+v", list)
	}
}

func TestRollupAnd30DayRetentionPruner(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := int64(1_800_000_000)
	d, _, _ := s.UpsertDiscovered(ctx, testObs("aa:bb:cc:00:00:30", "192.168.1.90", "cam", "fp"))

	oldTS := now - 31*86400
	recentCompletedHour := now - 7200

	if err := s.UpsertTrafficBatch(ctx, []model.TrafficRecord{
		{BucketTS: oldTS, DeviceID: d.ID, DstIP: "1.1.1.1", DstPort: 443, Proto: "TCP", BytesOut: 500, BytesIn: 1000, Packets: 5},
		{BucketTS: recentCompletedHour, DeviceID: d.ID, DstIP: "8.8.8.8", DstPort: 443, Proto: "TCP", BytesOut: 200, BytesIn: 400, Packets: 2},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertDNSLogs(ctx, []model.DNSLog{
		{TS: oldTS, DeviceID: d.ID, Domain: "old.example", QType: "A", Category: "ads", Action: "blocked"},
		{TS: now - 60, DeviceID: d.ID, Domain: "fresh.example", QType: "A", Category: "clean", Action: "allowed"},
	}); err != nil {
		t.Fatal(err)
	}
	readID, _ := s.InsertAlert(ctx, model.Alert{TS: oldTS, DeviceID: d.ID, AlertType: model.AlertNewDevice, Severity: "info", Title: "Old read", PlainMessage: "old"})
	_ = s.MarkAlertRead(ctx, readID)
	unreadID, _ := s.InsertAlert(ctx, model.Alert{TS: oldTS, DeviceID: d.ID, AlertType: model.AlertLateralScan, Severity: "critical", Title: "Old unread", PlainMessage: "keep me"})

	res, err := s.RollupAndPrune(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if res.HourlyRows < 2 || res.TrafficPruned != 1 || res.DNSPruned != 1 || res.AlertsPruned != 1 {
		t.Fatalf("unexpected rollup/prune result: %+v", res)
	}
	hourly, err := s.HourlyTotals(ctx, d.ID, oldTS-3600)
	if err != nil || len(hourly) != 2 {
		t.Fatalf("hourly totals after rollup = %+v err=%v", hourly, err)
	}
	logs, _ := s.RecentDNS(ctx, d.ID, 10)
	if len(logs) != 1 || logs[0].Domain != "fresh.example" {
		t.Fatalf("dns logs after prune = %+v", logs)
	}
	// Old unread alert must NOT be pruned.
	if _, err := s.GetAlert(ctx, unreadID); err != nil {
		t.Fatalf("unread old alert was pruned: %v", err)
	}
	if _, err := s.GetAlert(ctx, readID); err != ErrNotFound {
		t.Fatalf("read old alert still present: err=%v", err)
	}
}
