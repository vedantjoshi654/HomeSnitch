package policy

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/homesnitch/homesnitch/internal/model"
	"github.com/homesnitch/homesnitch/internal/storage"
)

func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	tm, err := time.ParseInLocation("2006-01-02 15:04:05", s, time.Local)
	if err != nil {
		t.Fatalf("parse time %q: %v", s, err)
	}
	return tm
}

func TestScheduleActiveAt(t *testing.T) {
	// 2026-12-21 is a Monday.
	monday := func(hm string) time.Time { return mustTime(t, "2026-12-21 "+hm) }
	tuesday := func(hm string) time.Time { return mustTime(t, "2026-12-22 "+hm) }

	weekdayEvening := model.Schedule{
		Name: "Weeknight bedtime", TargetType: "class", TargetID: "D",
		Action: "quarantine", StartHHMM: "21:00", EndHHMM: "23:30", DaysMask: 0b00011111, Enabled: true,
	}
	cases := []struct {
		name string
		sc   model.Schedule
		at   time.Time
		want bool
	}{
		{"before start", weekdayEvening, monday("20:59:59"), false},
		{"at start", weekdayEvening, monday("21:00:00"), true},
		{"inside", weekdayEvening, monday("22:15:00"), true},
		{"last second", weekdayEvening, monday("23:29:59"), true},
		{"at end excluded", weekdayEvening, monday("23:30:00"), false},
		{"saturday excluded", weekdayEvening, mustTime(t, "2026-12-26 22:00:00"), false},
		{"sunday excluded", weekdayEvening, mustTime(t, "2026-12-27 22:00:00"), false},
		{"disabled", func() model.Schedule { s := weekdayEvening; s.Enabled = false; return s }(), monday("22:00:00"), false},
		{"zero mask", func() model.Schedule { s := weekdayEvening; s.DaysMask = 0; return s }(), monday("22:00:00"), false},
		{"bad time", func() model.Schedule { s := weekdayEvening; s.StartHHMM = "25:00"; return s }(), monday("22:00:00"), false},
	}
	for _, tc := range cases {
		if got := ScheduleActiveAt(tc.sc, tc.at); got != tc.want {
			t.Errorf("%s: ActiveAt(%s) = %v, want %v", tc.name, tc.at.Format("Mon 15:04:05"), got, tc.want)
		}
	}

	// Overnight window: Friday 22:00 -> Saturday 06:00 (only Friday bit set).
	fridayNight := model.Schedule{
		Name: "Friday late", TargetType: "device", TargetID: "dev-1",
		Action: "lan_only", StartHHMM: "22:00", EndHHMM: "06:00", DaysMask: 1 << 4, Enabled: true,
	}
	overnight := []struct {
		at   time.Time
		want bool
	}{
		{mustTime(t, "2026-12-25 21:59:59"), false}, // Friday before start
		{mustTime(t, "2026-12-25 22:00:00"), true},  // Friday start
		{mustTime(t, "2026-12-25 23:59:59"), true},
		{mustTime(t, "2026-12-26 00:00:00"), true}, // Saturday after midnight (window began Friday)
		{mustTime(t, "2026-12-26 05:59:59"), true},
		{mustTime(t, "2026-12-26 06:00:00"), false}, // Saturday end excluded
		{mustTime(t, "2026-12-26 22:30:00"), false}, // Saturday evening: Saturday bit not set
		{mustTime(t, "2026-12-27 03:00:00"), false}, // Sunday early: started Saturday (not set)
	}
	for _, tc := range overnight {
		if got := ScheduleActiveAt(fridayNight, tc.at); got != tc.want {
			t.Errorf("overnight at %s = %v, want %v", tc.at.Format("Mon 15:04:05"), got, tc.want)
		}
	}

	// Saturday 22:00 -> Sunday 06:00 with only the Sunday bit should NOT be
	// active on Saturday night (bit refers to the day the window starts). It
	// covers Sunday night into Monday morning.
	sundayOnly := fridayNight
	sundayOnly.DaysMask = 1 << 6
	if ScheduleActiveAt(sundayOnly, mustTime(t, "2026-12-26 23:00:00")) {
		t.Error("Saturday 23:00 should not be active when only Sunday bit is set")
	}
	if ScheduleActiveAt(sundayOnly, mustTime(t, "2026-12-27 03:00:00")) {
		t.Error("Sunday 03:00 belongs to the Saturday-started window, which is not enabled")
	}
	if !ScheduleActiveAt(sundayOnly, mustTime(t, "2026-12-27 23:00:00")) {
		t.Error("Sunday 23:00 should be active for a Sunday-start overnight window")
	}
	if !ScheduleActiveAt(sundayOnly, mustTime(t, "2026-12-28 03:00:00")) {
		t.Error("Monday 03:00 should still be inside the Sunday-start overnight window")
	}
	if ScheduleActiveAt(sundayOnly, mustTime(t, "2026-12-28 06:00:00")) {
		t.Error("Monday 06:00 should be the excluded end of the Sunday-start window")
	}

	// start == end is a 24h window from that time on matching days.
	allDay := model.Schedule{
		Name: "Always", TargetType: "class", TargetID: "D", Action: "quarantine",
		StartHHMM: "00:00", EndHHMM: "00:00", DaysMask: 127, Enabled: true,
	}
	for _, at := range []time.Time{monday("00:00:00"), monday("12:00:00"), monday("23:59:59")} {
		if !ScheduleActiveAt(allDay, at) {
			t.Errorf("all-day schedule inactive at %s", at.Format("Mon 15:04:05"))
		}
	}
	oneDay := allDay
	oneDay.DaysMask = 1 << 0 // Monday only
	if ScheduleActiveAt(oneDay, tuesday("00:00:00")) {
		t.Error("Monday 24h window should end at Tuesday 00:00:00")
	}
	if ScheduleActiveAt(oneDay, tuesday("00:00:01")) {
		t.Error("Monday full-day window should not cover Tuesday")
	}
	if !ScheduleActiveAt(oneDay, monday("00:00:00")) || !ScheduleActiveAt(oneDay, monday("23:59:59")) {
		t.Error("Monday full-day window should cover all of Monday")
	}
	eightToEight := oneDay
	eightToEight.StartHHMM, eightToEight.EndHHMM = "08:00", "08:00"
	if ScheduleActiveAt(eightToEight, monday("07:59:59")) {
		t.Error("Monday 08:00-08:00 window should not cover Monday 07:59")
	}
	if !ScheduleActiveAt(eightToEight, monday("08:00:00")) || !ScheduleActiveAt(eightToEight, tuesday("07:59:59")) {
		t.Error("Monday 08:00-08:00 window should cover Monday 08:00 through Tuesday 07:59")
	}
	if ScheduleActiveAt(eightToEight, tuesday("08:00:00")) {
		t.Error("Monday 08:00-08:00 window should end Tuesday 08:00")
	}
}

func TestEvaluateCombinesManualAndSchedules(t *testing.T) {
	at := mustTime(t, "2026-12-21 22:00:00") // Monday
	dev := model.Device{
		ID: "dev-1", PolicyClass: model.ClassC, BlockTelemetry: true,
	}
	schedules := []model.Schedule{
		{ID: "s1", Name: "Bedtime", TargetType: "class", TargetID: "C", Action: "quarantine", StartHHMM: "21:00", EndHHMM: "23:00", DaysMask: 127, Enabled: true},
		{ID: "s2", Name: "School", TargetType: "device", TargetID: "dev-1", Action: "lan_only", StartHHMM: "08:00", EndHHMM: "15:00", DaysMask: 127, Enabled: true},
		{ID: "s3", Name: "Other device", TargetType: "device", TargetID: "dev-2", Action: "lan_only", StartHHMM: "21:00", EndHHMM: "23:00", DaysMask: 127, Enabled: true},
		{ID: "s4", Name: "Disabled", TargetType: "class", TargetID: "C", Action: "lan_only", StartHHMM: "00:00", EndHHMM: "00:00", DaysMask: 127, Enabled: false},
	}
	ev := Evaluate(dev, schedules, at)
	if ev.Manual != model.FlagLogLateral|model.FlagExtDNS {
		t.Fatalf("manual flags = 0x%x", ev.Manual)
	}
	if ev.Schedule != model.FlagDropAll {
		t.Fatalf("schedule flags = 0x%x, want DropAll", ev.Schedule)
	}
	if ev.Effective != ev.Manual|model.FlagDropAll {
		t.Fatalf("effective = 0x%x, want manual|DropAll = 0x%x", ev.Effective, ev.Manual|model.FlagDropAll)
	}
	if len(ev.Actions) != 1 || ev.Actions[0] != "Bedtime (quarantine)" {
		t.Fatalf("actions = %v", ev.Actions)
	}

	// Outside both windows: only manual flags remain.
	ev = Evaluate(dev, schedules, mustTime(t, "2026-12-21 16:00:00"))
	if ev.Schedule != 0 || ev.Effective != ev.Manual {
		t.Fatalf("outside windows: %+v", ev)
	}
	// During the device lan_only window only DropWAN is added.
	ev = Evaluate(dev, schedules, mustTime(t, "2026-12-21 09:00:00"))
	if ev.Schedule != model.FlagDropWAN {
		t.Fatalf("lan_only schedule = 0x%x, want DropWAN", ev.Schedule)
	}
	if ev.Effective&model.FlagDropWAN == 0 || ev.Effective&model.FlagLogLateral == 0 {
		t.Fatalf("effective = 0x%x", ev.Effective)
	}
	if len(ev.Actions) != 1 || ev.Actions[0] != "School (lan_only)" {
		t.Fatalf("actions = %v", ev.Actions)
	}
	// A manually quarantined device keeps its quarantine flag alongside any
	// active schedule flags.
	qdev := dev
	qdev.IsQuarantined = true
	ev = Evaluate(qdev, schedules, mustTime(t, "2026-12-21 16:00:00"))
	if ev.Manual&model.FlagDropAll == 0 || ev.Effective != ev.Manual {
		t.Fatalf("quarantined manual=0x%x effective=0x%x", ev.Manual, ev.Effective)
	}
	if ev.Manual&model.FlagExtDNS != 0 {
		t.Fatalf("quarantined device should not set ExtDNS, manual=0x%x", ev.Manual)
	}
}

func TestEngineReloadApplyAndAutoQuarantine(t *testing.T) {
	ctx := context.Background()
	store, err := storage.OpenMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	dev, _, err := store.UpsertDiscovered(ctx, model.DiscoveryObservation{
		MAC: "aa:bb:cc:dd:ee:10", IP: "192.168.1.30", PolicyClass: model.ClassC, LastSeen: time.Now().Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	now := mustTime(t, "2026-12-21 22:00:00")
	eng := NewEngine(store, func() time.Time { return now })
	if len(eng.Schedules()) != 0 {
		t.Fatalf("unexpected initial schedules: %v", eng.Schedules())
	}
	if _, err := store.CreateSchedule(ctx, model.Schedule{
		Name: "Bedtime", TargetType: "class", TargetID: "C", Action: "quarantine",
		StartHHMM: "21:00", EndHHMM: "23:00", DaysMask: 127, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if got := eng.EffectiveFlags(dev, now); got&model.FlagDropAll != 0 {
		t.Fatalf("schedule took effect before Reload: 0x%x", got)
	}
	if err := eng.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	if got := eng.EffectiveFlags(dev, now); got&model.FlagDropAll == 0 || got != dev.ComputeManualFlags()|model.FlagDropAll {
		t.Fatalf("effective with active schedule = 0x%x, want manual|DropAll", got)
	}
	var annotated model.Device = dev
	eng.Apply(&annotated, now)
	if annotated.EffectiveFlags != dev.ComputeManualFlags()|model.FlagDropAll || annotated.ScheduleFlags != model.FlagDropAll ||
		len(annotated.ScheduledActions) != 1 || annotated.ScheduledActions[0] != "Bedtime (quarantine)" {
		t.Fatalf("annotated = %+v", annotated)
	}
	// Expired window returns to manual flags.
	if got := eng.EffectiveFlags(dev, mustTime(t, "2026-12-21 23:30:00")); got&model.FlagDropAll != 0 {
		t.Fatalf("schedule still active after end: 0x%x", got)
	}

	// Playbook off: AutoQuarantine does nothing.
	if done, err := eng.AutoQuarantine(ctx, dev); err != nil || done {
		t.Fatalf("AutoQuarantine with playbook off = (%v, %v)", done, err)
	}
	if fresh, _ := store.GetDevice(ctx, dev.ID); fresh.IsQuarantined {
		t.Fatal("device quarantined while playbook disabled")
	}
	if err := store.SetPlaybook(ctx, model.ClassC, true); err != nil {
		t.Fatal(err)
	}
	if done, err := eng.AutoQuarantine(ctx, dev); err != nil || !done {
		t.Fatalf("AutoQuarantine with playbook on = (%v, %v)", done, err)
	}
	fresh, err := store.GetDevice(ctx, dev.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !fresh.IsQuarantined {
		t.Fatal("device not quarantined by playbook")
	}
	// Already quarantined: no second application.
	if done, err := eng.AutoQuarantine(ctx, fresh); err != nil || done {
		t.Fatalf("AutoQuarantine on already quarantined = (%v, %v)", done, err)
	}
}

func TestExportSignVerifyImportRoundTrip(t *testing.T) {
	ctx := context.Background()
	src, err := storage.OpenMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	now := time.Unix(1_800_000_000, 0)
	devA, _, err := src.UpsertDiscovered(ctx, model.DiscoveryObservation{
		MAC: "AA:BB:CC:DD:EE:01", IP: "192.168.1.10", Vendor: "Acme", DeviceType: "Camera",
		PolicyClass: model.ClassC, LastSeen: now.Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	devB, _, err := src.UpsertDiscovered(ctx, model.DiscoveryObservation{
		MAC: "aa:bb:cc:dd:ee:02", IP: "192.168.1.11", Vendor: "Acme", DeviceType: "TV",
		PolicyClass: model.ClassD, LastSeen: now.Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	cam := "Porch Camera"
	classA := model.ClassA
	telemetryOff := false
	if _, err := src.UpdateDevicePolicy(ctx, devA.ID, model.PolicyPatch{
		CustomName: &cam, PolicyClass: &classA, BlockTelemetry: &telemetryOff,
	}); err != nil {
		t.Fatal(err)
	}
	if err := src.AddDomainOverride(ctx, devA.ID, "video.example.com", "allow"); err != nil {
		t.Fatal(err)
	}
	if err := src.AddDomainOverride(ctx, devB.ID, "ads.example.net", "block"); err != nil {
		t.Fatal(err)
	}
	sc, err := src.CreateSchedule(ctx, model.Schedule{
		Name: "Weeknight", TargetType: "class", TargetID: "D", Action: "quarantine",
		StartHHMM: "21:00", EndHHMM: "07:00", DaysMask: 0b0011111, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := src.SetPlaybook(ctx, model.ClassC, true); err != nil {
		t.Fatal(err)
	}

	b, err := ExportBundle(ctx, src, now)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if b.SchemaVersion != BundleSchemaVersion || len(b.SHA256) != 64 {
		t.Fatalf("bundle header = %+v", b)
	}
	if len(b.Devices) != 2 || len(b.Overrides) != 2 || len(b.Schedules) != 1 {
		t.Fatalf("bundle contents: devices=%d overrides=%d schedules=%d", len(b.Devices), len(b.Overrides), len(b.Schedules))
	}
	// Overrides are exported keyed by primary MAC, not internal UUID.
	for _, o := range b.Overrides {
		if o.DeviceID != "aa:bb:cc:dd:ee:01" && o.DeviceID != "aa:bb:cc:dd:ee:02" {
			t.Errorf("override device key = %q, want primary MAC", o.DeviceID)
		}
	}
	if !b.Playbooks["C"] || b.Playbooks["A"] {
		t.Fatalf("playbooks = %v", b.Playbooks)
	}
	if err := VerifyBundle(b); err != nil {
		t.Fatalf("verify exported bundle: %v", err)
	}
	// Deterministic: signing the same content twice gives the same digest.
	b2 := b
	b2.SHA256 = ""
	if err := SignBundle(&b2); err != nil {
		t.Fatal(err)
	}
	if b2.SHA256 != b.SHA256 {
		t.Fatalf("digest not deterministic: %s vs %s", b2.SHA256, b.SHA256)
	}
	// Reordering input slices must not change the signature.
	shuffled := b
	shuffled.Devices = []model.BundleDevice{b.Devices[1], b.Devices[0]}
	shuffled.Overrides = []model.DomainOverride{b.Overrides[1], b.Overrides[0]}
	if err := VerifyBundle(shuffled); err != nil {
		t.Fatalf("verify after slice shuffle: %v", err)
	}

	// Tampering breaks verification.
	tampered := b
	tampered.Devices = append([]model.BundleDevice{}, b.Devices...)
	tampered.Devices[0].PolicyClass = model.ClassD
	if err := VerifyBundle(tampered); !errors.Is(err, ErrBundleSignature) {
		t.Fatalf("tampered bundle err = %v, want ErrBundleSignature", err)
	}
	badSig := b
	badSig.SHA256 = "deadbeef"
	if err := VerifyBundle(badSig); err == nil {
		t.Fatal("short/garbage signature accepted")
	}
	badSchema := b
	badSchema.SchemaVersion = 99
	if err := VerifyBundle(badSchema); !errors.Is(err, ErrBundleSchema) {
		t.Fatalf("bad schema err = %v, want ErrBundleSchema", err)
	}
	// A structurally invalid payload re-signed is still rejected.
	invalid := b
	invalid.Devices = append([]model.BundleDevice{}, b.Devices...)
	invalid.Devices[0].PolicyClass = "Z"
	_ = SignBundle(&invalid)
	if err := VerifyBundle(invalid); !errors.Is(err, ErrBundleInvalid) {
		t.Fatalf("invalid payload err = %v, want ErrBundleInvalid", err)
	}

	// Import into a fresh store whose devices have different UUIDs (same MACs).
	dst, err := storage.OpenMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	newA, _, err := dst.UpsertDiscovered(ctx, model.DiscoveryObservation{
		MAC: "aa:bb:cc:dd:ee:01", IP: "192.168.50.10", PolicyClass: model.ClassD, LastSeen: now.Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	newB, _, err := dst.UpsertDiscovered(ctx, model.DiscoveryObservation{
		MAC: "aa:bb:cc:dd:ee:02", IP: "192.168.50.11", PolicyClass: model.ClassD, LastSeen: now.Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ImportBundle(ctx, dst, b); err != nil {
		t.Fatalf("import: %v", err)
	}
	gotA, _ := dst.GetDevice(ctx, newA.ID)
	if gotA.CustomName != "Porch Camera" || gotA.PolicyClass != model.ClassA || gotA.BlockTelemetry {
		t.Fatalf("imported device A = %+v", gotA)
	}
	if gotA.DeviceType != "Camera" {
		t.Fatalf("imported device A type = %q", gotA.DeviceType)
	}
	gotB, _ := dst.GetDevice(ctx, newB.ID)
	if gotB.PolicyClass != model.ClassD || !gotB.BlockTelemetry || gotB.CustomName != "" {
		t.Fatalf("imported device B = %+v", gotB)
	}
	ovsA, _ := dst.ListDomainOverrides(ctx, newA.ID)
	if len(ovsA) != 1 || ovsA[0].Domain != "video.example.com" || ovsA[0].Action != "allow" {
		t.Fatalf("imported overrides A = %+v", ovsA)
	}
	ovsB, _ := dst.ListDomainOverrides(ctx, newB.ID)
	if len(ovsB) != 1 || ovsB[0].Domain != "ads.example.net" || ovsB[0].Action != "block" {
		t.Fatalf("imported overrides B = %+v", ovsB)
	}
	scs, _ := dst.ListSchedules(ctx)
	if len(scs) != 1 || scs[0].ID != sc.ID || scs[0].Name != "Weeknight" || !scs[0].Enabled {
		t.Fatalf("imported schedules = %+v", scs)
	}
	if !dst.Playbook(ctx, model.ClassC) || dst.Playbook(ctx, model.ClassD) {
		t.Fatalf("imported playbooks = %v", dst.AllPlaybooks(ctx))
	}
	// Importing the same bundle again is idempotent for overrides/schedules/playbooks.
	if err := ImportBundle(ctx, dst, b); err != nil {
		t.Fatalf("second import: %v", err)
	}
	if ovs, _ := dst.ListDomainOverrides(ctx, newA.ID); len(ovs) != 1 {
		t.Fatalf("duplicate overrides after re-import: %+v", ovs)
	}
	if scs, _ := dst.ListSchedules(ctx); len(scs) != 1 {
		t.Fatalf("duplicate schedules after re-import: %+v", scs)
	}

	// Bundle for a device that has not been discovered yet: device entry is
	// skipped but overrides for that unknown MAC do not fail the import.
	unknown := b
	unknown.Devices = []model.BundleDevice{
		{PrimaryMAC: "aa:bb:cc:dd:ee:99", CustomName: "Ghost", PolicyClass: model.ClassB, BlockTelemetry: true},
	}
	unknown.Overrides = nil
	unknown.Schedules = nil
	unknown.Playbooks = map[string]bool{"B": true}
	if err := SignBundle(&unknown); err != nil {
		t.Fatal(err)
	}
	if err := ImportBundle(ctx, dst, unknown); err != nil {
		t.Fatalf("import with unknown device: %v", err)
	}
	if !dst.Playbook(ctx, model.ClassB) {
		t.Fatal("playbook from unknown-device bundle not applied")
	}

	// Import refuses unsigned/tampered bundles without changing state.
	bad := b
	bad.Schedules = nil
	if err := ImportBundle(ctx, dst, bad); !errors.Is(err, ErrBundleSignature) {
		t.Fatalf("ImportBundle tampered err = %v", err)
	}
	if scs, _ := dst.ListSchedules(ctx); len(scs) != 1 {
		t.Fatalf("schedules changed by rejected bundle: %+v", scs)
	}
}
