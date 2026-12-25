package storage

import (
	"context"
	"time"

	"github.com/homesnitch/homesnitch/internal/model"
)

// EstimatedBytesPerBlockedRequest is the transparent assumption behind the
// "estimated bandwidth saved" figure. It is not measured traffic; the UI labels
// it as an estimate. 48 KiB approximates one blocked ad/tracker payload.
const EstimatedBytesPerBlockedRequest int64 = 48 * 1024

// WeeklyReceipt computes the seven-day household privacy receipt from real
// persisted DNS and traffic rows.
func (s *Store) WeeklyReceipt(ctx context.Context, now int64) (model.Receipt, error) {
	r := model.Receipt{
		GeneratedAt:        now,
		WindowEnd:          now,
		WindowStart:        now - 7*86400,
		BlockedByCategory:  map[string]int64{},
		TopBlockedDomains:  []model.DomainCount{},
		TopNightTalkers:    []model.NightTalker{},
		PerClass:           []model.ClassReceipt{},
		PerDevice:          []model.DeviceReceipt{},
		EstimateAssumption: EstimatedBytesPerBlockedRequest,
	}
	allowed, blocked, bypassed, err := s.DNSActionCounts(ctx, r.WindowStart)
	if err != nil {
		return r, err
	}
	r.AllowedTotal, r.BlockedTotal, r.BypassedTotal = allowed, blocked, bypassed
	r.BytesSavedEstimate = blocked * EstimatedBytesPerBlockedRequest

	cats, err := s.BlockedCountByCategory(ctx, r.WindowStart)
	if err != nil {
		return r, err
	}
	r.BlockedByCategory = cats
	doms, err := s.BlockedCountByDomain(ctx, r.WindowStart, 10)
	if err != nil {
		return r, err
	}
	r.TopBlockedDomains = doms

	devices, err := s.ListDevices(ctx)
	if err != nil {
		return r, err
	}
	r.ActiveDevices = len(devices)
	classIdx := map[model.PolicyClass]int{}
	for _, d := range devices {
		total, blk, _, err := s.DeviceDNSActionCounts(ctx, d.ID, r.WindowStart)
		_ = total
		if err != nil {
			return r, err
		}
		out, in, err := s.TrafficTotalsForDevice(ctx, d.ID, r.WindowStart)
		if err != nil {
			return r, err
		}
		dr := model.DeviceReceipt{
			DeviceID: d.ID, DeviceName: d.Name(), PolicyClass: d.PolicyClass,
			BlockedTotal: blk, BytesOut: out, BytesIn: in,
		}
		dr.HygieneScore, dr.HygieneNote = hygieneScore(d, blk)
		r.PerDevice = append(r.PerDevice, dr)

		if idx, ok := classIdx[d.PolicyClass]; ok {
			r.PerClass[idx].Devices++
			r.PerClass[idx].BlockedTotal += blk
			r.PerClass[idx].BytesOut += out
			r.PerClass[idx].BytesIn += in
		} else {
			classIdx[d.PolicyClass] = len(r.PerClass)
			r.PerClass = append(r.PerClass, model.ClassReceipt{
				PolicyClass: d.PolicyClass, Label: d.PolicyClass.Label(), Devices: 1,
				BlockedTotal: blk, BytesOut: out, BytesIn: in,
			})
		}
	}
	// Order per-class A, B, C, D.
	order := map[model.PolicyClass]int{model.ClassA: 0, model.ClassB: 1, model.ClassC: 2, model.ClassD: 3}
	for i := 1; i < len(r.PerClass); i++ {
		for j := i; j > 0 && order[r.PerClass[j].PolicyClass] < order[r.PerClass[j-1].PolicyClass]; j-- {
			r.PerClass[j], r.PerClass[j-1] = r.PerClass[j-1], r.PerClass[j]
		}
	}

	// Night talkers: blocked tracker attempts between 00:00 and 05:59 host
	// local time, using SQLite's localtime conversion.
	rows, err := s.db.QueryContext(ctx, `SELECT d.id, d.custom_name, d.hostname, d.vendor, d.primary_mac, d.policy_class, COUNT(*)
		FROM dns_logs l JOIN devices d ON d.id=l.device_id
		WHERE l.ts>=? AND l.action='blocked'
		  AND CAST(strftime('%H', l.ts, 'unixepoch', 'localtime') AS INTEGER) < 6
		GROUP BY d.id ORDER BY COUNT(*) DESC LIMIT 5`, r.WindowStart)
	if err != nil {
		return r, err
	}
	defer rows.Close()
	for rows.Next() {
		var nt model.NightTalker
		var custom, hostname, vendor, mac, class string
		if err := rows.Scan(&nt.DeviceID, &custom, &hostname, &vendor, &mac, &class, &nt.Count); err != nil {
			return r, err
		}
		nt.PolicyClass = model.PolicyClass(class)
		d := model.Device{CustomName: custom, Hostname: hostname, Vendor: vendor, PrimaryMAC: mac}
		nt.DeviceName = d.Name()
		r.TopNightTalkers = append(r.TopNightTalkers, nt)
	}
	return r, rows.Err()
}

// hygieneScore is a deterministic, explainable score derived from persisted
// state. It is a hygiene/coverage indicator, not a security guarantee.
func hygieneScore(d model.Device, blocked7d int64) (int, string) {
	score := 50
	note := "Basic protection"
	if d.BlockTelemetry {
		score += 20
		note = "DNS telemetry blocking on"
	} else {
		note = "DNS telemetry blocking off"
	}
	if d.PolicyClass == model.ClassA || d.PolicyClass == model.ClassB {
		score += 15
	} else if d.PolicyClass == model.ClassC {
		score += 10
		if d.IsLanOnly {
			score += 10
			note += "; camera lockdown on"
		} else {
			note += "; consider Local-Only"
		}
	} else {
		note += "; unclassified device"
	}
	if d.IsQuarantined {
		score = 100
		note = "Quarantined (internet paused)"
	}
	// Heavy tracker activity slightly lowers confidence in the device, but the
	// score is floored so a chatty smart device never looks "unsafe" purely
	// because the sinkhole did its job.
	penalty := int(blocked7d / 250)
	if penalty > 20 {
		penalty = 20
	}
	score -= penalty
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	return score, note
}

// SinceDays returns now - days*86400.
func SinceDays(now int64, days int) int64 { return now - int64(days)*86400 }

// LocalDayStart returns the Unix timestamp of local midnight for t.
func LocalDayStart(t time.Time) int64 {
	y, m, d := t.Date()
	return time.Date(y, m, d, 0, 0, 0, 0, t.Location()).Unix()
}
