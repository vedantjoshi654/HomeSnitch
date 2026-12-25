// Package policy computes effective per-device policy flags from manual
// settings and active schedules, implements the playbook actions, and
// exports/imports signed configuration bundles.
package policy

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/homesnitch/homesnitch/internal/model"
	"github.com/homesnitch/homesnitch/internal/storage"
)

// Engine evaluates policy without hitting SQLite on every DNS query or packet.
// Schedules are cached in an atomic snapshot and refreshed with Reload.
type Engine struct {
	store     *storage.Store
	now       func() time.Time
	schedules atomic.Pointer[[]model.Schedule]
}

// NewEngine creates an engine and loads the current schedules once.
func NewEngine(store *storage.Store, now func() time.Time) *Engine {
	if now == nil {
		now = time.Now
	}
	e := &Engine{store: store, now: now}
	empty := []model.Schedule{}
	e.schedules.Store(&empty)
	if store != nil {
		_ = e.Reload(context.Background())
	}
	return e
}

// Now returns the engine clock.
func (e *Engine) Now() time.Time { return e.now() }

// Reload refreshes the cached schedule snapshot from storage.
func (e *Engine) Reload(ctx context.Context) error {
	if e.store == nil {
		return nil
	}
	list, err := e.store.ListSchedules(ctx)
	if err != nil {
		return err
	}
	if list == nil {
		list = []model.Schedule{}
	}
	e.schedules.Store(&list)
	return nil
}

// Schedules returns a copy of the cached schedule snapshot.
func (e *Engine) Schedules() []model.Schedule {
	p := e.schedules.Load()
	if p == nil {
		return nil
	}
	return append([]model.Schedule(nil), (*p)...)
}

// ScheduleActiveAt reports whether sc is active at time t.
//
// DaysMask bit 0 is Monday and bit 6 is Sunday, evaluated in t's location.
// The window is [start, end); a window whose start is at or after its end
// spans midnight (so the day bit refers to the day the window starts), and
// start == end means a full 24-hour window beginning at start. Disabled
// schedules and schedules with an empty day mask are never active.
func ScheduleActiveAt(sc model.Schedule, t time.Time) bool {
	if !sc.Enabled || sc.DaysMask == 0 {
		return false
	}
	start, ok1 := parseHHMM(sc.StartHHMM)
	end, ok2 := parseHHMM(sc.EndHHMM)
	if !ok1 || !ok2 {
		return false
	}
	second := t.Hour()*3600 + t.Minute()*60 + t.Second()
	startSec := start * 60
	endSec := end * 60
	// Boundaries are evaluated to the second so the window closes exactly at
	// the configured minute and opens exactly at it.
	if start == end {
		// A 24-hour window beginning at start on matching days.
		if second >= startSec {
			return dayEnabled(sc.DaysMask, t)
		}
		return dayEnabled(sc.DaysMask, t.AddDate(0, 0, -1))
	}
	if start < end {
		if second < startSec || second >= endSec {
			return false
		}
		return dayEnabled(sc.DaysMask, t)
	}
	// Overnight window (start > end): [start, 24:00) on the start day and
	// [00:00, end) on the following day.
	if second >= startSec {
		return dayEnabled(sc.DaysMask, t)
	}
	if second < endSec {
		return dayEnabled(sc.DaysMask, t.AddDate(0, 0, -1))
	}
	return false
}

func parseHHMM(s string) (int, bool) {
	var h, m int
	if len(s) != 5 || s[2] != ':' {
		return 0, false
	}
	if _, err := fmt.Sscanf(s, "%02d:%02d", &h, &m); err != nil {
		return 0, false
	}
	if h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, false
	}
	return h*60 + m, true
}

// dayEnabled maps a weekday to the schedule mask (bit 0 = Monday).
func dayEnabled(mask int, day time.Time) bool {
	bit := (int(day.Weekday()) + 6) % 7
	return mask&(1<<uint(bit)) != 0
}

func scheduleTargets(sc model.Schedule, dev model.Device) bool {
	switch sc.TargetType {
	case "device":
		return sc.TargetID == dev.ID
	case "class":
		return sc.TargetID == string(dev.PolicyClass)
	default:
		return false
	}
}

// Evaluation is the complete flag breakdown for one device.
type Evaluation struct {
	Manual    uint32
	Schedule  uint32
	Playbook  uint32
	Effective uint32
	Actions   []string
}

// Evaluate computes effective flags for dev against schedules at time t.
// Effective flags are the union of manual settings and active schedule
// actions; the auto-quarantine playbook acts by changing a device's manual
// quarantine state rather than by adding a separate flag bit.
func Evaluate(dev model.Device, schedules []model.Schedule, t time.Time) Evaluation {
	ev := Evaluation{Manual: dev.ComputeManualFlags()}
	for _, sc := range schedules {
		if !scheduleTargets(sc, dev) || !ScheduleActiveAt(sc, t) {
			continue
		}
		switch sc.Action {
		case "quarantine":
			ev.Schedule |= model.FlagDropAll
		case "lan_only":
			ev.Schedule |= model.FlagDropWAN
		default:
			continue
		}
		ev.Actions = append(ev.Actions, fmt.Sprintf("%s (%s)", sc.Name, sc.Action))
	}
	ev.Effective = ev.Manual | ev.Schedule | ev.Playbook
	return ev
}

// EffectiveFlags returns the flags that should be programmed into the datapath
// and enforced by the DNS server for dev at time t.
func (e *Engine) EffectiveFlags(dev model.Device, t time.Time) uint32 {
	var list []model.Schedule
	if p := e.schedules.Load(); p != nil {
		list = *p
	}
	return Evaluate(dev, list, t).Effective
}

// Apply annotates a device (or device summary) with its manual, schedule and
// effective flags plus active schedule names.
func (e *Engine) Apply(dev *model.Device, t time.Time) {
	var list []model.Schedule
	if p := e.schedules.Load(); p != nil {
		list = *p
	}
	ev := Evaluate(*dev, list, t)
	dev.ManualFlags = ev.Manual
	dev.ScheduleFlags = ev.Schedule
	dev.PlaybookFlags = ev.Playbook
	dev.EffectiveFlags = ev.Effective
	dev.ScheduledActions = ev.Actions
}

// AutoQuarantine applies the per-class lateral-scan auto-quarantine playbook.
// It returns true when it quarantined the device. A disabled playbook or an
// already quarantined device is a no-op.
func (e *Engine) AutoQuarantine(ctx context.Context, dev model.Device) (bool, error) {
	if e.store == nil || dev.IsQuarantined {
		return false, nil
	}
	if !e.store.Playbook(ctx, dev.PolicyClass) {
		return false, nil
	}
	q := true
	if _, err := e.store.UpdateDevicePolicy(ctx, dev.ID, model.PolicyPatch{IsQuarantined: &q}); err != nil {
		return false, err
	}
	return true, nil
}
