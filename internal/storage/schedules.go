package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/homesnitch/homesnitch/internal/model"
)

// ValidateSchedule checks fields before persistence.
func ValidateSchedule(sc model.Schedule) error {
	if sc.Name == "" {
		return errors.New("schedule name is required")
	}
	if sc.TargetType != "device" && sc.TargetType != "class" {
		return fmt.Errorf("invalid target_type %q", sc.TargetType)
	}
	if sc.TargetType == "class" && sc.TargetID != "A" && sc.TargetID != "B" && sc.TargetID != "C" && sc.TargetID != "D" {
		return fmt.Errorf("invalid class target %q", sc.TargetID)
	}
	if sc.TargetID == "" {
		return errors.New("target_id is required")
	}
	if sc.Action != "quarantine" && sc.Action != "lan_only" {
		return fmt.Errorf("invalid action %q", sc.Action)
	}
	if !validHHMM(sc.StartHHMM) || !validHHMM(sc.EndHHMM) {
		return errors.New("start_hhmm and end_hhmm must be HH:MM")
	}
	if sc.DaysMask < 0 || sc.DaysMask > 127 {
		return errors.New("days_mask must be between 0 and 127")
	}
	return nil
}

func validHHMM(s string) bool {
	if len(s) != 5 || s[2] != ':' {
		return false
	}
	var h, m int
	if _, err := fmt.Sscanf(s, "%02d:%02d", &h, &m); err != nil {
		return false
	}
	return h >= 0 && h <= 23 && m >= 0 && m <= 59
}

// CreateSchedule inserts a schedule and returns it with an ID.
func (s *Store) CreateSchedule(ctx context.Context, sc model.Schedule) (model.Schedule, error) {
	if err := ValidateSchedule(sc); err != nil {
		return sc, err
	}
	if sc.ID == "" {
		sc.ID = uuid.NewString()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO schedules(id, name, target_type, target_id, action, start_hhmm, end_hhmm, days_mask, enabled)
		VALUES(?,?,?,?,?,?,?,?,?)`, sc.ID, sc.Name, sc.TargetType, sc.TargetID, sc.Action, sc.StartHHMM, sc.EndHHMM, sc.DaysMask, boolInt(sc.Enabled))
	return sc, err
}

// ListSchedules returns all schedules.
func (s *Store) ListSchedules(ctx context.Context) ([]model.Schedule, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, target_type, target_id, action, start_hhmm, end_hhmm, days_mask, enabled
		FROM schedules ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Schedule{}
	for rows.Next() {
		var sc model.Schedule
		var enabled int
		if err := rows.Scan(&sc.ID, &sc.Name, &sc.TargetType, &sc.TargetID, &sc.Action, &sc.StartHHMM, &sc.EndHHMM, &sc.DaysMask, &enabled); err != nil {
			return nil, err
		}
		sc.Enabled = enabled != 0
		out = append(out, sc)
	}
	return out, rows.Err()
}

// UpdateSchedule replaces a schedule by ID and returns the stored value.
func (s *Store) UpdateSchedule(ctx context.Context, sc model.Schedule) (model.Schedule, error) {
	if sc.ID == "" {
		return sc, errors.New("schedule id is required")
	}
	if err := ValidateSchedule(sc); err != nil {
		return sc, err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE schedules SET name=?, target_type=?, target_id=?, action=?,
		start_hhmm=?, end_hhmm=?, days_mask=?, enabled=? WHERE id=?`,
		sc.Name, sc.TargetType, sc.TargetID, sc.Action, sc.StartHHMM, sc.EndHHMM, sc.DaysMask, boolInt(sc.Enabled), sc.ID)
	if err != nil {
		return sc, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sc, ErrNotFound
	}
	return sc, nil
}

// DeleteSchedule removes a schedule by ID.
func (s *Store) DeleteSchedule(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM schedules WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ImportBundle applies a validated bundle in one rollback-safe transaction.
// Devices are matched by primary MAC; unknown devices are ignored (they may
// simply not have been discovered yet). Existing custom fields are overwritten.
func (s *Store) ImportBundle(ctx context.Context, b model.ConfigBundle) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	for _, bd := range b.Devices {
		if !bd.PolicyClass.Valid() {
			return fmt.Errorf("bundle: invalid policy class %q for %s", bd.PolicyClass, bd.PrimaryMAC)
		}
		var id string
		err := tx.QueryRowContext(ctx, `SELECT id FROM devices WHERE primary_mac=?`, normalizeMAC(bd.PrimaryMAC)).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE devices SET custom_name=?, policy_class=?, block_telemetry=?,
			device_type=CASE WHEN ?<>'' THEN ? ELSE device_type END WHERE id=?`,
			bd.CustomName, string(bd.PolicyClass), boolInt(bd.BlockTelemetry), bd.DeviceType, bd.DeviceType, id); err != nil {
			return err
		}
	}
	// Overrides and schedules are keyed by MAC / IDs; import them transactionally.
	for _, o := range b.Overrides {
		if strings.TrimSpace(o.Domain) == "" {
			return fmt.Errorf("bundle: override for %q has an empty domain", o.DeviceID)
		}
		if o.Action != "allow" && o.Action != "block" {
			return fmt.Errorf("bundle: override for %q has invalid action %q", o.Domain, o.Action)
		}
		createdAt := o.CreatedAt
		if createdAt <= 0 {
			createdAt = time.Now().Unix()
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO device_domain_overrides(device_id, domain, action, created_at)
			SELECT id, ?, ?, ? FROM devices WHERE primary_mac=?
			ON CONFLICT(device_id, domain) DO UPDATE SET action=excluded.action, created_at=excluded.created_at`,
			strings.ToLower(strings.TrimSuffix(strings.TrimSpace(o.Domain), ".")), o.Action, createdAt, normalizeMAC(o.DeviceID)); err != nil {
			return err
		}
	}
	for _, sc := range b.Schedules {
		if err := ValidateSchedule(sc); err != nil {
			return fmt.Errorf("bundle schedule %q: %w", sc.Name, err)
		}
		if sc.ID == "" {
			sc.ID = uuid.NewString()
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schedules(id, name, target_type, target_id, action, start_hhmm, end_hhmm, days_mask, enabled)
			VALUES(?,?,?,?,?,?,?,?,?)
			ON CONFLICT(id) DO UPDATE SET name=excluded.name, target_type=excluded.target_type, target_id=excluded.target_id,
			action=excluded.action, start_hhmm=excluded.start_hhmm, end_hhmm=excluded.end_hhmm,
			days_mask=excluded.days_mask, enabled=excluded.enabled`,
			sc.ID, sc.Name, sc.TargetType, sc.TargetID, sc.Action, sc.StartHHMM, sc.EndHHMM, sc.DaysMask, boolInt(sc.Enabled)); err != nil {
			return err
		}
	}
	for k, v := range b.Playbooks {
		key, err := NormalizePlaybookKey(k)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_config(key,value,updated_at) VALUES(?,?,?)
			ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
			key, fmt.Sprintf("%t", v), time.Now().Unix()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// PlaybookSuffix is the app_config suffix for the lateral-scan auto-quarantine
// playbook. Bundle playbook keys are class letters ("A".."D").
const PlaybookSuffix = "auto_quarantine_lateral_scan"

// PlaybookConfigKey returns the app_config key for a class playbook.
func PlaybookConfigKey(class model.PolicyClass) string {
	return "playbook." + string(class) + "." + PlaybookSuffix
}

// NormalizePlaybookKey normalizes a bundle playbook key into its app_config
// key. It accepts a class letter ("A".."D") or a full
// "playbook.<class>.auto_quarantine_lateral_scan" key.
func NormalizePlaybookKey(k string) (string, error) {
	trimmed := strings.TrimSpace(k)
	upper := strings.ToUpper(trimmed)
	if len(upper) == 1 && model.PolicyClass(upper).Valid() {
		return PlaybookConfigKey(model.PolicyClass(upper)), nil
	}
	if lower := strings.ToLower(trimmed); strings.HasPrefix(lower, "playbook.") {
		rest := strings.TrimPrefix(lower, "playbook.")
		parts := strings.SplitN(rest, ".", 2)
		if len(parts) == 2 && model.PolicyClass(strings.ToUpper(parts[0])).Valid() && parts[1] == PlaybookSuffix {
			return PlaybookConfigKey(model.PolicyClass(strings.ToUpper(parts[0]))), nil
		}
	}
	return "", fmt.Errorf("bundle: invalid playbook key %q (want class letter A-D)", k)
}

// Playbook returns whether an auto-quarantine playbook is enabled for a class.
func (s *Store) Playbook(ctx context.Context, class model.PolicyClass) bool {
	key := "auto_quarantine_lateral_scan"
	return s.GetBoolConfig(ctx, "playbook."+string(class)+"."+key, false)
}

// SetPlaybook toggles an auto-quarantine playbook for class.
func (s *Store) SetPlaybook(ctx context.Context, class model.PolicyClass, enabled bool) error {
	key := "playbook." + string(class) + ".auto_quarantine_lateral_scan"
	return s.SetConfig(ctx, key, fmt.Sprintf("%t", enabled))
}

// AllPlaybooks returns auto-quarantine settings for A..D.
func (s *Store) AllPlaybooks(ctx context.Context) map[string]bool {
	out := map[string]bool{}
	for _, c := range []model.PolicyClass{model.ClassA, model.ClassB, model.ClassC, model.ClassD} {
		out[string(c)] = s.Playbook(ctx, c)
	}
	return out
}
