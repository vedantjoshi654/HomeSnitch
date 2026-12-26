package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/homesnitch/homesnitch/internal/model"
)

// InsertAlert stores an alert and returns its ID.
func (s *Store) InsertAlert(ctx context.Context, a model.Alert) (int64, error) {
	if a.TS == 0 {
		a.TS = time.Now().Unix()
	}
	if a.Metadata == nil {
		a.Metadata = map[string]any{}
	}
	meta, err := json.Marshal(a.Metadata)
	if err != nil {
		return 0, err
	}
	var deviceID any = a.DeviceID
	if a.DeviceID == "" {
		deviceID = nil
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO alerts(ts, device_id, alert_type, severity, title, plain_message, metadata_json, is_read)
		VALUES(?,?,?,?,?,?,?,?)`, a.TS, deviceID, a.AlertType, a.Severity, a.Title, a.PlainMessage, string(meta), boolInt(a.IsRead))
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListAlerts returns alerts newest first plus the total matching count.
func (s *Store) ListAlerts(ctx context.Context, f model.AlertFilter) ([]model.Alert, int, error) {
	if f.Limit <= 0 || f.Limit > 200 {
		f.Limit = 50
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	where := []string{"1=1"}
	args := []any{}
	if f.Severity != "" {
		where = append(where, "a.severity=?")
		args = append(args, f.Severity)
	}
	if f.DeviceID != "" {
		where = append(where, "a.device_id=?")
		args = append(args, f.DeviceID)
	}
	if f.UnreadOnly {
		where = append(where, "a.is_read=0")
	}
	cond := strings.Join(where, " AND ")
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM alerts a WHERE `+cond, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT a.id, a.ts, COALESCE(a.device_id,''), a.alert_type, a.severity,
		a.title, a.plain_message, COALESCE(a.metadata_json,'{}'), a.is_read
		FROM alerts a WHERE `+cond+` ORDER BY a.ts DESC, a.id DESC LIMIT ? OFFSET ?`,
		append(args, f.Limit, f.Offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []model.Alert{}
	for rows.Next() {
		var a model.Alert
		var meta string
		var read int
		if err := rows.Scan(&a.ID, &a.TS, &a.DeviceID, &a.AlertType, &a.Severity, &a.Title, &a.PlainMessage, &meta, &read); err != nil {
			return nil, 0, err
		}
		_ = json.Unmarshal([]byte(meta), &a.Metadata)
		if a.Metadata == nil {
			a.Metadata = map[string]any{}
		}
		a.IsRead = read != 0
		out = append(out, a)
	}
	return out, total, rows.Err()
}

// MarkAlertRead marks one alert read.
func (s *Store) MarkAlertRead(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `UPDATE alerts SET is_read=1 WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// MarkAllAlertsRead marks every unread alert read and returns how many rows
// changed.
func (s *Store) MarkAllAlertsRead(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE alerts SET is_read=1 WHERE is_read=0`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// UnreadAlertCount returns the number of unread alerts.
func (s *Store) UnreadAlertCount(ctx context.Context) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM alerts WHERE is_read=0`).Scan(&n)
	return n, err
}

// HasAlertSince reports whether an alert of this type for this device exists
// after a timestamp. An empty deviceID matches alerts with a null device.
func (s *Store) HasAlertSince(ctx context.Context, deviceID, alertType string, since int64) (bool, error) {
	var n int
	var err error
	if deviceID == "" {
		err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM alerts WHERE device_id IS NULL AND alert_type=? AND ts>=?`, alertType, since).Scan(&n)
	} else {
		err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM alerts WHERE device_id=? AND alert_type=? AND ts>=?`, deviceID, alertType, since).Scan(&n)
	}
	return n > 0, err
}

// GetAlert returns one alert.
func (s *Store) GetAlert(ctx context.Context, id int64) (model.Alert, error) {
	var a model.Alert
	var meta string
	var read int
	var dev sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT id, ts, device_id, alert_type, severity, title, plain_message, COALESCE(metadata_json,'{}'), is_read FROM alerts WHERE id=?`, id).
		Scan(&a.ID, &a.TS, &dev, &a.AlertType, &a.Severity, &a.Title, &a.PlainMessage, &meta, &read)
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrNotFound
	}
	if err != nil {
		return a, err
	}
	a.DeviceID = dev.String
	a.IsRead = read != 0
	_ = json.Unmarshal([]byte(meta), &a.Metadata)
	if a.Metadata == nil {
		a.Metadata = map[string]any{}
	}
	return a, nil
}
