package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/homesnitch/homesnitch/internal/model"
)

// InsertDNSLogs writes a batch of DNS decisions in one transaction.
func (s *Store) InsertDNSLogs(ctx context.Context, logs []model.DNSLog) error {
	if len(logs) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO dns_logs(ts, device_id, domain, qtype, category, action)
		VALUES(?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, l := range logs {
		if l.TS == 0 {
			l.TS = time.Now().Unix()
		}
		if l.Category == "" {
			l.Category = "clean"
		}
		if _, err := stmt.ExecContext(ctx, l.TS, l.DeviceID, l.Domain, l.QType, l.Category, l.Action); err != nil {
			return fmt.Errorf("insert dns log %q: %w", l.Domain, err)
		}
	}
	return tx.Commit()
}

// RecentDNS returns the newest DNS decisions for a device.
func (s *Store) RecentDNS(ctx context.Context, deviceID string, limit int) ([]model.DNSLog, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, ts, device_id, domain, qtype, category, action
		FROM dns_logs WHERE device_id=? ORDER BY ts DESC, id DESC LIMIT ?`, deviceID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.DNSLog{}
	for rows.Next() {
		var l model.DNSLog
		if err := rows.Scan(&l.ID, &l.TS, &l.DeviceID, &l.Domain, &l.QType, &l.Category, &l.Action); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// BypassDomains returns domains that were allowed because an active bypass
// window prevented a block. It powers the one-click "Always allow" list.
func (s *Store) BypassDomains(ctx context.Context, deviceID string, since int64) ([]model.BypassDomain, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT domain, COALESCE(MAX(category),'clean'), COUNT(*), MIN(ts), MAX(ts)
		FROM dns_logs WHERE device_id=? AND ts>=? AND action='bypassed'
		GROUP BY domain ORDER BY MAX(ts) DESC LIMIT 100`, deviceID, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.BypassDomain{}
	for rows.Next() {
		var b model.BypassDomain
		if err := rows.Scan(&b.Domain, &b.Category, &b.Count, &b.FirstSeen, &b.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// DNSActionCounts returns total decisions by action since a timestamp.
func (s *Store) DNSActionCounts(ctx context.Context, since int64) (allowed, blocked, bypassed int64, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT
		COALESCE(SUM(CASE WHEN action='allowed' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN action='blocked' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN action='bypassed' THEN 1 ELSE 0 END),0)
		FROM dns_logs WHERE ts>=?`, since).Scan(&allowed, &blocked, &bypassed)
	return
}

// DeviceDNSActionCounts returns per-device counts since a timestamp.
func (s *Store) DeviceDNSActionCounts(ctx context.Context, deviceID string, since int64) (total, blocked, bypassed int64, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT COUNT(*),
		COALESCE(SUM(CASE WHEN action='blocked' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN action='bypassed' THEN 1 ELSE 0 END),0)
		FROM dns_logs WHERE device_id=? AND ts>=?`, deviceID, since).Scan(&total, &blocked, &bypassed)
	return
}

// BlockedCountByDomain returns the most frequently blocked domains.
func (s *Store) BlockedCountByDomain(ctx context.Context, since int64, limit int) ([]model.DomainCount, error) {
	if limit <= 0 {
		limit = 10
	}
	rows, err := s.db.QueryContext(ctx, `SELECT domain, COUNT(*) FROM dns_logs
		WHERE ts>=? AND action='blocked' GROUP BY domain ORDER BY COUNT(*) DESC, domain LIMIT ?`, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.DomainCount{}
	for rows.Next() {
		var d model.DomainCount
		if err := rows.Scan(&d.Domain, &d.Count); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// BlockedCountByCategory returns blocked counts per category since a timestamp.
func (s *Store) BlockedCountByCategory(ctx context.Context, since int64) (map[string]int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT category, COUNT(*) FROM dns_logs
		WHERE ts>=? AND action='blocked' GROUP BY category`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var cat string
		var n int64
		if err := rows.Scan(&cat, &n); err != nil {
			return nil, err
		}
		out[cat] = n
	}
	return out, rows.Err()
}

// DomainQueryCount returns how many local DNS queries a device made for domain.
func (s *Store) DomainQueryCount(ctx context.Context, deviceID, domain string, since int64) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM dns_logs WHERE device_id=? AND domain=? AND ts>=?`,
		deviceID, domain, since).Scan(&n)
	return n, err
}

// BypassDomainsEver returns bypassed domains regardless of recency.
func (s *Store) BypassDomainsEver(ctx context.Context, deviceID string, since int64) ([]model.BypassDomain, error) {
	return s.BypassDomains(ctx, deviceID, since)
}

// LatestDNS returns the newest DNS log row for a domain, used by tests and
// bypass-domain auditing.
func (s *Store) LatestDNS(ctx context.Context, deviceID, domain string) (model.DNSLog, error) {
	var l model.DNSLog
	err := s.db.QueryRowContext(ctx, `SELECT id, ts, device_id, domain, qtype, category, action
		FROM dns_logs WHERE device_id=? AND domain=? ORDER BY ts DESC, id DESC LIMIT 1`, deviceID, domain).
		Scan(&l.ID, &l.TS, &l.DeviceID, &l.Domain, &l.QType, &l.Category, &l.Action)
	if errors.Is(err, sql.ErrNoRows) {
		return l, ErrNotFound
	}
	return l, err
}
