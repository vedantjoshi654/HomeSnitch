package storage

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/homesnitch/homesnitch/internal/model"
)

// UpsertTrafficBatch writes a batch of 5-minute flow deltas in one transaction.
func (s *Store) UpsertTrafficBatch(ctx context.Context, records []model.TrafficRecord) error {
	if len(records) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO traffic_stats
		(bucket_ts, device_id, dst_ip, dst_port, proto, country_code, asn_org, domain_hint, bytes_out, bytes_in, packets)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(bucket_ts, device_id, dst_ip, dst_port, proto) DO UPDATE SET
			bytes_out=bytes_out+excluded.bytes_out,
			bytes_in=bytes_in+excluded.bytes_in,
			packets=packets+excluded.packets,
			country_code=CASE WHEN country_code='' THEN excluded.country_code ELSE country_code END,
			asn_org=CASE WHEN asn_org='' OR asn_org='Unresolved (Add GeoLite2 .mmdb)' THEN excluded.asn_org ELSE asn_org END,
			domain_hint=CASE WHEN domain_hint='' THEN excluded.domain_hint ELSE domain_hint END`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, r := range records {
		if r.BucketTS <= 0 {
			r.BucketTS = FloorBucket(time.Now().Unix())
		}
		if r.ASNOrg == "" {
			r.ASNOrg = "Unresolved (Add GeoLite2 .mmdb)"
		}
		if _, err := stmt.ExecContext(ctx, r.BucketTS, r.DeviceID, r.DstIP, r.DstPort, r.Proto,
			r.Country, r.ASNOrg, r.DomainHint, r.BytesOut, r.BytesIn, r.Packets); err != nil {
			return fmt.Errorf("upsert traffic %s:%d: %w", r.DstIP, r.DstPort, err)
		}
	}
	return tx.Commit()
}

// FloorBucket floors a Unix timestamp to a 5-minute boundary.
func FloorBucket(ts int64) int64 { return ts - floorMod(ts, 300) }

func floorMod(a, b int64) int64 {
	m := a % b
	if m < 0 {
		m += b
	}
	return m
}

// HourlyTraffic returns per-hour totals for the device since the given time.
// Incomplete current hours are included because the query reads the 5-minute
// buckets directly.
func (s *Store) HourlyTraffic(ctx context.Context, deviceID string, since int64) ([]model.TrafficPoint, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT (bucket_ts/3600)*3600 AS hour_ts,
		COALESCE(SUM(bytes_out),0), COALESCE(SUM(bytes_in),0), COALESCE(SUM(packets),0)
		FROM traffic_stats WHERE device_id=? AND bucket_ts>=?
		GROUP BY hour_ts ORDER BY hour_ts`, deviceID, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.TrafficPoint{}
	for rows.Next() {
		var p model.TrafficPoint
		if err := rows.Scan(&p.TS, &p.BytesOut, &p.BytesIn, &p.Packets); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// TopDestinations returns the largest destinations for a device since a time.
func (s *Store) TopDestinations(ctx context.Context, deviceID string, since int64, limit int) ([]model.Destination, error) {
	if limit <= 0 {
		limit = 10
	}
	rows, err := s.db.QueryContext(ctx, `SELECT dst_ip, dst_port, proto,
		COALESCE(MAX(country_code),''), COALESCE(MAX(asn_org),''), COALESCE(MAX(NULLIF(domain_hint,'')),''),
		COALESCE(SUM(bytes_out),0), COALESCE(SUM(bytes_in),0), COALESCE(SUM(packets),0)
		FROM traffic_stats WHERE device_id=? AND bucket_ts>=?
		GROUP BY dst_ip, dst_port, proto
		ORDER BY (SUM(bytes_out)+SUM(bytes_in)) DESC LIMIT ?`, deviceID, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Destination{}
	for rows.Next() {
		var d model.Destination
		if err := rows.Scan(&d.DstIP, &d.DstPort, &d.Proto, &d.Country, &d.ASNOrg, &d.Domain, &d.BytesOut, &d.BytesIn, &d.Packets); err != nil {
			return nil, err
		}
		d.Bytes = d.BytesOut + d.BytesIn
		out = append(out, d)
	}
	return out, rows.Err()
}

// TrafficTotals returns total outbound/inbound bytes since a timestamp.
func (s *Store) TrafficTotals(ctx context.Context, since int64) (out, in int64, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(bytes_out),0), COALESCE(SUM(bytes_in),0)
		FROM traffic_stats WHERE bucket_ts>=?`, since).Scan(&out, &in)
	return
}

// TrafficTotalsForDevice returns total outbound/inbound bytes for one device.
func (s *Store) TrafficTotalsForDevice(ctx context.Context, deviceID string, since int64) (out, in int64, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(bytes_out),0), COALESCE(SUM(bytes_in),0)
		FROM traffic_stats WHERE device_id=? AND bucket_ts>=?`, deviceID, since).Scan(&out, &in)
	return
}

// RollupAndPrune aggregates completed hours into traffic_hourly, prunes data
// older than 30 days (read alerts only), and runs incremental vacuum.
func (s *Store) RollupAndPrune(ctx context.Context, now int64) (RollupResult, error) {
	var res RollupResult
	hourFloor := now - floorMod(now, 3600)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer tx.Rollback() //nolint:errcheck

	r, err := tx.ExecContext(ctx, `INSERT INTO traffic_hourly
		(hour_ts, device_id, bytes_out, bytes_in, packets, unique_dst_ips)
		SELECT (bucket_ts/3600)*3600 AS hour_ts, device_id,
		       SUM(bytes_out), SUM(bytes_in), SUM(packets), COUNT(DISTINCT dst_ip)
		FROM traffic_stats WHERE bucket_ts < ?
		GROUP BY hour_ts, device_id
		ON CONFLICT(hour_ts, device_id) DO UPDATE SET
			bytes_out=excluded.bytes_out, bytes_in=excluded.bytes_in,
			packets=excluded.packets, unique_dst_ips=excluded.unique_dst_ips`, hourFloor)
	if err != nil {
		return res, fmt.Errorf("rollup hourly: %w", err)
	}
	res.HourlyRows, _ = r.RowsAffected()

	cutoff := now - 30*86400
	r, err = tx.ExecContext(ctx, `DELETE FROM traffic_stats WHERE bucket_ts < ?`, cutoff)
	if err != nil {
		return res, fmt.Errorf("prune traffic_stats: %w", err)
	}
	res.TrafficPruned, _ = r.RowsAffected()

	r, err = tx.ExecContext(ctx, `DELETE FROM dns_logs WHERE ts < ?`, cutoff)
	if err != nil {
		return res, fmt.Errorf("prune dns_logs: %w", err)
	}
	res.DNSPruned, _ = r.RowsAffected()

	r, err = tx.ExecContext(ctx, `DELETE FROM alerts WHERE is_read=1 AND ts < ?`, cutoff)
	if err != nil {
		return res, fmt.Errorf("prune alerts: %w", err)
	}
	res.AlertsPruned, _ = r.RowsAffected()

	if err := tx.Commit(); err != nil {
		return res, err
	}
	// incremental_vacuum cannot run inside a transaction with pending writes.
	_, _ = s.db.ExecContext(ctx, `PRAGMA incremental_vacuum`)
	res.RanAt = now
	return res, nil
}

// RollupResult reports what a RollupAndPrune pass changed.
type RollupResult struct {
	HourlyRows    int64 `json:"hourly_rows"`
	TrafficPruned int64 `json:"traffic_pruned"`
	DNSPruned     int64 `json:"dns_pruned"`
	AlertsPruned  int64 `json:"alerts_pruned"`
	RanAt         int64 `json:"ran_at"`
}

// HourlyTotals returns rolled-up hourly rows for a device.
func (s *Store) HourlyTotals(ctx context.Context, deviceID string, since int64) ([]model.TrafficPoint, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT hour_ts, bytes_out, bytes_in, packets
		FROM traffic_hourly WHERE device_id=? AND hour_ts>=? ORDER BY hour_ts`, deviceID, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.TrafficPoint{}
	for rows.Next() {
		var p model.TrafficPoint
		if err := rows.Scan(&p.TS, &p.BytesOut, &p.BytesIn, &p.Packets); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// TrafficBucketsSince returns raw flow rows, used by anomaly baseline checks.
func (s *Store) TrafficBucketsSince(ctx context.Context, since int64) ([]model.TrafficRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT bucket_ts, device_id, dst_ip, dst_port, proto,
		COALESCE(country_code,''), COALESCE(asn_org,''), COALESCE(domain_hint,''), bytes_out, bytes_in, packets
		FROM traffic_stats WHERE bucket_ts>=? ORDER BY bucket_ts`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.TrafficRecord{}
	for rows.Next() {
		var r model.TrafficRecord
		if err := rows.Scan(&r.BucketTS, &r.DeviceID, &r.DstIP, &r.DstPort, &r.Proto, &r.Country, &r.ASNOrg, &r.DomainHint, &r.BytesOut, &r.BytesIn, &r.Packets); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// LatestTrafficBucket returns the newest bucket timestamp, or 0.
func (s *Store) LatestTrafficBucket(ctx context.Context) (int64, error) {
	var ts sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT MAX(bucket_ts) FROM traffic_stats`).Scan(&ts)
	return ts.Int64, err
}

// DeviceCountryPackets returns total packets per non-LAN country_code for a
// device inside [since, until).
func (s *Store) DeviceCountryPackets(ctx context.Context, deviceID string, since, until int64) (map[string]int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT country_code, COALESCE(SUM(packets),0)
		FROM traffic_stats
		WHERE device_id=? AND bucket_ts>=? AND bucket_ts<? AND country_code<>'' AND country_code<>'LAN'
		GROUP BY country_code`, deviceID, since, until)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var cc string
		var pkts int64
		if err := rows.Scan(&cc, &pkts); err != nil {
			return nil, err
		}
		out[cc] = pkts
	}
	return out, rows.Err()
}

// CurrentHourOutbound returns outbound bytes and top destination for a device
// in the hour starting at hourStart.
func (s *Store) CurrentHourOutbound(ctx context.Context, deviceID string, hourStart int64) (bytesOut int64, topCountry, topASN string, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(bytes_out),0) FROM traffic_stats WHERE device_id=? AND bucket_ts>=?`,
		deviceID, hourStart).Scan(&bytesOut)
	if err != nil {
		return 0, "", "", err
	}
	_ = s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(country_code),''), COALESCE(MAX(asn_org),'')
		FROM traffic_stats WHERE device_id=? AND bucket_ts>=?
		GROUP BY dst_ip ORDER BY SUM(bytes_out) DESC LIMIT 1`, deviceID, hourStart).Scan(&topCountry, &topASN)
	return bytesOut, topCountry, topASN, nil
}
