package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/homesnitch/homesnitch/internal/model"
)

const deviceColumns = `id, primary_mac, current_ip, hostname, vendor, dhcp_fingerprint, dhcp_vendor_class, mdns_services, device_type, policy_class, custom_name, is_quarantined, is_lan_only, block_telemetry, arp_intercept, bypass_until, first_seen, last_seen`

type scanner interface {
	Scan(dest ...any) error
}

func scanDevice(sc scanner) (model.Device, error) {
	var d model.Device
	var mdns, class string
	var quarantined, lanOnly, blockTelemetry, arp int
	err := sc.Scan(&d.ID, &d.PrimaryMAC, &d.CurrentIP, &d.Hostname, &d.Vendor,
		&d.DHCPFingerprint, &d.DHCPVendorClass, &mdns, &d.DeviceType, &class,
		&d.CustomName, &quarantined, &lanOnly, &blockTelemetry, &arp,
		&d.BypassUntil, &d.FirstSeen, &d.LastSeen)
	if err != nil {
		return d, err
	}
	d.PolicyClass = model.PolicyClass(class)
	if mdns != "" {
		_ = json.Unmarshal([]byte(mdns), &d.MDNSServices)
	}
	if d.MDNSServices == nil {
		d.MDNSServices = []string{}
	}
	d.IsQuarantined = quarantined != 0
	d.IsLanOnly = lanOnly != 0
	d.BlockTelemetry = blockTelemetry != 0
	d.ARPIntercept = arp != 0
	d.ManualFlags = d.ComputeManualFlags()
	d.EffectiveFlags = d.ManualFlags
	return d, nil
}

// UpsertDiscovered creates a device for an unseen MAC or refreshes identity
// fields for an existing one. It never overwrites owner-assigned custom names,
// policy classes, or toggles. The bool reports whether a new device was created.
func (s *Store) UpsertDiscovered(ctx context.Context, obs model.DiscoveryObservation) (model.Device, bool, error) {
	mac := normalizeMAC(obs.MAC)
	if mac == "" {
		return model.Device{}, false, errors.New("discovery observation has empty MAC")
	}
	now := time.Now().Unix()
	if obs.LastSeen > 0 {
		now = obs.LastSeen
	}
	first := obs.FirstSeen
	if first <= 0 {
		first = now
	}
	if obs.PolicyClass == "" || !obs.PolicyClass.Valid() {
		obs.PolicyClass = model.ClassD
	}
	if obs.Vendor == "" {
		obs.Vendor = "Unknown"
	}
	if obs.DeviceType == "" {
		obs.DeviceType = "Unknown"
	}
	if obs.IP == "" {
		obs.IP = "0.0.0.0"
	}
	services := append([]string(nil), obs.MDNSServices...)
	sort.Strings(services)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return model.Device{}, false, err
	}
	defer tx.Rollback() //nolint:errcheck

	var id string
	err = tx.QueryRowContext(ctx,
		`SELECT device_id FROM device_macs WHERE mac=?`, mac).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		err = tx.QueryRowContext(ctx, `SELECT id FROM devices WHERE primary_mac=?`, mac).Scan(&id)
	}
	created := false
	switch {
	case errors.Is(err, sql.ErrNoRows):
		created = true
		id = uuid.NewString()
		svcJSON, _ := json.Marshal(services)
		if _, err := tx.ExecContext(ctx, `INSERT INTO devices
			(id, primary_mac, current_ip, hostname, vendor, dhcp_fingerprint,
			 dhcp_vendor_class, mdns_services, device_type, policy_class, custom_name,
			 is_quarantined, is_lan_only, block_telemetry, arp_intercept, bypass_until,
			 first_seen, last_seen)
			VALUES(?,?,?,?,?,?,?,?,?,?,'',0,0,?,0,0,?,?)`,
			id, mac, obs.IP, obs.Hostname, obs.Vendor, obs.DHCPFingerprint,
			obs.DHCPVendorClass, string(svcJSON), obs.DeviceType, string(obs.PolicyClass),
			boolInt(model.DefaultBlockTelemetry), first, now); err != nil {
			return model.Device{}, false, fmt.Errorf("insert device: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO device_macs(mac, device_id, first_seen, last_seen) VALUES(?,?,?,?)
			 ON CONFLICT(mac) DO UPDATE SET last_seen=excluded.last_seen`,
			mac, id, first, now); err != nil {
			return model.Device{}, false, fmt.Errorf("insert device mac: %w", err)
		}
	case err != nil:
		return model.Device{}, false, err
	default:
		// Merge non-empty identity evidence. Never downgrade known fields.
		if _, err := tx.ExecContext(ctx, `UPDATE devices SET
			current_ip = CASE WHEN ? <> '' AND ? <> '0.0.0.0' THEN ? ELSE current_ip END,
			hostname = CASE WHEN ? <> '' THEN ? ELSE hostname END,
			vendor = CASE WHEN ? <> '' AND ? <> 'Unknown' THEN ? ELSE vendor END,
			dhcp_fingerprint = CASE WHEN ? <> '' THEN ? ELSE dhcp_fingerprint END,
			dhcp_vendor_class = CASE WHEN ? <> '' THEN ? ELSE dhcp_vendor_class END,
			device_type = CASE WHEN ? <> '' AND ? <> 'Unknown' THEN ? ELSE device_type END,
			last_seen = MAX(last_seen, ?)
			WHERE id=?`,
			obs.IP, obs.IP, obs.IP,
			obs.Hostname, obs.Hostname,
			obs.Vendor, obs.Vendor, obs.Vendor,
			obs.DHCPFingerprint, obs.DHCPFingerprint,
			obs.DHCPVendorClass, obs.DHCPVendorClass,
			obs.DeviceType, obs.DeviceType, obs.DeviceType,
			now, id); err != nil {
			return model.Device{}, false, fmt.Errorf("refresh device: %w", err)
		}
		if len(services) > 0 {
			var existingJSON string
			if err := tx.QueryRowContext(ctx, `SELECT mdns_services FROM devices WHERE id=?`, id).Scan(&existingJSON); err != nil {
				return model.Device{}, false, err
			}
			var existing []string
			_ = json.Unmarshal([]byte(existingJSON), &existing)
			merged := mergeStrings(existing, services)
			b, _ := json.Marshal(merged)
			if _, err := tx.ExecContext(ctx, `UPDATE devices SET mdns_services=? WHERE id=?`, string(b), id); err != nil {
				return model.Device{}, false, err
			}
		}
		if mac != "" {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO device_macs(mac, device_id, first_seen, last_seen) VALUES(?,?,?,?)
				 ON CONFLICT(mac) DO UPDATE SET last_seen=MAX(last_seen, excluded.last_seen)`,
				mac, id, first, now); err != nil {
				return model.Device{}, false, fmt.Errorf("refresh device mac: %w", err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return model.Device{}, false, err
	}
	d, err := s.GetDevice(ctx, id)
	return d, created, err
}

func mergeStrings(a, b []string) []string {
	set := make(map[string]struct{}, len(a)+len(b))
	for _, v := range a {
		if v != "" {
			set[v] = struct{}{}
		}
	}
	for _, v := range b {
		if v != "" {
			set[v] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for v := range set {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// GetDevice loads one device by ID.
func (s *Store) GetDevice(ctx context.Context, id string) (model.Device, error) {
	d, err := scanDevice(s.db.QueryRowContext(ctx,
		`SELECT `+deviceColumns+` FROM devices WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return d, ErrNotFound
	}
	return d, err
}

// GetDeviceByIP resolves an IP to a device (for DNS attribution).
func (s *Store) GetDeviceByIP(ctx context.Context, ip string) (model.Device, error) {
	d, err := scanDevice(s.db.QueryRowContext(ctx,
		`SELECT `+deviceColumns+` FROM devices WHERE current_ip=? ORDER BY last_seen DESC LIMIT 1`, ip))
	if errors.Is(err, sql.ErrNoRows) {
		return d, ErrNotFound
	}
	return d, err
}

// GetDeviceByMAC resolves any known MAC (primary or merged) to a device.
func (s *Store) GetDeviceByMAC(ctx context.Context, mac string) (model.Device, error) {
	mac = normalizeMAC(mac)
	d, err := scanDevice(s.db.QueryRowContext(ctx,
		`SELECT d.`+strings.ReplaceAll(deviceColumns, ", ", ", d.")+` FROM devices d
		 JOIN device_macs m ON m.device_id=d.id WHERE m.mac=?`, mac))
	if errors.Is(err, sql.ErrNoRows) {
		return d, ErrNotFound
	}
	return d, err
}

// ListDevices returns all devices ordered by class then most recently seen.
func (s *Store) ListDevices(ctx context.Context) ([]model.Device, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+deviceColumns+` FROM devices ORDER BY policy_class, last_seen DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Device{}
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// ListDeviceMACs returns all MACs mapped to a device.
func (s *Store) ListDeviceMACs(ctx context.Context, deviceID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT mac FROM device_macs WHERE device_id=? ORDER BY first_seen`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var m string
		if err := rows.Scan(&m); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ListDeviceSummaries returns device rows plus real 24h traffic/DNS totals.
func (s *Store) ListDeviceSummaries(ctx context.Context, now int64) ([]model.DeviceSummary, error) {
	since := now - 86400
	rows, err := s.db.QueryContext(ctx, `SELECT `+strings.ReplaceAll(deviceColumns, ", ", ", d.")+`,
		COALESCE((SELECT SUM(t.bytes_out) FROM traffic_stats t WHERE t.device_id=d.id AND t.bucket_ts>=?),0),
		COALESCE((SELECT SUM(t.bytes_in) FROM traffic_stats t WHERE t.device_id=d.id AND t.bucket_ts>=?),0),
		COALESCE((SELECT COUNT(*) FROM dns_logs l WHERE l.device_id=d.id AND l.ts>=? AND l.action='blocked'),0),
		COALESCE((SELECT COUNT(*) FROM dns_logs l WHERE l.device_id=d.id AND l.ts>=?),0),
		COALESCE((SELECT COUNT(*) FROM dns_logs l WHERE l.device_id=d.id AND l.ts>=? AND l.action='bypassed'),0)
		FROM devices d ORDER BY d.policy_class, d.last_seen DESC`, since, since, since, since, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.DeviceSummary{}
	for rows.Next() {
		var ds model.DeviceSummary
		var mdns, class string
		var quarantined, lanOnly, blockTelemetry, arp int
		if err := rows.Scan(&ds.ID, &ds.PrimaryMAC, &ds.CurrentIP, &ds.Hostname, &ds.Vendor,
			&ds.DHCPFingerprint, &ds.DHCPVendorClass, &mdns, &ds.DeviceType, &class,
			&ds.CustomName, &quarantined, &lanOnly, &blockTelemetry, &arp,
			&ds.BypassUntil, &ds.FirstSeen, &ds.LastSeen,
			&ds.BytesOut24h, &ds.BytesIn24h, &ds.BlockedDNS24h, &ds.TotalDNS24h, &ds.BypassedDNS24h); err != nil {
			return nil, err
		}
		ds.PolicyClass = model.PolicyClass(class)
		if mdns != "" {
			_ = json.Unmarshal([]byte(mdns), &ds.MDNSServices)
		}
		if ds.MDNSServices == nil {
			ds.MDNSServices = []string{}
		}
		ds.IsQuarantined = quarantined != 0
		ds.IsLanOnly = lanOnly != 0
		ds.BlockTelemetry = blockTelemetry != 0
		ds.ARPIntercept = arp != 0
		ds.ManualFlags = ds.ComputeManualFlags()
		ds.EffectiveFlags = ds.ManualFlags
		ds.BytesTotal24h = ds.BytesOut24h + ds.BytesIn24h
		ds.ActiveBypass = ds.BypassUntil > now
		if ds.ActiveBypass {
			ds.BypassRemainingS = ds.BypassUntil - now
		}
		out = append(out, ds)
	}
	return out, rows.Err()
}

// UpdateDevicePolicy applies a partial owner update and returns the fresh row.
func (s *Store) UpdateDevicePolicy(ctx context.Context, id string, p model.PolicyPatch) (model.Device, error) {
	d, err := s.GetDevice(ctx, id)
	if err != nil {
		return d, err
	}
	if p.CustomName != nil {
		d.CustomName = strings.TrimSpace(*p.CustomName)
	}
	if p.PolicyClass != nil {
		if !p.PolicyClass.Valid() {
			return d, fmt.Errorf("invalid policy_class %q", *p.PolicyClass)
		}
		d.PolicyClass = *p.PolicyClass
	}
	if p.IsQuarantined != nil {
		d.IsQuarantined = *p.IsQuarantined
	}
	if p.IsLanOnly != nil {
		d.IsLanOnly = *p.IsLanOnly
	}
	if p.BlockTelemetry != nil {
		d.BlockTelemetry = *p.BlockTelemetry
	}
	if p.ARPIntercept != nil {
		d.ARPIntercept = *p.ARPIntercept
	}
	if p.DeviceType != nil && strings.TrimSpace(*p.DeviceType) != "" {
		d.DeviceType = strings.TrimSpace(*p.DeviceType)
	}
	// Quarantine and Local-Only are mutually exclusive in the UI; quarantine
	// is the stronger restriction, so clear lan_only when quarantining.
	if d.IsQuarantined {
		d.IsLanOnly = false
	}
	_, err = s.db.ExecContext(ctx, `UPDATE devices SET
		custom_name=?, policy_class=?, is_quarantined=?, is_lan_only=?,
		block_telemetry=?, arp_intercept=?, device_type=? WHERE id=?`,
		d.CustomName, string(d.PolicyClass), boolInt(d.IsQuarantined), boolInt(d.IsLanOnly),
		boolInt(d.BlockTelemetry), boolInt(d.ARPIntercept), d.DeviceType, id)
	if err != nil {
		return d, err
	}
	d.ManualFlags = d.ComputeManualFlags()
	d.EffectiveFlags = d.ManualFlags
	return d, nil
}

// SetBypass sets or clears a device's bypass deadline.
func (s *Store) SetBypass(ctx context.Context, id string, until int64) error {
	res, err := s.db.ExecContext(ctx, `UPDATE devices SET bypass_until=? WHERE id=?`, until, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// AddDomainOverride upserts a per-device domain allow/block rule.
func (s *Store) AddDomainOverride(ctx context.Context, deviceID, domain, action string) error {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if domain == "" {
		return errors.New("domain must not be empty")
	}
	if action != "allow" && action != "block" {
		return fmt.Errorf("invalid override action %q", action)
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO device_domain_overrides(device_id, domain, action, created_at)
		VALUES(?,?,?,?)
		ON CONFLICT(device_id, domain) DO UPDATE SET action=excluded.action, created_at=excluded.created_at`,
		deviceID, domain, action, time.Now().Unix())
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteDomainOverride removes a per-device override.
func (s *Store) DeleteDomainOverride(ctx context.Context, deviceID, domain string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM device_domain_overrides WHERE device_id=? AND domain=?`,
		deviceID, strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), ".")))
	return err
}

// ListDomainOverrides returns all overrides for a device.
func (s *Store) ListDomainOverrides(ctx context.Context, deviceID string) ([]model.DomainOverride, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT device_id, domain, action, created_at FROM device_domain_overrides WHERE device_id=? ORDER BY domain`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.DomainOverride{}
	for rows.Next() {
		var o model.DomainOverride
		if err := rows.Scan(&o.DeviceID, &o.Domain, &o.Action, &o.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// ListAllDomainOverrides returns every per-device override with DeviceID set
// to the owning device's primary MAC, the portable key used by config bundles.
func (s *Store) ListAllDomainOverrides(ctx context.Context) ([]model.DomainOverride, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT d.primary_mac, o.domain, o.action, o.created_at
		 FROM device_domain_overrides o JOIN devices d ON d.id = o.device_id
		 ORDER BY d.primary_mac, o.domain`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.DomainOverride{}
	for rows.Next() {
		var o model.DomainOverride
		if err := rows.Scan(&o.DeviceID, &o.Domain, &o.Action, &o.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// MergeDevices folds secondaryID into primaryID inside one transaction. It
// preserves as much history as possible: DNS logs and alerts are re-parented,
// traffic rows are added into colliding buckets, and secondary MACs are moved
// to the primary before the secondary device row is removed.
func (s *Store) MergeDevices(ctx context.Context, primaryID, secondaryID string) error {
	if primaryID == secondaryID {
		return errors.New("cannot merge a device into itself")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM devices WHERE id IN (?,?)`, primaryID, secondaryID).Scan(&exists); err != nil {
		return err
	}
	if exists != 2 {
		return ErrNotFound
	}
	// Move MAC aliases, then the secondary's primary MAC too.
	rows, err := tx.QueryContext(ctx, `SELECT mac, first_seen, last_seen FROM device_macs WHERE device_id=?`, secondaryID)
	if err != nil {
		return err
	}
	type macRow struct {
		mac         string
		first, last int64
	}
	var macs []macRow
	for rows.Next() {
		var m macRow
		if err := rows.Scan(&m.mac, &m.first, &m.last); err != nil {
			rows.Close()
			return err
		}
		macs = append(macs, m)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var secondaryMAC string
	if err := tx.QueryRowContext(ctx, `SELECT primary_mac FROM devices WHERE id=?`, secondaryID).Scan(&secondaryMAC); err != nil {
		return err
	}
	var secondaryFirst, secondaryLast int64
	if err := tx.QueryRowContext(ctx, `SELECT first_seen, last_seen FROM devices WHERE id=?`, secondaryID).Scan(&secondaryFirst, &secondaryLast); err != nil {
		return err
	}
	macs = append(macs, macRow{secondaryMAC, secondaryFirst, secondaryLast})
	for _, m := range macs {
		if _, err := tx.ExecContext(ctx, `DELETE FROM device_macs WHERE mac=?`, m.mac); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO device_macs(mac, device_id, first_seen, last_seen) VALUES(?,?,?,?)`,
			m.mac, primaryID, m.first, m.last); err != nil {
			return err
		}
	}
	// DNS history.
	if _, err := tx.ExecContext(ctx, `UPDATE dns_logs SET device_id=? WHERE device_id=?`, primaryID, secondaryID); err != nil {
		return err
	}
	// Alerts.
	if _, err := tx.ExecContext(ctx, `UPDATE alerts SET device_id=? WHERE device_id=?`, primaryID, secondaryID); err != nil {
		return err
	}
	// Overrides: primary wins on conflict.
	if _, err := tx.ExecContext(ctx, `INSERT INTO device_domain_overrides(device_id, domain, action, created_at)
		SELECT ?, domain, action, created_at FROM device_domain_overrides WHERE device_id=?
		ON CONFLICT(device_id, domain) DO NOTHING`, primaryID, secondaryID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM device_domain_overrides WHERE device_id=?`, secondaryID); err != nil {
		return err
	}
	// Traffic: fold each secondary bucket into primary, adding collisions.
	trafficRows, err := tx.QueryContext(ctx, `SELECT bucket_ts, dst_ip, dst_port, proto, country_code, asn_org, bytes_out, bytes_in, packets
		FROM traffic_stats WHERE device_id=?`, secondaryID)
	if err != nil {
		return err
	}
	var traffic []model.TrafficRecord
	for trafficRows.Next() {
		var t model.TrafficRecord
		if err := trafficRows.Scan(&t.BucketTS, &t.DstIP, &t.DstPort, &t.Proto, &t.Country, &t.ASNOrg, &t.BytesOut, &t.BytesIn, &t.Packets); err != nil {
			trafficRows.Close()
			return err
		}
		traffic = append(traffic, t)
	}
	trafficRows.Close()
	if err := trafficRows.Err(); err != nil {
		return err
	}
	for _, t := range traffic {
		if _, err := tx.ExecContext(ctx, `INSERT INTO traffic_stats
			(bucket_ts, device_id, dst_ip, dst_port, proto, country_code, asn_org, bytes_out, bytes_in, packets)
			VALUES(?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(bucket_ts, device_id, dst_ip, dst_port, proto) DO UPDATE SET
				bytes_out=bytes_out+excluded.bytes_out,
				bytes_in=bytes_in+excluded.bytes_in,
				packets=packets+excluded.packets,
				country_code=CASE WHEN country_code='' THEN excluded.country_code ELSE country_code END,
				asn_org=CASE WHEN asn_org='' THEN excluded.asn_org ELSE asn_org END`,
			t.BucketTS, primaryID, t.DstIP, t.DstPort, t.Proto, t.Country, t.ASNOrg, t.BytesOut, t.BytesIn, t.Packets); err != nil {
			return err
		}
	}
	// Hourly rollups: add collisions.
	hourlyRows, err := tx.QueryContext(ctx, `SELECT hour_ts, bytes_out, bytes_in, packets, unique_dst_ips FROM traffic_hourly WHERE device_id=?`, secondaryID)
	if err != nil {
		return err
	}
	type hourRow struct {
		ts            int64
		out, in, pkts int64
		unique        int64
	}
	var hours []hourRow
	for hourlyRows.Next() {
		var h hourRow
		if err := hourlyRows.Scan(&h.ts, &h.out, &h.in, &h.pkts, &h.unique); err != nil {
			hourlyRows.Close()
			return err
		}
		hours = append(hours, h)
	}
	hourlyRows.Close()
	if err := hourlyRows.Err(); err != nil {
		return err
	}
	for _, h := range hours {
		if _, err := tx.ExecContext(ctx, `INSERT INTO traffic_hourly(hour_ts, device_id, bytes_out, bytes_in, packets, unique_dst_ips)
			VALUES(?,?,?,?,?,?)
			ON CONFLICT(hour_ts, device_id) DO UPDATE SET
				bytes_out=bytes_out+excluded.bytes_out,
				bytes_in=bytes_in+excluded.bytes_in,
				packets=packets+excluded.packets,
				unique_dst_ips=MAX(unique_dst_ips, excluded.unique_dst_ips)`,
			h.ts, primaryID, h.out, h.in, h.pkts, h.unique); err != nil {
			return err
		}
	}
	// Keep the earliest first_seen and latest last_seen on the primary.
	if _, err := tx.ExecContext(ctx, `UPDATE devices SET
		first_seen = MIN(first_seen, (SELECT first_seen FROM devices WHERE id=?)),
		last_seen = MAX(last_seen, (SELECT last_seen FROM devices WHERE id=?))
		WHERE id=?`, secondaryID, secondaryID, primaryID); err != nil {
		return err
	}
	// Delete the secondary; cascades clean its remaining child rows.
	if _, err := tx.ExecContext(ctx, `DELETE FROM devices WHERE id=?`, secondaryID); err != nil {
		return err
	}
	return tx.Commit()
}

// CountDevices returns the total number of logical devices.
func (s *Store) CountDevices(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM devices`).Scan(&n)
	return n, err
}

// TouchDeviceLastSeen updates liveness for an already known MAC.
func (s *Store) TouchDeviceLastSeen(ctx context.Context, mac string, ts int64) error {
	mac = normalizeMAC(mac)
	_, err := s.db.ExecContext(ctx, `UPDATE devices SET last_seen=MAX(last_seen, ?) WHERE primary_mac=?`, ts, mac)
	return err
}
