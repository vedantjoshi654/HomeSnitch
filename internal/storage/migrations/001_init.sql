CREATE TABLE IF NOT EXISTS app_config (
    key         TEXT PRIMARY KEY,
    value       TEXT NOT NULL,
    updated_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS devices (
    id                TEXT PRIMARY KEY,
    primary_mac       TEXT UNIQUE NOT NULL,
    current_ip        TEXT NOT NULL,
    hostname          TEXT DEFAULT '',
    vendor            TEXT DEFAULT 'Unknown',
    dhcp_fingerprint  TEXT DEFAULT '',
    dhcp_vendor_class TEXT DEFAULT '',
    mdns_services     TEXT DEFAULT '[]',
    device_type       TEXT DEFAULT 'Unknown',
    policy_class      TEXT NOT NULL DEFAULT 'D' CHECK (policy_class IN ('A','B','C','D')),
    custom_name       TEXT DEFAULT '',
    is_quarantined    INTEGER NOT NULL DEFAULT 0,
    is_lan_only       INTEGER NOT NULL DEFAULT 0,
    block_telemetry   INTEGER NOT NULL DEFAULT 1,
    arp_intercept     INTEGER NOT NULL DEFAULT 0,
    bypass_until      INTEGER NOT NULL DEFAULT 0,
    first_seen        INTEGER NOT NULL,
    last_seen         INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS device_macs (
    mac               TEXT PRIMARY KEY,
    device_id         TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    first_seen        INTEGER NOT NULL,
    last_seen         INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS traffic_stats (
    bucket_ts         INTEGER NOT NULL,
    device_id         TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    dst_ip            TEXT NOT NULL,
    dst_port          INTEGER NOT NULL,
    proto             TEXT NOT NULL,
    country_code      TEXT DEFAULT '',
    asn_org           TEXT DEFAULT '',
    domain_hint       TEXT DEFAULT '',
    bytes_out         INTEGER NOT NULL DEFAULT 0,
    bytes_in          INTEGER NOT NULL DEFAULT 0,
    packets           INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket_ts, device_id, dst_ip, dst_port, proto)
);

CREATE TABLE IF NOT EXISTS traffic_hourly (
    hour_ts           INTEGER NOT NULL,
    device_id         TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    bytes_out         INTEGER NOT NULL DEFAULT 0,
    bytes_in          INTEGER NOT NULL DEFAULT 0,
    packets           INTEGER NOT NULL DEFAULT 0,
    unique_dst_ips    INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (hour_ts, device_id)
);

CREATE TABLE IF NOT EXISTS dns_logs (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    ts                INTEGER NOT NULL,
    device_id         TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    domain            TEXT NOT NULL,
    qtype             TEXT NOT NULL,
    category          TEXT NOT NULL DEFAULT 'clean',
    action            TEXT NOT NULL CHECK (action IN ('allowed','blocked','bypassed'))
);

CREATE TABLE IF NOT EXISTS device_domain_overrides (
    device_id         TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    domain            TEXT NOT NULL,
    action            TEXT NOT NULL CHECK (action IN ('allow','block')),
    created_at        INTEGER NOT NULL,
    PRIMARY KEY (device_id, domain)
);

CREATE TABLE IF NOT EXISTS schedules (
    id                TEXT PRIMARY KEY,
    name              TEXT NOT NULL,
    target_type       TEXT NOT NULL CHECK (target_type IN ('device','class')),
    target_id         TEXT NOT NULL,
    action            TEXT NOT NULL CHECK (action IN ('quarantine','lan_only')),
    start_hhmm        TEXT NOT NULL,
    end_hhmm          TEXT NOT NULL,
    days_mask         INTEGER NOT NULL DEFAULT 127,
    enabled           INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS alerts (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    ts                INTEGER NOT NULL,
    device_id         TEXT REFERENCES devices(id) ON DELETE SET NULL,
    alert_type        TEXT NOT NULL,
    severity          TEXT NOT NULL CHECK (severity IN ('info','warning','critical')),
    title             TEXT NOT NULL,
    plain_message     TEXT NOT NULL,
    metadata_json     TEXT DEFAULT '{}',
    is_read           INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS api_tokens (
    id                TEXT PRIMARY KEY,
    name              TEXT NOT NULL,
    token_hash        TEXT UNIQUE NOT NULL,
    created_at        INTEGER NOT NULL,
    last_used_at      INTEGER NOT NULL DEFAULT 0,
    revoked_at        INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_devices_ip ON devices(current_ip);
CREATE INDEX IF NOT EXISTS idx_traffic_device_ts ON traffic_stats(device_id, bucket_ts);
CREATE INDEX IF NOT EXISTS idx_dns_device_ts ON dns_logs(device_id, ts);
CREATE INDEX IF NOT EXISTS idx_dns_domain ON dns_logs(domain);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_device_type ON alerts(device_id, alert_type, ts);
CREATE INDEX IF NOT EXISTS idx_device_macs_device ON device_macs(device_id);
