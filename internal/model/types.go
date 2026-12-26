// Package model contains the domain types shared by storage, discovery,
// policy, API, and notification packages.
package model

import "time"

// Policy classes.
const (
	ClassA PolicyClass = "A" // Family / high-trust interactive
	ClassB PolicyClass = "B" // Media & entertainment
	ClassC PolicyClass = "C" // Smart home / IoT / single-purpose
	ClassD PolicyClass = "D" // New / guest / unknown
)

// PolicyClass classifies a device for default rules and UI grouping.
type PolicyClass string

// Valid reports whether c is one of A, B, C, D.
func (c PolicyClass) Valid() bool {
	return c == ClassA || c == ClassB || c == ClassC || c == ClassD
}

// Label returns the human friendly grouping used by the PWA.
func (c PolicyClass) Label() string {
	switch c {
	case ClassA:
		return "Family"
	case ClassB:
		return "Media"
	case ClassC:
		return "Smart Home / IoT"
	default:
		return "New / Guest"
	}
}

// eBPF policy flags. These values must match bpf/headers/common.h.
const (
	FlagDropAll    uint32 = 1 << 0
	FlagDropWAN    uint32 = 1 << 1
	FlagLogLateral uint32 = 1 << 2
	FlagExtDNS     uint32 = 1 << 3
)

// Device is a logical LAN host. Multiple randomized MACs can map to one device
// through device_macs.
type Device struct {
	ID               string      `json:"id"`
	PrimaryMAC       string      `json:"primary_mac"`
	CurrentIP        string      `json:"current_ip"`
	Hostname         string      `json:"hostname"`
	Vendor           string      `json:"vendor"`
	DHCPFingerprint  string      `json:"dhcp_fingerprint"`
	DHCPVendorClass  string      `json:"dhcp_vendor_class"`
	MDNSServices     []string    `json:"mdns_services"`
	DeviceType       string      `json:"device_type"`
	PolicyClass      PolicyClass `json:"policy_class"`
	CustomName       string      `json:"custom_name"`
	IsQuarantined    bool        `json:"is_quarantined"`
	IsLanOnly        bool        `json:"is_lan_only"`
	BlockTelemetry   bool        `json:"block_telemetry"`
	ARPIntercept     bool        `json:"arp_intercept"`
	BypassUntil      int64       `json:"bypass_until"`
	FirstSeen        int64       `json:"first_seen"`
	LastSeen         int64       `json:"last_seen"`
	EffectiveFlags   uint32      `json:"effective_flags"`
	ManualFlags      uint32      `json:"manual_flags"`
	ScheduleFlags    uint32      `json:"schedule_flags"`
	PlaybookFlags    uint32      `json:"playbook_flags"`
	ScheduledActions []string    `json:"scheduled_actions,omitempty"`
}

// Name returns the owner-assigned name, else hostname, else vendor, else MAC.
func (d Device) Name() string {
	if d.CustomName != "" {
		return d.CustomName
	}
	if d.Hostname != "" {
		return d.Hostname
	}
	if d.Vendor != "" && d.Vendor != "Unknown" {
		return d.Vendor + " device"
	}
	return d.PrimaryMAC
}

// ComputeManualFlags derives the permanent, user-owned eBPF flags.
func (d Device) ComputeManualFlags() uint32 {
	var f uint32
	if d.IsQuarantined {
		f |= FlagDropAll
	}
	if d.IsLanOnly {
		f |= FlagDropWAN
	}
	if d.PolicyClass == ClassC || d.PolicyClass == ClassD {
		f |= FlagLogLateral
	}
	if d.BlockTelemetry && !d.IsQuarantined {
		// Signal direct-to-Internet DNS attempts while the local resolver is
		// still the gatekeeper. Quarantined hosts are already dropped.
		f |= FlagExtDNS
	}
	return f
}

// DefaultBlockTelemetry is the default for newly discovered devices.
const DefaultBlockTelemetry = true

// DiscoveryObservation is the latest identity evidence for one MAC.
type DiscoveryObservation struct {
	MAC             string      `json:"mac"`
	IP              string      `json:"ip"`
	Hostname        string      `json:"hostname"`
	Vendor          string      `json:"vendor"`
	DHCPFingerprint string      `json:"dhcp_fingerprint"`
	DHCPVendorClass string      `json:"dhcp_vendor_class"`
	MDNSServices    []string    `json:"mdns_services"`
	SSDPServer      string      `json:"ssdp_server,omitempty"`
	SSDPType        string      `json:"ssdp_type,omitempty"`
	DeviceType      string      `json:"device_type"`
	PolicyClass     PolicyClass `json:"policy_class"`
	ClassReason     string      `json:"class_reason,omitempty"`
	FirstSeen       int64       `json:"first_seen,omitempty"`
	LastSeen        int64       `json:"last_seen,omitempty"`
}

// PolicyPatch is a partial device update from the API.
type PolicyPatch struct {
	CustomName     *string      `json:"custom_name,omitempty"`
	PolicyClass    *PolicyClass `json:"policy_class,omitempty"`
	IsQuarantined  *bool        `json:"is_quarantined,omitempty"`
	IsLanOnly      *bool        `json:"is_lan_only,omitempty"`
	BlockTelemetry *bool        `json:"block_telemetry,omitempty"`
	ARPIntercept   *bool        `json:"arp_intercept,omitempty"`
	DeviceType     *string      `json:"device_type,omitempty"`
}

// DeviceSummary is a list-row projection with real 24h aggregates.
type DeviceSummary struct {
	Device
	BytesOut24h      int64 `json:"bytes_out_24h"`
	BytesIn24h       int64 `json:"bytes_in_24h"`
	BytesTotal24h    int64 `json:"bytes_total_24h"`
	BlockedDNS24h    int64 `json:"blocked_dns_24h"`
	TotalDNS24h      int64 `json:"total_dns_24h"`
	BypassedDNS24h   int64 `json:"bypassed_dns_24h"`
	ActiveBypass     bool  `json:"active_bypass"`
	BypassRemainingS int64 `json:"bypass_remaining_s"`
}

// TrafficRecord is one aggregated flow delta for a 5-minute bucket.
type TrafficRecord struct {
	BucketTS   int64
	DeviceID   string
	DstIP      string
	DstPort    int
	Proto      string
	Country    string
	ASNOrg     string
	DomainHint string
	BytesOut   int64
	BytesIn    int64
	Packets    int64
}

// TrafficTick is the 5-second live LAN throughput snapshot pushed over WebSocket.
type TrafficTick struct {
	TS              int64 `json:"ts"`
	BytesOutPerSec  int64 `json:"bytes_out_per_sec"`
	BytesInPerSec   int64 `json:"bytes_in_per_sec"`
	PacketsPerSec   int64 `json:"packets_per_sec"`
	BytesOutDelta   int64 `json:"bytes_out_delta"`
	BytesInDelta    int64 `json:"bytes_in_delta"`
	ActiveFlows     int   `json:"active_flows"`
	BlockedDNSDelta int64 `json:"blocked_dns_delta"`
	TotalDNSDelta   int64 `json:"total_dns_delta"`
	DroppedPackets  int64 `json:"dropped_packets,omitempty"`
}

// AndroidSyncReport stores compact summary metadata pushed by the Android
// companion's local VpnService DNS shield (never raw packet captures).
type AndroidSyncReport struct {
	DeviceName   string        `json:"device_name"`
	Platform     string        `json:"platform,omitempty"`
	ShieldActive bool          `json:"shield_active"`
	TotalQueries int64         `json:"total_queries"`
	BlockedCount int64         `json:"blocked_count"`
	RulesCount   int           `json:"rules_count"`
	TopBlocked   []DomainCount `json:"top_blocked,omitempty"`
	SyncedAt     int64         `json:"synced_at"`
}

// TrafficPoint is one point in a time series.
type TrafficPoint struct {
	TS       int64 `json:"ts"`
	BytesOut int64 `json:"bytes_out"`
	BytesIn  int64 `json:"bytes_in"`
	Packets  int64 `json:"packets"`
}

// Destination is a top external destination for a device.
type Destination struct {
	DstIP    string `json:"dst_ip"`
	DstPort  int    `json:"dst_port"`
	Proto    string `json:"proto"`
	Country  string `json:"country_code"`
	ASNOrg   string `json:"asn_org"`
	Domain   string `json:"domain,omitempty"`
	BytesOut int64  `json:"bytes_out"`
	BytesIn  int64  `json:"bytes_in"`
	Bytes    int64  `json:"bytes"`
	Packets  int64  `json:"packets"`
}

// DNSLog is one DNS decision.
type DNSLog struct {
	ID       int64  `json:"id,omitempty"`
	TS       int64  `json:"ts"`
	DeviceID string `json:"device_id"`
	Domain   string `json:"domain"`
	QType    string `json:"qtype"`
	Category string `json:"category"`
	Action   string `json:"action"`
}

// BypassDomain is a domain that a bypass window actually unblocked.
type BypassDomain struct {
	Domain      string `json:"domain"`
	Category    string `json:"category"`
	Count       int64  `json:"count"`
	FirstSeen   int64  `json:"first_seen"`
	LastSeen    int64  `json:"last_seen"`
	AlwaysAllow bool   `json:"always_allow,omitempty"`
}

// DomainOverride is a per-device allow/block rule.
type DomainOverride struct {
	DeviceID  string `json:"device_id"`
	Domain    string `json:"domain"`
	Action    string `json:"action"`
	CreatedAt int64  `json:"created_at"`
}

// Schedule is a recurring sleep-mode style time window.
type Schedule struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	TargetType string `json:"target_type"` // device | class
	TargetID   string `json:"target_id"`   // device UUID or A/B/C/D
	Action     string `json:"action"`      // quarantine | lan_only
	StartHHMM  string `json:"start_hhmm"`
	EndHHMM    string `json:"end_hhmm"`
	DaysMask   int    `json:"days_mask"` // bit 0 = Monday ... bit 6 = Sunday
	Enabled    bool   `json:"enabled"`
}

// Alert is a plain-English security or hygiene notification.
type Alert struct {
	ID           int64          `json:"id"`
	TS           int64          `json:"ts"`
	DeviceID     string         `json:"device_id,omitempty"`
	AlertType    string         `json:"alert_type"`
	Severity     string         `json:"severity"`
	Title        string         `json:"title"`
	PlainMessage string         `json:"plain_message"`
	Metadata     map[string]any `json:"metadata"`
	IsRead       bool           `json:"is_read"`
}

// AlertFilter filters the paginated alert feed.
type AlertFilter struct {
	Severity   string
	DeviceID   string
	UnreadOnly bool
	Limit      int
	Offset     int
}

// Alert types.
const (
	AlertNewDevice    = "new_device"
	AlertUploadSpike  = "upload_spike"
	AlertNewCountry   = "new_country"
	AlertLateralScan  = "lateral_scan"
	AlertExternalDNS  = "external_dns"
	AlertBeaconing    = "beaconing"
	AlertMergeSuggest = "merge_suggestion"
	AlertNightTalker  = "night_talker"
	AlertDNSAnomaly   = "dns_anomaly"
)

// APIToken is a long-lived bearer credential for API clients such as the
// Android companion. The plaintext Token is only populated when it is first
// created; storage keeps a SHA-256 hash.
type APIToken struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Token      string `json:"token,omitempty"`
	CreatedAt  int64  `json:"created_at"`
	LastUsedAt int64  `json:"last_used_at"`
	RevokedAt  int64  `json:"revoked_at"`
}

// ConfigBundle is a signed configuration export.
type ConfigBundle struct {
	SchemaVersion int              `json:"schema_version"`
	ExportedAt    int64            `json:"exported_at"`
	Devices       []BundleDevice   `json:"devices"`
	Overrides     []DomainOverride `json:"overrides"`
	Schedules     []Schedule       `json:"schedules"`
	Playbooks     map[string]bool  `json:"playbooks,omitempty"`
	SHA256        string           `json:"sha256"`
}

// BundleDevice is the owner-controlled subset of a device.
type BundleDevice struct {
	PrimaryMAC     string      `json:"primary_mac"`
	CustomName     string      `json:"custom_name"`
	PolicyClass    PolicyClass `json:"policy_class"`
	DeviceType     string      `json:"device_type,omitempty"`
	BlockTelemetry bool        `json:"block_telemetry"`
}

// Overview is the live overview payload.
type Overview struct {
	ActiveDevices      int            `json:"active_devices"`
	TotalDevices       int            `json:"total_devices"`
	BlockedQueries24h  int64          `json:"blocked_queries_24h"`
	TotalQueries24h    int64          `json:"total_queries_24h"`
	BypassedQueries24h int64          `json:"bypassed_queries_24h"`
	BytesSavedEst24h   int64          `json:"bytes_saved_estimate_24h"`
	BytesOut24h        int64          `json:"bytes_out_24h"`
	BytesIn24h         int64          `json:"bytes_in_24h"`
	UnreadAlerts       int64          `json:"unread_alerts"`
	EBPFActive         bool           `json:"ebpf_active"`
	EBPFAttached       bool           `json:"ebpf_attached"`
	EBPFError          string         `json:"ebpf_error,omitempty"`
	DatapathMode       string         `json:"datapath_mode,omitempty"`
	Interface          string         `json:"interface"`
	HostIP             string         `json:"host_ip"`
	DNSAddr            string         `json:"dns_addr"`
	ARPIntercept       bool           `json:"arp_intercept_enabled"`
	ActiveBypasses     int            `json:"active_bypasses"`
	ByClass            map[string]int `json:"by_class"`
	UptimeSeconds      int64          `json:"uptime_seconds"`
	GeneratedAt        int64          `json:"generated_at"`
}

// Receipt is the seven-day household privacy receipt. Every field is computed
// from persisted DNS/traffic rows; bandwidth saved is an explicit estimate.
type Receipt struct {
	GeneratedAt        int64            `json:"generated_at"`
	WindowStart        int64            `json:"window_start"`
	WindowEnd          int64            `json:"window_end"`
	BlockedTotal       int64            `json:"blocked_total"`
	AllowedTotal       int64            `json:"allowed_total"`
	BypassedTotal      int64            `json:"bypassed_total"`
	BytesSavedEstimate int64            `json:"bytes_saved_estimate"`
	EstimateAssumption int64            `json:"estimate_assumption_bytes_per_block"`
	BlockedByCategory  map[string]int64 `json:"blocked_by_category"`
	TopBlockedDomains  []DomainCount    `json:"top_blocked_domains"`
	TopNightTalkers    []NightTalker    `json:"top_night_talkers"`
	PerClass           []ClassReceipt   `json:"per_class"`
	PerDevice          []DeviceReceipt  `json:"per_device"`
	ActiveDevices      int              `json:"active_devices"`
}

// DomainCount is a domain frequency row.
type DomainCount struct {
	Domain string `json:"domain"`
	Count  int64  `json:"count"`
}

// NightTalker is a device with blocked tracker attempts during local midnight-6am.
type NightTalker struct {
	DeviceID    string      `json:"device_id"`
	DeviceName  string      `json:"device_name"`
	PolicyClass PolicyClass `json:"policy_class"`
	Count       int64       `json:"count"`
}

// ClassReceipt aggregates one policy class.
type ClassReceipt struct {
	PolicyClass  PolicyClass `json:"policy_class"`
	Label        string      `json:"label"`
	Devices      int         `json:"devices"`
	BlockedTotal int64       `json:"blocked_total"`
	BytesOut     int64       `json:"bytes_out"`
	BytesIn      int64       `json:"bytes_in"`
}

// DeviceReceipt is a per-device seven-day summary and hygiene score.
type DeviceReceipt struct {
	DeviceID     string      `json:"device_id"`
	DeviceName   string      `json:"device_name"`
	PolicyClass  PolicyClass `json:"policy_class"`
	BlockedTotal int64       `json:"blocked_total"`
	BytesOut     int64       `json:"bytes_out"`
	BytesIn      int64       `json:"bytes_in"`
	HygieneScore int         `json:"hygiene_score"`
	HygieneNote  string      `json:"hygiene_note"`
}

// DeviceDetail is the complete device detail payload.
type DeviceDetail struct {
	Device
	Summary         DeviceSummary    `json:"summary"`
	Hourly          []TrafficPoint   `json:"hourly"`
	TopDestinations []Destination    `json:"top_destinations"`
	RecentDNS       []DNSLog         `json:"recent_dns"`
	Overrides       []DomainOverride `json:"overrides"`
	BypassDomains   []BypassDomain   `json:"bypass_domains"`
	MACs            []string         `json:"macs"`
	BlockedToday    int64            `json:"blocked_today"`
	TotalToday      int64            `json:"total_today"`
	TopExternal     *Destination     `json:"top_external,omitempty"`
	PlainSummary    string           `json:"plain_summary"`
}

// WSEvent is the WebSocket envelope.
type WSEvent struct {
	Type    string      `json:"type"`
	Payload interface{} `json:"payload"`
	TS      int64       `json:"ts"`
}

// UnixNow is a small helper for injected clocks.
func UnixNow() int64 { return time.Now().Unix() }
