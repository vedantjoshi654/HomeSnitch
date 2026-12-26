// Shapes mirrored from internal/model/types.go and internal/api handlers.

export type PolicyClass = 'A' | 'B' | 'C' | 'D'

export const POLICY_CLASSES: PolicyClass[] = ['A', 'B', 'C', 'D']

export const CLASS_LABELS: Record<PolicyClass, string> = {
  A: 'Family',
  B: 'Media',
  C: 'Smart Home / IoT',
  D: 'New / Guest',
}

export const CLASS_DESCRIPTIONS: Record<PolicyClass, string> = {
  A: 'High-trust laptops, phones and tablets used by family members. Trackers are still blocked.',
  B: 'TVs, consoles and streaming boxes. Telemetry blocking is on by default.',
  C: 'Cameras, plugs, speakers and other single-purpose gadgets. Lateral movement is logged.',
  D: 'New, guest or unknown devices. Treated cautiously until you sort them.',
}

// eBPF policy flags (match bpf/headers/common.h and internal/model/types.go).
export const FLAG_DROP_ALL = 1 << 0
export const FLAG_DROP_WAN = 1 << 1
export const FLAG_LOG_LATERAL = 1 << 2
export const FLAG_EXT_DNS = 1 << 3

export interface Device {
  id: string
  primary_mac: string
  current_ip: string
  hostname: string
  vendor: string
  dhcp_fingerprint: string
  dhcp_vendor_class: string
  mdns_services: string[]
  device_type: string
  policy_class: PolicyClass
  custom_name: string
  is_quarantined: boolean
  is_lan_only: boolean
  block_telemetry: boolean
  arp_intercept: boolean
  bypass_until: number
  first_seen: number
  last_seen: number
  effective_flags: number
  manual_flags: number
  schedule_flags: number
  playbook_flags: number
  scheduled_actions?: string[]
}

export interface DeviceSummary extends Device {
  bytes_out_24h: number
  bytes_in_24h: number
  bytes_total_24h: number
  blocked_dns_24h: number
  total_dns_24h: number
  bypassed_dns_24h: number
  active_bypass: boolean
  bypass_remaining_s: number
}

export interface TrafficPoint {
  ts: number
  bytes_out: number
  bytes_in: number
  packets: number
}

export interface Destination {
  dst_ip: string
  dst_port: number
  proto: string
  country_code: string
  asn_org: string
  domain?: string
  bytes_out: number
  bytes_in: number
  bytes: number
  packets: number
}

export interface TrafficTick {
  ts: number
  bytes_out_per_sec: number
  bytes_in_per_sec: number
  packets_per_sec: number
  bytes_out_delta: number
  bytes_in_delta: number
  active_flows: number
  blocked_dns_delta: number
  total_dns_delta: number
  dropped_packets?: number
}

export interface AndroidSyncReport {
  device_name: string
  platform?: string
  shield_active: boolean
  total_queries: number
  blocked_count: number
  rules_count: number
  top_blocked?: DomainCount[]
  synced_at: number
}

export interface DNSLog {
  id?: number
  ts: number
  device_id: string
  domain: string
  qtype: string
  category: string
  action: string
}

export interface BypassDomain {
  domain: string
  category: string
  count: number
  first_seen: number
  last_seen: number
  always_allow?: boolean
}

export interface DomainOverride {
  device_id: string
  domain: string
  action: 'allow' | 'block'
  created_at: number
}

export interface DeviceDetail extends Device {
  summary: DeviceSummary
  hourly: TrafficPoint[]
  top_destinations: Destination[]
  recent_dns: DNSLog[]
  overrides: DomainOverride[]
  bypass_domains: BypassDomain[]
  macs: string[]
  blocked_today: number
  total_today: number
  top_external?: Destination
  plain_summary: string
}

export interface Overview {
  active_devices: number
  total_devices: number
  blocked_queries_24h: number
  total_queries_24h: number
  bypassed_queries_24h: number
  bytes_saved_estimate_24h: number
  bytes_out_24h: number
  bytes_in_24h: number
  unread_alerts: number
  ebpf_active: boolean
  ebpf_attached: boolean
  ebpf_error?: string
  datapath_mode?: string
  interface: string
  host_ip: string
  dns_addr: string
  arp_intercept_enabled: boolean
  active_bypasses: number
  by_class: Record<string, number>
  uptime_seconds: number
  generated_at: number
}

export interface DomainCount {
  domain: string
  count: number
}

export interface NightTalker {
  device_id: string
  device_name: string
  policy_class: PolicyClass
  count: number
}

export interface ClassReceipt {
  policy_class: PolicyClass
  label: string
  devices: number
  blocked_total: number
  bytes_out: number
  bytes_in: number
}

export interface DeviceReceipt {
  device_id: string
  device_name: string
  policy_class: PolicyClass
  blocked_total: number
  bytes_out: number
  bytes_in: number
  hygiene_score: number
  hygiene_note: string
}

export interface Receipt {
  generated_at: number
  window_start: number
  window_end: number
  blocked_total: number
  allowed_total: number
  bypassed_total: number
  bytes_saved_estimate: number
  estimate_assumption_bytes_per_block: number
  blocked_by_category: Record<string, number>
  top_blocked_domains: DomainCount[]
  top_night_talkers: NightTalker[]
  per_class: ClassReceipt[]
  per_device: DeviceReceipt[]
  active_devices: number
  assumption_text: string
}

export type AlertType =
  | 'new_device'
  | 'upload_spike'
  | 'new_country'
  | 'lateral_scan'
  | 'external_dns'
  | 'beaconing'
  | 'merge_suggestion'
  | 'night_talker'

export interface Alert {
  id: number
  ts: number
  device_id?: string
  alert_type: AlertType | string
  severity: 'info' | 'warning' | 'critical' | string
  title: string
  plain_message: string
  metadata: Record<string, unknown>
  is_read: boolean
}

export interface Schedule {
  id: string
  name: string
  target_type: 'device' | 'class' | string
  target_id: string
  action: 'quarantine' | 'lan_only' | string
  start_hhmm: string
  end_hhmm: string
  days_mask: number
  enabled: boolean
}

export interface APIToken {
  id: string
  name: string
  token?: string
  created_at: number
  last_used_at: number
  revoked_at: number
}

export interface PairingInfo {
  url: string
  lan_url?: string
  tailscale_url?: string
  token: string
  payload: string
}

export interface ConfigBundle {
  schema_version: number
  exported_at: number
  devices: Array<{
    primary_mac: string
    custom_name: string
    policy_class: PolicyClass
    device_type?: string
    block_telemetry: boolean
  }>
  overrides: DomainOverride[]
  schedules: Schedule[]
  playbooks?: Record<string, boolean>
  sha256: string
}

export interface SessionInfo {
  setup_required: boolean
  authenticated: boolean
  method?: string
  name?: string
  csrf_token?: string
  version: string
  now: number
}

export interface GeoStatus {
  city_db: boolean
  asn_db: boolean
  city_path?: string
  asn_path?: string
  warnings?: string[]
}

export interface DNSStats {
  total_queries: number
  allowed: number
  blocked: number
  bypassed: number
  dropped_logs: number
  cache_hits: number
  cache_misses: number
  cache_size: number
  rules: number
}

export interface SourceStatus {
  name: string
  category: string
  rules: number
  cached: boolean
  last_success: number
  last_attempt: number
  error?: string
}

export interface ListStatus {
  rules: number
  builtin_rules: number
  categories: Record<string, number>
  sources: SourceStatus[] | null
  fetch_enabled: boolean
  last_refresh: number
  last_attempt: number
  loaded_at: number
  refreshing: boolean
  errors?: string[]
}

export interface Settings {
  version: string
  interface: string
  host_ip: string
  lan_subnet: string
  http_addr: string
  dns_addr: string
  dns_listening: boolean
  dns_error?: string
  ebpf_active: boolean
  ebpf_attached: boolean
  ebpf_error?: string
  arp_intercept_enabled: boolean
  uptime_seconds: number
  geoip?: GeoStatus
  dns_stats?: DNSStats
  lists?: ListStatus
  telegram: { configured: boolean; chat_id_set: boolean; note?: string }
  playbooks: Record<string, boolean>
}

export interface RuleMatch {
  domain: string
  category: string
}

export interface BlocklistSearch {
  query: string
  results: RuleMatch[]
  total: number
  categories: Record<string, number>
  loaded_at?: number
}

export interface ApiErrorBody {
  error: string
  message: string
  retry_after?: number
}

export interface WSEvent {
  type: 'alert' | 'overview' | 'traffic_tick' | string
  payload: unknown
  ts: number
}

export function deviceName(d: Pick<Device, 'custom_name' | 'hostname' | 'vendor' | 'primary_mac'>): string {
  if (d.custom_name) return d.custom_name
  if (d.hostname) return d.hostname
  if (d.vendor && d.vendor !== 'Unknown') return `${d.vendor} device`
  return d.primary_mac
}
