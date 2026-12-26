import type { Device, PolicyClass } from './types'

export function formatBytes(n: number | null | undefined): string {
  const v = Number(n ?? 0)
  if (!Number.isFinite(v) || v <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let i = 0
  let x = v
  while (x >= 1024 && i < units.length - 1) {
    x /= 1024
    i++
  }
  const digits = x >= 100 || i === 0 ? 0 : x >= 10 ? 1 : 2
  return `${x.toFixed(digits)} ${units[i]}`
}

export function formatNumber(n: number | null | undefined): string {
  return Number(n ?? 0).toLocaleString()
}

export function formatPercent(part: number, total: number): string {
  if (!total || total <= 0) return '0%'
  return `${Math.round((part / total) * 100)}%`
}

export function formatDuration(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds))
  if (s < 60) return `${s}s`
  const m = Math.floor(s / 60)
  if (m < 60) return `${m}m`
  const h = Math.floor(m / 60)
  if (h < 24) return `${h}h ${m % 60}m`
  const d = Math.floor(h / 24)
  if (d < 14) return `${d}d ${h % 24}h`
  return `${d}d`
}

export function formatUptime(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds))
  const d = Math.floor(s / 86400)
  const h = Math.floor((s % 86400) / 3600)
  const m = Math.floor((s % 3600) / 60)
  if (d > 0) return `${d}d ${h}h`
  if (h > 0) return `${h}h ${m}m`
  return `${m}m ${s % 60}s`
}

export function timeAgo(ts: number | null | undefined, nowMs: number = Date.now()): string {
  const t = Number(ts ?? 0)
  if (!t) return 'never'
  const diff = Math.max(0, Math.floor(nowMs / 1000) - t)
  if (diff < 10) return 'just now'
  if (diff < 60) return `${diff}s ago`
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`
  if (diff < 7 * 86400) return `${Math.floor(diff / 86400)}d ago`
  return new Date(t * 1000).toLocaleDateString()
}

export function formatDateTime(ts: number): string {
  if (!ts) return '—'
  const d = new Date(ts * 1000)
  return d.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
}

export function formatClock(ts: number): string {
  if (!ts) return '—'
  return new Date(ts * 1000).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' })
}

export function formatDay(ts: number): string {
  if (!ts) return '—'
  return new Date(ts * 1000).toLocaleDateString(undefined, { month: 'short', day: 'numeric' })
}

export function formatDate(ts: number): string {
  if (!ts) return '—'
  return new Date(ts * 1000).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' })
}

export function formatHourLabel(ts: number): string {
  const d = new Date(ts * 1000)
  return d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })
}

// Plain-language description of what the effective eBPF flags mean.
export function restrictionList(dev: Pick<Device, 'effective_flags' | 'manual_flags' | 'schedule_flags' | 'playbook_flags' | 'policy_class' | 'arp_intercept' | 'bypass_until'>, nowSec = Math.floor(Date.now() / 1000)): string[] {
  const out: string[] = []
  const f = dev.effective_flags | 0
  if (f & 1) out.push('Internet access blocked (quarantine)')
  if (f & 2) out.push('Local network only')
  if (f & 4) out.push('Lateral scans are logged')
  if (f & 8) out.push('Direct DNS bypass attempts are flagged')
  if (dev.arp_intercept) out.push('ARP interception on')
  if (dev.bypass_until > nowSec) out.push('Bypass window active')
  return out
}

export function isTvOrMedia(dev: Pick<Device, 'policy_class' | 'device_type'>): boolean {
  return dev.policy_class === 'B' || /tv|console|stream|media|speaker/i.test(dev.device_type)
}

export function classTone(cls: PolicyClass | string): string {
  switch (cls) {
    case 'A':
      return 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/30'
    case 'B':
      return 'bg-sky-500/15 text-sky-300 ring-sky-500/30'
    case 'C':
      return 'bg-amber-500/15 text-amber-300 ring-amber-500/30'
    default:
      return 'bg-fuchsia-500/15 text-fuchsia-300 ring-fuchsia-500/30'
  }
}

export function severityTone(sev: string): string {
  switch (sev) {
    case 'critical':
      return 'bg-rose-500/15 text-rose-300 ring-rose-500/30'
    case 'warning':
      return 'bg-amber-500/15 text-amber-300 ring-amber-500/30'
    default:
      return 'bg-sky-500/15 text-sky-300 ring-sky-500/30'
  }
}

export function actionTone(action: string): string {
  switch (action) {
    case 'blocked':
      return 'bg-rose-500/15 text-rose-300 ring-rose-500/30'
    case 'bypassed':
      return 'bg-amber-500/15 text-amber-300 ring-amber-500/30'
    case 'allowed':
      return 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/30'
    default:
      return 'bg-slate-500/15 text-slate-300 ring-slate-500/30'
  }
}

export function categoryLabel(cat: string): string {
  const map: Record<string, string> = {
    ads: 'Ads',
    tracking: 'Tracking',
    telemetry: 'Telemetry',
    malware: 'Malware',
    adult: 'Adult content',
    clean: 'Clean',
    manual: 'Manual rule',
    quarantine: 'Quarantine',
    override: 'Your rule',
    'cname-cloak': 'CNAME cloak',
  }
  return map[cat] ?? (cat ? cat.charAt(0).toUpperCase() + cat.slice(1) : 'Uncategorised')
}

export function alertTypeLabel(t: string): string {
  const map: Record<string, string> = {
    new_device: 'New device',
    upload_spike: 'Upload spike',
    new_country: 'New country',
    lateral_scan: 'Lateral scan',
    external_dns: 'DNS bypass',
    beaconing: 'Beaconing',
    merge_suggestion: 'Possible duplicate',
    night_talker: 'Night-time chatter',
    dns_anomaly: 'DNS anomaly',
  }
  return map[t] ?? t.replace(/_/g, ' ')
}

export const DAY_LABELS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun']
export const ALL_DAYS_MASK = 0b1111111

export function daysText(mask: number): string {
  if (mask === ALL_DAYS_MASK) return 'Every day'
  const days = DAY_LABELS.filter((_, i) => mask & (1 << i))
  if (days.length === 0) return 'No days'
  if (mask === 0b0011111) return 'Weekdays'
  if (mask === 0b1100000) return 'Weekends'
  return days.join(', ')
}

export function scheduleActionText(action: string): string {
  return action === 'lan_only' ? 'Local network only' : 'Block internet (quarantine)'
}

// Convert a byte count to a chart value in MB for readable axes.
export function toMB(n: number): number {
  return Math.round((Number(n || 0) / (1024 * 1024)) * 100) / 100
}

export function copyText(text: string): Promise<void> {
  if (navigator.clipboard?.writeText) return navigator.clipboard.writeText(text)
  return new Promise((resolve, reject) => {
    try {
      const ta = document.createElement('textarea')
      ta.value = text
      ta.style.position = 'fixed'
      ta.style.opacity = '0'
      document.body.appendChild(ta)
      ta.select()
      document.execCommand('copy')
      document.body.removeChild(ta)
      resolve()
    } catch (e) {
      reject(e)
    }
  })
}
