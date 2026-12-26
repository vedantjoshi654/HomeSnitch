import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  Activity,
  AlertTriangle,
  ArrowDownToLine,
  ArrowUpFromLine,
  Bell,
  Clock,
  Globe2,
  Network,
  RefreshCw,
  ShieldCheck,
  ShieldOff,
  TrendingDown,
} from 'lucide-react'
import { errorMessage, getAlerts, getAndroidSyncs, getOverview } from '../api'
import { useLiveEvent } from '../live'
import { BarList, LiveSparkline } from '../components/charts'
import {
  Badge,
  Button,
  Card,
  CardHeader,
  EmptyState,
  ErrorNote,
  InfoNote,
  PageHeader,
  Spinner,
  StatCard,
} from '../components/ui'
import {
  alertTypeLabel,
  formatBytes,
  formatNumber,
  formatPercent,
  formatUptime,
  severityTone,
  timeAgo,
} from '../format'
import { CLASS_LABELS, POLICY_CLASSES, type Alert, type AndroidSyncReport, type Overview, type TrafficTick, type WSEvent } from '../types'

const CLASS_COLORS: Record<string, string> = {
  A: '#34d399',
  B: '#38bdf8',
  C: '#fbbf24',
  D: '#e879f9',
}

export default function OverviewPage() {
  const [ov, setOv] = useState<Overview | null>(null)
  const [recent, setRecent] = useState<Alert[]>([])
  const [ticks, setTicks] = useState<TrafficTick[]>([])
  const [shields, setShields] = useState<AndroidSyncReport[]>([])
  const [err, setErr] = useState('')
  const [loading, setLoading] = useState(true)

  const load = useCallback(async () => {
    try {
      const [next, alerts, syncRes] = await Promise.all([
        getOverview(),
        getAlerts({ limit: 5 }),
        getAndroidSyncs().catch(() => ({ shields: [] })),
      ])
      setOv(next)
      setRecent(alerts.alerts ?? [])
      setShields(syncRes.shields ?? [])
      setErr('')
    } catch (e) {
      setErr(errorMessage(e))
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void load()
    const t = window.setInterval(() => void load(), 20000)
    return () => window.clearInterval(t)
  }, [load])

  useLiveEvent('overview', (ev: WSEvent) => {
    const payload = ev.payload as Overview | undefined
    if (payload && typeof payload.total_devices === 'number') setOv(payload)
  })

  useLiveEvent('traffic_tick', (ev: WSEvent) => {
    const tick = ev.payload as TrafficTick | undefined
    if (tick && typeof tick.ts === 'number') {
      setTicks((cur) => [...cur, tick].slice(-36))
    }
  })

  useLiveEvent('alert', (ev: WSEvent) => {
    const a = ev.payload as Alert | undefined
    if (a && a.id) setRecent((cur) => [a, ...cur.filter((x) => x.id !== a.id)].slice(0, 5))
  })

  if (loading && !ov) return <Spinner label="Loading your network overview…" />

  return (
    <div>
      <PageHeader
        title="Overview"
        subtitle="What is happening on your home network right now, in plain English."
        actions={
          <Button variant="secondary" size="sm" icon={<RefreshCw className="h-3.5 w-3.5" />} onClick={() => void load()}>
            Refresh
          </Button>
        }
      />

      {err ? <ErrorNote className="mb-4">{err}</ErrorNote> : null}

      {ov ? (
        <>
          {!ov.ebpf_active ? (
            <InfoNote tone="warning" className="mb-5">
              <strong>DNS protection is active, traffic inspection is not.</strong> The eBPF data path is not
              attached on this host{ov.ebpf_error ? ` (${ov.ebpf_error})` : ''}. Domain blocking and alerts still
              work; per-device quarantine and bandwidth breakdowns need eBPF.
            </InfoNote>
          ) : null}

          <div className="grid grid-cols-2 gap-3 sm:gap-4 lg:grid-cols-4">
            <StatCard
              label="Devices"
              value={formatNumber(ov.total_devices)}
              hint={`${ov.active_devices} active in the last 24 hours`}
              icon={<Network className="h-4 w-4" />}
              tone="text-sky-300"
            />
            <StatCard
              label="Trackers blocked (24h)"
              value={formatNumber(ov.blocked_queries_24h)}
              hint={`${formatPercent(ov.blocked_queries_24h, ov.total_queries_24h)} of ${formatNumber(ov.total_queries_24h)} DNS lookups`}
              icon={<ShieldCheck className="h-4 w-4" />}
              tone="text-emerald-300"
            />
            <StatCard
              label="Data saved (est.)"
              value={formatBytes(ov.bytes_saved_estimate_24h)}
              hint="Rough estimate, not a measurement"
              icon={<TrendingDown className="h-4 w-4" />}
              tone="text-indigo-300"
            />
            <StatCard
              label="Unread alerts"
              value={formatNumber(ov.unread_alerts)}
              hint={ov.unread_alerts > 0 ? 'Open the alert feed to review' : 'You are all caught up'}
              icon={<Bell className="h-4 w-4" />}
              tone={ov.unread_alerts > 0 ? 'text-amber-300' : 'text-slate-400'}
            />
            <StatCard
              label="Sent (24h)"
              value={formatBytes(ov.bytes_out_24h)}
              hint={
                <span className="inline-flex items-center gap-1">
                  <ArrowUpFromLine className="h-3 w-3" /> uploads from your devices
                </span>
              }
              icon={<Activity className="h-4 w-4" />}
              tone="text-sky-300"
            />
            <StatCard
              label="Received (24h)"
              value={formatBytes(ov.bytes_in_24h)}
              hint={
                <span className="inline-flex items-center gap-1">
                  <ArrowDownToLine className="h-3 w-3" /> downloads to your devices
                </span>
              }
              icon={<Activity className="h-4 w-4" />}
              tone="text-emerald-300"
            />
            <StatCard
              label="Bypassed lookups (24h)"
              value={formatNumber(ov.bypassed_queries_24h)}
              hint={ov.active_bypasses > 0 ? `${ov.active_bypasses} temporary bypass window(s) open` : 'No temporary bypasses open'}
              icon={<Clock className="h-4 w-4" />}
              tone="text-amber-300"
            />
            <StatCard
              label="Daemon uptime"
              value={formatUptime(ov.uptime_seconds)}
              hint={ov.interface ? `Watching interface ${ov.interface}` : 'No capture interface'}
              icon={<Globe2 className="h-4 w-4" />}
              tone="text-slate-300"
            />
          </div>

          <div className="mt-5 grid gap-5 lg:grid-cols-3">
            <Card className="lg:col-span-3">
              <CardHeader
                title="Live LAN throughput"
                subtitle="5-second live upload and download rates reported by the datapath."
                icon={<Activity className="h-4 w-4" />}
                action={
                  ticks.length > 0 ? (
                    <div className="flex flex-wrap items-center gap-3 text-xs tabular-nums">
                      <span className="text-sky-300">↑ {formatBytes(ticks[ticks.length - 1].bytes_out_per_sec)}/s</span>
                      <span className="text-emerald-300">↓ {formatBytes(ticks[ticks.length - 1].bytes_in_per_sec)}/s</span>
                      <Badge>{ticks[ticks.length - 1].active_flows} active flows</Badge>
                    </div>
                  ) : (
                    <Badge>Waiting for 5s tick…</Badge>
                  )
                }
              />
              <div className="p-4">
                {ticks.length < 2 ? (
                  <p className="py-6 text-center text-xs text-slate-500">
                    Waiting for live traffic ticks from the daemon WebSocket stream…
                  </p>
                ) : (
                  <LiveSparkline ticks={ticks} height={120} />
                )}
              </div>
            </Card>
          </div>

          {shields.length > 0 ? (
            <Card className="mt-5">
              <CardHeader
                title="Roaming Android shields"
                subtitle="On-device VpnService DNS protection synced from paired phones."
                icon={<ShieldCheck className="h-4 w-4" />}
              />
              <ul className="divide-y divide-slate-800/70 text-sm">
                {shields.map((s) => (
                  <li key={s.device_name + s.synced_at} className="flex flex-wrap items-center justify-between gap-3 px-5 py-3">
                    <div>
                      <p className="font-medium text-slate-100">{s.device_name}</p>
                      <p className="text-xs text-slate-400">
                        {formatNumber(s.blocked_count)} blocked of {formatNumber(s.total_queries)} queries · {formatNumber(s.rules_count)} rules · synced {timeAgo(s.synced_at)}
                      </p>
                    </div>
                    <Badge tone={s.shield_active ? 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/30' : 'bg-slate-500/15 text-slate-300 ring-slate-500/30'}>
                      {s.shield_active ? 'VPN Shield Active' : 'Paused'}
                    </Badge>
                  </li>
                ))}
              </ul>
            </Card>
          ) : null}

          <div className="mt-5 grid gap-5 lg:grid-cols-3">
            <Card className="lg:col-span-2">
              <CardHeader
                title="Devices by policy class"
                subtitle="How your household is grouped. Tap a group to see its devices."
                icon={<Network className="h-4 w-4" />}
              />
              <div className="p-4">
                <BarList
                  emptyText="No devices discovered yet. Devices appear here as soon as they talk on your network."
                  items={POLICY_CLASSES.map((c) => ({
                    label: `${CLASS_LABELS[c]} (Class ${c})`,
                    value: ov.by_class?.[c] ?? 0,
                    hint: `${ov.by_class?.[c] ?? 0} device${(ov.by_class?.[c] ?? 0) === 1 ? '' : 's'}`,
                    color: CLASS_COLORS[c],
                  }))}
                />
                <div className="mt-4 flex flex-wrap gap-2">
                  {POLICY_CLASSES.map((c) => (
                    <Link
                      key={c}
                      to={`/devices?class=${c}`}
                      className="rounded-lg bg-slate-800/80 px-2.5 py-1 text-xs font-medium text-slate-300 hover:bg-slate-800 hover:text-white"
                    >
                      View {CLASS_LABELS[c]}
                    </Link>
                  ))}
                </div>
              </div>
            </Card>

            <Card>
              <CardHeader title="Protection status" subtitle="What is active on this HomeSnitch box." icon={<ShieldCheck className="h-4 w-4" />} />
              <ul className="divide-y divide-slate-800/70 text-sm">
                <li className="flex items-center justify-between gap-3 px-5 py-3">
                  <div>
                    <p className="font-medium text-slate-200">DNS sinkhole</p>
                    <p className="text-xs text-slate-500">{ov.dns_addr || 'not listening'}</p>
                  </div>
                  <Badge tone={ov.dns_addr ? 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/30' : 'bg-rose-500/15 text-rose-300 ring-rose-500/30'}>
                    {ov.dns_addr ? 'Active' : 'Off'}
                  </Badge>
                </li>
                <li className="flex items-center justify-between gap-3 px-5 py-3">
                  <div>
                    <p className="font-medium text-slate-200">eBPF traffic inspector</p>
                    <p className="text-xs text-slate-500">
                      {ov.ebpf_active ? (ov.ebpf_attached ? 'Attached to the network interface' : 'Loaded but not attached') : 'Not active on this host'}
                    </p>
                  </div>
                  <Badge tone={ov.ebpf_active ? 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/30' : 'bg-slate-500/15 text-slate-300 ring-slate-500/30'}>
                    {ov.ebpf_active ? 'Active' : 'DNS only'}
                  </Badge>
                </li>
                <li className="flex items-center justify-between gap-3 px-5 py-3">
                  <div>
                    <p className="font-medium text-slate-200">ARP interception</p>
                    <p className="text-xs text-slate-500">{ov.arp_intercept_enabled ? 'Opt-in redirect is enabled' : 'Off (safe default)'}</p>
                  </div>
                  <Badge tone={ov.arp_intercept_enabled ? 'bg-amber-500/15 text-amber-300 ring-amber-500/30' : 'bg-slate-500/15 text-slate-300 ring-slate-500/30'}>
                    {ov.arp_intercept_enabled ? 'On' : 'Off'}
                  </Badge>
                </li>
                <li className="flex items-center justify-between gap-3 px-5 py-3">
                  <div>
                    <p className="font-medium text-slate-200">Capture interface</p>
                    <p className="text-xs text-slate-500">{ov.host_ip || 'Host IP unknown'}</p>
                  </div>
                  <Badge>{ov.interface || 'none'}</Badge>
                </li>
              </ul>
            </Card>
          </div>

          <Card className="mt-5">
            <CardHeader
              title="Latest alerts"
              subtitle="New device sightings, upload spikes, bypass attempts and more."
              icon={<Bell className="h-4 w-4" />}
              action={
                <Link to="/alerts" className="text-xs font-medium text-indigo-300 hover:text-indigo-200">
                  View all alerts →
                </Link>
              }
            />
            {recent.length === 0 ? (
              <EmptyState icon={<ShieldCheck className="h-8 w-8" />} title="No alerts yet">
                HomeSnitch will tell you when something unusual happens on your network.
              </EmptyState>
            ) : (
              <ul className="divide-y divide-slate-800/70">
                {recent.map((a) => (
                  <li key={a.id} className="flex items-start gap-3 px-5 py-3">
                    <div className="mt-0.5">
                      {a.severity === 'info' ? (
                        <ShieldCheck className="h-4 w-4 text-sky-300" />
                      ) : (
                        <AlertTriangle className={a.severity === 'critical' ? 'h-4 w-4 text-rose-300' : 'h-4 w-4 text-amber-300'} />
                      )}
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <p className="text-sm font-medium text-slate-100">{a.title}</p>
                        <Badge tone={severityTone(a.severity)}>{alertTypeLabel(a.alert_type)}</Badge>
                        {!a.is_read ? <span className="h-1.5 w-1.5 rounded-full bg-indigo-400" aria-label="Unread" /> : null}
                      </div>
                      <p className="mt-0.5 line-clamp-2 text-xs leading-relaxed text-slate-400">{a.plain_message}</p>
                    </div>
                    <span className="shrink-0 text-[11px] text-slate-500">{timeAgo(a.ts)}</span>
                  </li>
                ))}
              </ul>
            )}
          </Card>
        </>
      ) : err ? (
        <EmptyState icon={<ShieldOff className="h-8 w-8" />} title="Overview unavailable">
          {err}
        </EmptyState>
      ) : null}
    </div>
  )
}
