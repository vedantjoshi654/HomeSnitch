import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react'
import { Link, useParams } from 'react-router-dom'
import {
  AlertTriangle,
  ArrowDownToLine,
  ArrowUpFromLine,
  Ban,
  Clock,
  Globe2,
  History,
  Link2,
  Lock,
  Pencil,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash2,
  Unlock,
  Wifi,
  X,
} from 'lucide-react'
import {
  addOverride,
  clearBypass,
  deleteOverride,
  errorMessage,
  getDevice,
  getDeviceTraffic,
  getDevices,
  getSettings,
  mergeDevice,
  patchDevice,
  setBypass,
  type PolicyPatch,
} from '../api'
import { TrafficChart } from '../components/charts'
import { BackLink } from '../components/Layout'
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
  Toggle,
  cx,
  useToast,
} from '../components/ui'
import {
  actionTone,
  categoryLabel,
  classTone,
  formatBytes,
  formatClock,
  formatDateTime,
  formatNumber,
  formatPercent,
  timeAgo,
} from '../format'
import {
  CLASS_DESCRIPTIONS,
  CLASS_LABELS,
  POLICY_CLASSES,
  deviceName,
  type DeviceDetail,
  type PolicyClass,
  type Settings,
  type TrafficPoint,
} from '../types'

const RANGES: Array<{ hours: number; label: string }> = [
  { hours: 24, label: '24 hours' },
  { hours: 168, label: '7 days' },
  { hours: 720, label: '30 days' },
]

function flagSources(d: DeviceDetail): string[] {
  const out: string[] = []
  const f = d.effective_flags | 0
  const manual = d.manual_flags | 0
  const sched = d.schedule_flags | 0
  const play = d.playbook_flags | 0
  if (f & 1) {
    const by = [manual & 1 ? 'manual quarantine' : '', sched & 1 ? 'schedule' : '', play & 1 ? 'automated playbook' : ''].filter(Boolean)
    out.push(`Internet blocked${by.length ? ` (${by.join(', ')})` : ''}`)
  }
  if (f & 2) {
    const by = [manual & 2 ? 'manual setting' : '', sched & 2 ? 'schedule' : '', play & 2 ? 'automated playbook' : ''].filter(Boolean)
    out.push(`Local network only${by.length ? ` (${by.join(', ')})` : ''}`)
  }
  if (f & 4) out.push('Lateral scan logging is on')
  if (f & 8) out.push('Direct DNS bypass detection is on')
  if (d.is_quarantined) out.push('Quarantine switch is on')
  return out
}

export default function DeviceDetailPage() {
  const { id = '' } = useParams()
  const { push } = useToast()
  const [detail, setDetail] = useState<DeviceDetail | null>(null)
  const [settings, setSettings] = useState<Settings | null>(null)
  const [others, setOthers] = useState<Array<{ id: string; name: string; mac: string; ip: string }>>([])
  const [points, setPoints] = useState<TrafficPoint[]>([])
  const [hours, setHours] = useState(24)
  const [err, setErr] = useState('')
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [now, setNow] = useState(() => Math.floor(Date.now() / 1000))

  // Forms
  const [nameDraft, setNameDraft] = useState('')
  const [editingName, setEditingName] = useState(false)
  const [bypassMinutes, setBypassMinutes] = useState(30)
  const [ovDomain, setOvDomain] = useState('')
  const [ovAction, setOvAction] = useState<'allow' | 'block'>('allow')
  const [mergeId, setMergeId] = useState('')

  const load = useCallback(
    async (quiet = false) => {
      if (!id) return
      try {
        const [d, s, list] = await Promise.all([getDevice(id), getSettings().catch(() => null), getDevices().catch(() => null)])
        setDetail(d)
        if (s) setSettings(s)
        if (list) {
          setOthers(
            (list.devices ?? [])
              .filter((o) => o.id !== d.id)
              .map((o) => ({ id: o.id, name: deviceName(o), mac: o.primary_mac, ip: o.current_ip })),
          )
        }
        setErr('')
        if (!quiet) {
          setNameDraft(d.custom_name ?? '')
        }
      } catch (e) {
        setErr(errorMessage(e))
      } finally {
        setLoading(false)
      }
    },
    [id],
  )

  useEffect(() => {
    setLoading(true)
    setDetail(null)
    setEditingName(false)
    setBypassMinutes(30)
    void load()
    const t = window.setInterval(() => void load(true), 20000)
    return () => window.clearInterval(t)
  }, [load])

  // Traffic series for the selected range.
  useEffect(() => {
    if (!id || !detail) return
    if (hours === 24 && (detail.hourly?.length ?? 0) > 0) {
      setPoints(detail.hourly ?? [])
    }
    let cancelled = false
    getDeviceTraffic(id, hours)
      .then((res) => {
        if (!cancelled) setPoints(res.points ?? [])
      })
      .catch(() => {
        /* the detail payload already has 24h data */
      })
    return () => {
      cancelled = true
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id, hours, detail?.id])

  // One-second tick for the bypass countdown.
  useEffect(() => {
    const active = (detail?.bypass_until ?? 0) > now
    if (!active) return
    const t = window.setInterval(() => setNow(Math.floor(Date.now() / 1000)), 1000)
    return () => window.clearInterval(t)
  }, [detail?.bypass_until, now])

  const act = useCallback(
    async (fn: () => Promise<unknown>, okMsg: string) => {
      setBusy(true)
      try {
        await fn()
        push({ kind: 'success', title: okMsg })
        await load(true)
        return true
      } catch (e) {
        push({ kind: 'error', title: 'That did not work', message: errorMessage(e) })
        return false
      } finally {
        setBusy(false)
      }
    },
    [load, push],
  )

  const patch = (p: PolicyPatch, okMsg: string) => act(() => patchDevice(id, p), okMsg)

  const saveName = async () => {
    const ok = await patch({ custom_name: nameDraft.trim() }, 'Device name saved')
    if (ok) setEditingName(false)
  }

  const changeClass = (cls: PolicyClass) => {
    if (!detail || detail.policy_class === cls) return
    const p: PolicyPatch = { policy_class: cls }
    // ARP interception is only meaningful for class C; clear it when leaving C
    // so the server-side validation accepts the combined change.
    if (cls !== 'C' && detail.arp_intercept) p.arp_intercept = false
    void patch(p, `Moved to ${CLASS_LABELS[cls]}`)
  }

  const startBypass = () => act(() => setBypass(id, bypassMinutes), `Bypass open for ${bypassMinutes} minutes`)
  const stopBypass = () => act(() => clearBypass(id), 'Bypass closed')

  const onAddOverride = async () => {
    const domain = ovDomain.trim()
    if (!domain) return
    const ok = await act(() => addOverride(id, domain, ovAction), `${domain} will now always ${ovAction === 'allow' ? 'be allowed' : 'be blocked'}`)
    if (ok) setOvDomain('')
  }

  const overview = useMemo(() => detail?.summary, [detail])
  const bypassLeft = Math.max(0, (detail?.bypass_until ?? 0) - now)
  const bypassActive = bypassLeft > 0

  if (loading && !detail) {
    return (
      <div>
        <BackLink to="/devices">All devices</BackLink>
        <Spinner label="Loading device…" />
      </div>
    )
  }

  if (!detail) {
    return (
      <div>
        <BackLink to="/devices">All devices</BackLink>
        <Card>
          <EmptyState icon={<AlertTriangle className="h-8 w-8" />} title="Device not found">
            {err || 'This device may have been merged into another device.'}
            <div className="mt-3">
              <Link to="/devices" className="link text-xs">
                Back to devices
              </Link>
            </div>
          </EmptyState>
        </Card>
      </div>
    )
  }

  const d = detail
  const totalDns = overview?.total_dns_24h ?? 0
  const blockedDns = overview?.blocked_dns_24h ?? 0
  const arpAllowed = Boolean(settings?.arp_intercept_enabled) && d.policy_class === 'C'
  const arpReason = !settings?.arp_intercept_enabled
    ? 'ARP interception is disabled globally. Start the daemon with --enable-arp-intercept to opt in.'
    : d.policy_class !== 'C'
      ? 'ARP interception is only available for Smart Home / IoT (class C) devices.'
      : ''

  return (
    <div>
      <BackLink to="/devices">All devices</BackLink>

      {err ? <ErrorNote className="mb-4">{err}</ErrorNote> : null}

      <div className="mb-6 flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            {editingName ? (
              <div className="flex w-full max-w-md items-center gap-2">
                <input
                  className="input"
                  value={nameDraft}
                  onChange={(e) => setNameDraft(e.target.value)}
                  placeholder="Friendly name, e.g. Living room TV"
                  maxLength={80}
                  autoFocus
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') void saveName()
                    if (e.key === 'Escape') {
                      setEditingName(false)
                      setNameDraft(d.custom_name ?? '')
                    }
                  }}
                />
                <Button size="sm" loading={busy} onClick={() => void saveName()}>
                  Save
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => {
                    setEditingName(false)
                    setNameDraft(d.custom_name ?? '')
                  }}
                  aria-label="Cancel rename"
                >
                  <X className="h-4 w-4" />
                </Button>
              </div>
            ) : (
              <>
                <h1 className="truncate text-2xl font-bold tracking-tight text-white sm:text-3xl">{deviceName(d)}</h1>
                <button
                  type="button"
                  onClick={() => setEditingName(true)}
                  className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
                  aria-label="Rename device"
                  title="Rename device"
                >
                  <Pencil className="h-4 w-4" />
                </button>
                <Badge tone={classTone(d.policy_class)}>{d.policy_class} · {CLASS_LABELS[d.policy_class]}</Badge>
              </>
            )}
          </div>
          <p className="mt-1 text-sm text-slate-400">
            {d.current_ip || 'no IP address'} · {d.vendor || 'Unknown vendor'}
            {d.device_type ? ` · ${d.device_type}` : ''}
          </p>
          <p className="mt-0.5 font-mono text-xs text-slate-500">{d.primary_mac}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {bypassActive ? (
            <Badge tone="bg-sky-500/15 text-sky-300 ring-sky-500/30">
              <Clock className="h-3 w-3" aria-hidden /> Bypass {Math.floor(bypassLeft / 60)}:{String(bypassLeft % 60).padStart(2, '0')} left
            </Badge>
          ) : null}
          <Badge tone={d.last_seen > 0 && now - d.last_seen < 300 ? 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/30' : 'bg-slate-500/15 text-slate-300 ring-slate-500/30'}>
            <Wifi className="h-3 w-3" aria-hidden /> Seen {timeAgo(d.last_seen, now * 1000)}
          </Badge>
        </div>
      </div>

      <div className="mb-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <MiniStat label="Blocked today" value={formatNumber(d.blocked_today)} hint={`of ${formatNumber(d.total_today)} lookups`} />
        <MiniStat label="Blocked (24h)" value={formatNumber(blockedDns)} hint={`${formatPercent(blockedDns, totalDns)} of ${formatNumber(totalDns)}`} />
        <MiniStat label="Sent (24h)" value={formatBytes(overview?.bytes_out_24h)} hint="uploads" tone="text-sky-300" icon={<ArrowUpFromLine className="h-3.5 w-3.5" />} />
        <MiniStat label="Received (24h)" value={formatBytes(overview?.bytes_in_24h)} hint="downloads" tone="text-emerald-300" icon={<ArrowDownToLine className="h-3.5 w-3.5" />} />
      </div>

      {d.plain_summary ? (
        <Card className="mb-5 p-4 sm:p-5">
          <p className="text-sm leading-relaxed text-slate-200">{d.plain_summary}</p>
        </Card>
      ) : null}

      <div className="grid gap-5 lg:grid-cols-5">
        {/* -------- Controls -------- */}
        <div className="space-y-5 lg:col-span-3">
          <Card>
            <CardHeader
              title="What this device can do"
              subtitle="Rules apply immediately to new connections and DNS lookups."
              icon={<Lock className="h-4 w-4" />}
              action={
                <Button variant="ghost" size="sm" icon={<RefreshCw className="h-3.5 w-3.5" />} onClick={() => void load()} disabled={busy}>
                  Refresh
                </Button>
              }
            />
            <div className="divide-y divide-slate-800/70">
              <PolicyRow
                title="Block internet access (quarantine)"
                description="Cuts the device off from the internet entirely. It can still talk to other devices on your home network. DNS lookups are sinkholed."
                checked={d.is_quarantined}
                disabled={busy}
                onChange={(v) => void patch({ is_quarantined: v }, v ? 'Device quarantined' : 'Quarantine lifted')}
              />
              <PolicyRow
                title="Local network only"
                description="Blocks traffic to the internet but keeps local network access. Cleared while quarantine is on."
                checked={d.is_lan_only}
                disabled={busy || d.is_quarantined}
                onChange={(v) => void patch({ is_lan_only: v }, v ? 'Device limited to the local network' : 'Local-only limit removed')}
              />
              <PolicyRow
                title="Block telemetry and tracking"
                description="Uses the blocklist's telemetry category for this device, even if the rest of the list is allowed."
                checked={d.block_telemetry}
                disabled={busy}
                onChange={(v) => void patch({ block_telemetry: v }, v ? 'Telemetry blocking on' : 'Telemetry blocking off')}
              />
              <PolicyRow
                title="ARP interception (opt-in)"
                description={arpReason || 'Redirects this IoT device through HomeSnitch so stricter filtering can be applied. Restored automatically on shutdown.'}
                checked={d.arp_intercept}
                disabled={busy || (!d.arp_intercept && !arpAllowed)}
                onChange={(v) => void patch({ arp_intercept: v }, v ? 'ARP interception on' : 'ARP interception off')}
              />
            </div>
            <div className="border-t border-slate-800/70 px-5 py-4">
              <p className="mb-2 text-xs font-medium uppercase tracking-wide text-slate-400">Why these rules apply</p>
              {flagSources(d).length === 0 ? (
                <p className="text-sm text-slate-400">No restrictions are active. This device has normal internet access.</p>
              ) : (
                <ul className="space-y-1 text-sm text-slate-200">
                  {flagSources(d).map((s) => (
                    <li key={s} className="flex items-center gap-2">
                      <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-indigo-300" aria-hidden /> {s}
                    </li>
                  ))}
                </ul>
              )}
              {d.scheduled_actions && d.scheduled_actions.length > 0 ? (
                <p className="mt-2 text-xs text-slate-400">Schedules in effect: {d.scheduled_actions.join(', ')}</p>
              ) : null}
            </div>
          </Card>

          <Card>
            <CardHeader
              title="Temporary bypass"
              subtitle="Let this device through the blocklist for a short while — for example while a game or app misbehaves."
              icon={<Unlock className="h-4 w-4" />}
            />
            <div className="space-y-3 p-4 sm:p-5">
              {overview?.bypassed_dns_24h ? (
                <p className="text-xs text-slate-400">
                  {formatNumber(overview.bypassed_dns_24h)} lookups were let through in the last 24 hours. Only the domains that the bypass actually unblocked are listed below.
                </p>
              ) : null}
              {bypassActive ? (
                <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-sky-500/30 bg-sky-500/10 px-4 py-3">
                  <div>
                    <p className="text-sm font-medium text-sky-100">Bypass is open</p>
                    <p className="text-xs text-sky-200/80">Ends in {Math.floor(bypassLeft / 60)}m {bypassLeft % 60}s. It closes automatically.</p>
                  </div>
                  <Button variant="secondary" size="sm" loading={busy} onClick={() => void stopBypass()}>
                    End bypass now
                  </Button>
                </div>
              ) : (
                <div className="flex flex-wrap items-end gap-3">
                  <div>
                    <label className="label" htmlFor="bypass-mins">
                      Duration
                    </label>
                    <select id="bypass-mins" className="input w-36" value={bypassMinutes} onChange={(e) => setBypassMinutes(Number(e.target.value))} disabled={busy}>
                      {[15, 30, 60, 120, 240].map((m) => (
                        <option key={m} value={m}>
                          {m} minutes
                        </option>
                      ))}
                    </select>
                  </div>
                  <Button loading={busy} icon={<Unlock className="h-4 w-4" />} onClick={() => void startBypass()}>
                    Start bypass
                  </Button>
                </div>
              )}
              {(d.bypass_domains?.length ?? 0) > 0 ? (
                <div className="overflow-x-auto rounded-xl border border-slate-800">
                  <table className="table-base">
                    <thead>
                      <tr>
                        <th>Recently unblocked by bypass</th>
                        <th>Category</th>
                        <th className="text-right">Lookups</th>
                        <th />
                      </tr>
                    </thead>
                    <tbody>
                      {(d.bypass_domains ?? []).map((b) => (
                        <tr key={b.domain}>
                          <td className="font-mono text-xs text-slate-200">{b.domain}</td>
                          <td className="text-xs">{categoryLabel(b.category)}</td>
                          <td className="text-right tabular-nums text-xs">{formatNumber(b.count)}</td>
                          <td className="text-right">
                            {b.always_allow ? (
                              <Badge tone="bg-emerald-500/15 text-emerald-300 ring-emerald-500/30">Always allowed</Badge>
                            ) : (
                              <Button
                                size="sm"
                                variant="secondary"
                                disabled={busy}
                                onClick={() => void act(() => addOverride(id, b.domain, 'allow'), `${b.domain} is now always allowed`)}
                              >
                                Always allow
                              </Button>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : null}
            </div>
          </Card>

          <Card>
            <CardHeader title="Traffic over time" subtitle="Bytes sent and received, rolled up into one-hour buckets." icon={<History className="h-4 w-4" />}
              action={
                <div className="flex rounded-lg bg-slate-950/70 p-0.5 ring-1 ring-inset ring-slate-800">
                  {RANGES.map((r) => (
                    <button
                      key={r.hours}
                      type="button"
                      onClick={() => setHours(r.hours)}
                      className={cx(
                        'rounded-md px-2.5 py-1 text-[11px] font-medium transition-colors',
                        hours === r.hours ? 'bg-indigo-500 text-white' : 'text-slate-400 hover:text-slate-200',
                      )}
                    >
                      {r.label}
                    </button>
                  ))}
                </div>
              }
            />
            <div className="p-3 sm:p-4">
              {points.length === 0 ? (
                <EmptyState icon={<History className="h-8 w-8" />} title="No traffic recorded yet">
                  Traffic appears once the eBPF data path is attached and this device sends data on the network.
                </EmptyState>
              ) : (
                <>
                  <TrafficChart points={points} height={250} />
                  <div className="mt-2 flex items-center justify-center gap-4 text-[11px] text-slate-400">
                    <span className="inline-flex items-center gap-1.5">
                      <span className="h-2 w-2 rounded-full bg-sky-400" /> Sent
                    </span>
                    <span className="inline-flex items-center gap-1.5">
                      <span className="h-2 w-2 rounded-full bg-emerald-400" /> Received
                    </span>
                  </div>
                </>
              )}
            </div>
          </Card>

          <Card>
            <CardHeader title="Top destinations" subtitle="Where this device sent the most data in the last 24 hours." icon={<Globe2 className="h-4 w-4" />} />
            {(d.top_destinations?.length ?? 0) === 0 ? (
              <EmptyState icon={<Globe2 className="h-8 w-8" />} title="No external destinations yet">
                Once traffic inspection is active, the servers this device talks to (with country and network owner) are listed here.
              </EmptyState>
            ) : (
              <div className="overflow-x-auto">
                <table className="table-base">
                  <thead>
                    <tr>
                      <th>Destination</th>
                      <th>Network</th>
                      <th className="text-right">Sent</th>
                      <th className="text-right">Received</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(d.top_destinations ?? []).map((t) => (
                      <tr key={`${t.dst_ip}-${t.dst_port}-${t.proto}`}>
                        <td>
                          {t.domain ? <p className="font-mono text-xs font-medium text-indigo-200">{t.domain}</p> : null}
                          <p className="font-mono text-xs text-slate-200">
                            {t.dst_ip}
                            {t.dst_port ? `:${t.dst_port}` : ''}
                          </p>
                          <p className="text-[11px] uppercase text-slate-500">{t.proto}</p>
                        </td>
                        <td>
                          <p className="text-xs text-slate-200">{t.asn_org || 'Unknown network'}</p>
                          <p className="text-[11px] text-slate-500">{t.country_code || '—'}</p>
                        </td>
                        <td className="text-right tabular-nums text-xs text-sky-300">{formatBytes(t.bytes_out)}</td>
                        <td className="text-right tabular-nums text-xs text-emerald-300">{formatBytes(t.bytes_in)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </div>

        {/* -------- Right column -------- */}
        <div className="space-y-5 lg:col-span-2">
          <Card>
            <CardHeader title="Device class" subtitle={CLASS_DESCRIPTIONS[d.policy_class]} icon={<ShieldCheck className="h-4 w-4" />} />
            <div className="grid grid-cols-2 gap-2 p-4">
              {POLICY_CLASSES.map((c) => (
                <button
                  key={c}
                  type="button"
                  disabled={busy}
                  onClick={() => changeClass(c)}
                  className={cx(
                    'rounded-xl border px-3 py-2.5 text-left transition disabled:opacity-50',
                    c === d.policy_class
                      ? 'border-indigo-500/60 bg-indigo-500/15'
                      : 'border-slate-800 bg-slate-950/40 hover:border-slate-700 hover:bg-slate-900',
                  )}
                >
                  <p className="text-xs font-semibold text-white">
                    {c} · {CLASS_LABELS[c]}
                  </p>
                  <p className="mt-0.5 text-[11px] text-slate-400">
                    {c === 'A' ? 'Family & trusted' : c === 'B' ? 'TVs & consoles' : c === 'C' ? 'IoT gadgets' : 'New & guests'}
                  </p>
                </button>
              ))}
            </div>
          </Card>

          <Card>
            <CardHeader title="Your domain rules" subtitle="Per-device allow or block rules win over the shared blocklist." icon={<Link2 className="h-4 w-4" />} />
            <div className="space-y-3 p-4">
              <div className="flex flex-col gap-2 sm:flex-row">
                <input
                  className="input flex-1 font-mono text-xs"
                  placeholder="e.g. api.example.com"
                  value={ovDomain}
                  onChange={(e) => setOvDomain(e.target.value)}
                  aria-label="Domain"
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') void onAddOverride()
                  }}
                />
                <select className="input w-full sm:w-28" value={ovAction} onChange={(e) => setOvAction(e.target.value as 'allow' | 'block')} aria-label="Action">
                  <option value="allow">Allow</option>
                  <option value="block">Block</option>
                </select>
                <Button size="sm" loading={busy} icon={<Plus className="h-3.5 w-3.5" />} onClick={() => void onAddOverride()} disabled={!ovDomain.trim()}>
                  Add
                </Button>
              </div>
              {(d.overrides?.length ?? 0) === 0 ? (
                <p className="rounded-xl border border-dashed border-slate-800 px-3 py-4 text-center text-xs text-slate-500">
                  No rules for this device yet. Add one above, or use the Allow / Block buttons next to recent lookups.
                </p>
              ) : (
                <ul className="divide-y divide-slate-800/70 rounded-xl border border-slate-800">
                  {(d.overrides ?? []).map((o) => (
                    <li key={`${o.domain}-${o.action}`} className="flex items-center justify-between gap-2 px-3 py-2">
                      <div className="min-w-0">
                        <p className="truncate font-mono text-xs text-slate-200">{o.domain}</p>
                        <p className="text-[10px] text-slate-500">added {timeAgo(o.created_at, now * 1000)}</p>
                      </div>
                      <div className="flex shrink-0 items-center gap-1.5">
                        <Badge tone={o.action === 'allow' ? 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/30' : 'bg-rose-500/15 text-rose-300 ring-rose-500/30'}>
                          {o.action === 'allow' ? 'Allow' : 'Block'}
                        </Badge>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void act(() => deleteOverride(id, o.domain), `Rule for ${o.domain} removed`)}
                          className="rounded-md p-1 text-slate-500 hover:bg-slate-800 hover:text-rose-300 disabled:opacity-40"
                          aria-label={`Remove rule for ${o.domain}`}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </Card>

          <Card>
            <CardHeader title="Recent DNS lookups" subtitle="What this device asked for, newest first." icon={<Globe2 className="h-4 w-4" />} />
            {(d.recent_dns?.length ?? 0) === 0 ? (
              <EmptyState icon={<Globe2 className="h-8 w-8" />} title="No lookups recorded yet">
                When this device looks up a domain through HomeSnitch it shows up here.
              </EmptyState>
            ) : (
              <ul className="max-h-[28rem] divide-y divide-slate-800/70 overflow-y-auto">
                {(d.recent_dns ?? []).map((q, idx) => (
                  <li key={q.id ?? `${q.ts}-${q.domain}-${idx}`} className="px-4 py-2.5">
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <p className="break-all font-mono text-xs text-slate-200">{q.domain}</p>
                        <div className="mt-1 flex flex-wrap items-center gap-1.5">
                          <Badge tone={actionTone(q.action)}>{q.action === 'blocked' ? 'Blocked' : q.action === 'bypassed' ? 'Bypassed' : 'Allowed'}</Badge>
                          <span className="text-[10px] text-slate-500">{categoryLabel(q.category)} · {formatClock(q.ts)}</span>
                        </div>
                      </div>
                      <div className="flex shrink-0 gap-1">
                        {q.action !== 'blocked' ? (
                          <button
                            type="button"
                            disabled={busy}
                            title={`Always block ${q.domain}`}
                            onClick={() => void act(() => addOverride(id, q.domain, 'block'), `${q.domain} is now blocked for this device`)}
                            className="rounded-md p-1 text-slate-500 hover:bg-slate-800 hover:text-rose-300 disabled:opacity-40"
                            aria-label={`Block ${q.domain}`}
                          >
                            <Ban className="h-3.5 w-3.5" />
                          </button>
                        ) : (
                          <button
                            type="button"
                            disabled={busy}
                            title={`Always allow ${q.domain}`}
                            onClick={() => void act(() => addOverride(id, q.domain, 'allow'), `${q.domain} is now allowed for this device`)}
                            className="rounded-md p-1 text-slate-500 hover:bg-slate-800 hover:text-emerald-300 disabled:opacity-40"
                            aria-label={`Allow ${q.domain}`}
                          >
                            <Unlock className="h-3.5 w-3.5" />
                          </button>
                        )}
                      </div>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </Card>

          <Card>
            <CardHeader title="Identity & duplicates" subtitle="HomeSnitch identifies devices by MAC address." icon={<Link2 className="h-4 w-4" />} />
            <dl className="grid grid-cols-3 gap-y-2 px-4 py-3 text-xs">
              <dt className="text-slate-500">Hostname</dt>
              <dd className="col-span-2 break-all text-slate-200">{d.hostname || '—'}</dd>
              <dt className="text-slate-500">Device type</dt>
              <dd className="col-span-2 text-slate-200">{d.device_type || '—'}</dd>
              <dt className="text-slate-500">MACs</dt>
              <dd className="col-span-2 break-all font-mono text-[11px] text-slate-300">{(d.macs?.length ? d.macs : [d.primary_mac]).join(', ')}</dd>
              {d.mdns_services && d.mdns_services.length > 0 ? (
                <>
                  <dt className="text-slate-500">mDNS</dt>
                  <dd className="col-span-2 break-all text-slate-200">{d.mdns_services.join(', ')}</dd>
                </>
              ) : null}
              <dt className="text-slate-500">First seen</dt>
              <dd className="col-span-2 text-slate-200">{formatDateTime(d.first_seen)}</dd>
            </dl>
            {others.length > 0 ? (
              <div className="space-y-2 border-t border-slate-800/70 p-4">
                <p className="text-xs text-slate-400">
                  Duplicate entry for the same gadget (for example after a MAC randomisation change)? Merge it into this device. Its traffic history and rules move here.
                </p>
                <div className="flex flex-col gap-2 sm:flex-row">
                  <select className="input flex-1 text-xs" value={mergeId} onChange={(e) => setMergeId(e.target.value)} aria-label="Device to merge">
                    <option value="">Choose a duplicate…</option>
                    {others.map((o) => (
                      <option key={o.id} value={o.id}>
                        {o.name} · {o.mac} · {o.ip || 'no IP'}
                      </option>
                    ))}
                  </select>
                  <Button
                    size="sm"
                    variant="secondary"
                    loading={busy}
                    disabled={!mergeId}
                    onClick={async () => {
                      const target = others.find((o) => o.id === mergeId)
                      if (!target) return
                      const ok = await act(() => mergeDevice(id, mergeId), `Merged ${target.name} into this device`)
                      if (ok) setMergeId('')
                    }}
                  >
                    Merge into this
                  </Button>
                </div>
              </div>
            ) : null}
          </Card>
        </div>
      </div>
    </div>
  )
}

function MiniStat({
  label,
  value,
  hint,
  tone = 'text-white',
  icon,
}: {
  label: string
  value: string
  hint?: string
  tone?: string
  icon?: ReactNode
}) {
  return (
    <div className="rounded-2xl border border-slate-800/80 bg-slate-900/60 px-4 py-3 shadow-lg shadow-black/20">
      <p className="text-[11px] font-medium uppercase tracking-wide text-slate-500">{label}</p>
      <p className={cx('mt-1 inline-flex items-center gap-1.5 text-xl font-semibold tabular-nums', tone)}>
        {icon}
        {value}
      </p>
      {hint ? <p className="mt-0.5 text-[11px] text-slate-500">{hint}</p> : null}
    </div>
  )
}

function PolicyRow({
  title,
  description,
  checked,
  disabled,
  onChange,
}: {
  title: string
  description: string
  checked: boolean
  disabled?: boolean
  onChange: (next: boolean) => void
}) {
  return (
    <div className="flex items-start justify-between gap-4 px-5 py-4">
      <div className="min-w-0">
        <p className="text-sm font-medium text-slate-100">{title}</p>
        <p className="mt-0.5 text-xs leading-relaxed text-slate-400">{description}</p>
      </div>
      <Toggle checked={checked} onChange={onChange} disabled={disabled} label={title} />
    </div>
  )
}
