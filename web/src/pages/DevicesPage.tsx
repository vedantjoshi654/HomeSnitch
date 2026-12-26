import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import {
  ArrowDownToLine,
  ArrowUpFromLine,
  Clock,
  Laptop,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  WifiOff,
} from 'lucide-react'
import { errorMessage, getDevices } from '../api'
import { Badge, Card, EmptyState, ErrorNote, PageHeader, Spinner, cx } from '../components/ui'
import { classTone, formatBytes, formatNumber, timeAgo } from '../format'
import { CLASS_LABELS, POLICY_CLASSES, deviceName, type DeviceSummary, type PolicyClass } from '../types'

function flagBadges(d: DeviceSummary) {
  const out: Array<{ label: string; tone: string }> = []
  const f = d.effective_flags | 0
  if (f & 1) out.push({ label: 'Blocked from internet', tone: 'bg-rose-500/15 text-rose-300 ring-rose-500/30' })
  if (f & 2) out.push({ label: 'Local network only', tone: 'bg-amber-500/15 text-amber-300 ring-amber-500/30' })
  if (d.arp_intercept) out.push({ label: 'ARP intercept', tone: 'bg-fuchsia-500/15 text-fuchsia-300 ring-fuchsia-500/30' })
  if (d.active_bypass) out.push({ label: `Bypass ${Math.max(0, Math.ceil(d.bypass_remaining_s / 60))}m`, tone: 'bg-sky-500/15 text-sky-300 ring-sky-500/30' })
  if (out.length === 0) out.push({ label: 'Normal', tone: 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/30' })
  return out
}

export default function DevicesPage() {
  const [params, setParams] = useSearchParams()
  const classFilter = (params.get('class') ?? '') as PolicyClass | ''
  const [query, setQuery] = useState(params.get('q') ?? '')
  const [debounced, setDebounced] = useState(query)
  const [devices, setDevices] = useState<DeviceSummary[]>([])
  const [loaded, setLoaded] = useState(false)
  const [err, setErr] = useState('')
  const [refreshing, setRefreshing] = useState(false)

  useEffect(() => {
    const t = window.setTimeout(() => setDebounced(query.trim()), 250)
    return () => window.clearTimeout(t)
  }, [query])

  const load = useCallback(
    async (quiet = false) => {
      if (!quiet) setRefreshing(true)
      try {
        const res = await getDevices({ class: classFilter || undefined, q: debounced || undefined })
        setDevices(res.devices ?? [])
        setErr('')
      } catch (e) {
        setErr(errorMessage(e))
      } finally {
        setLoaded(true)
        setRefreshing(false)
      }
    },
    [classFilter, debounced],
  )

  useEffect(() => {
    setLoaded(false)
    void load()
    const t = window.setInterval(() => void load(true), 15000)
    return () => window.clearInterval(t)
  }, [load])

  const setClass = (c: string) => {
    const next = new URLSearchParams(params)
    if (c) next.set('class', c)
    else next.delete('class')
    if (debounced) next.set('q', debounced)
    else next.delete('q')
    setParams(next, { replace: true })
  }

  const counts = useMemo(() => {
    // Counts are only shown for the unfiltered list to avoid misleading numbers.
    const m: Record<string, number> = {}
    if (!classFilter && !debounced) {
      devices.forEach((d) => {
        m[d.policy_class] = (m[d.policy_class] ?? 0) + 1
      })
    }
    return m
  }, [devices, classFilter, debounced])

  return (
    <div>
      <PageHeader
        title="Devices"
        subtitle="Every device HomeSnitch has seen on your network. Pick one to see what it talks to and change its rules."
        actions={
          <button
            type="button"
            onClick={() => void load()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-slate-800 px-3 py-2 text-xs font-medium text-slate-200 ring-1 ring-inset ring-slate-700 hover:bg-slate-700"
          >
            <RefreshCw className={cx('h-3.5 w-3.5', refreshing && 'animate-spin')} aria-hidden />
            Refresh
          </button>
        }
      />

      <div className="mb-4 flex flex-col gap-3 sm:flex-row sm:items-center">
        <div className="relative flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" aria-hidden />
          <input
            className="input pl-9"
            placeholder="Search by name, vendor, IP or MAC…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            aria-label="Search devices"
          />
        </div>
        <div className="flex flex-wrap gap-1.5" role="tablist" aria-label="Filter by policy class">
          <FilterChip active={classFilter === ''} onClick={() => setClass('')} label="All" />
          {POLICY_CLASSES.map((c) => (
            <FilterChip
              key={c}
              active={classFilter === c}
              onClick={() => setClass(c)}
              label={`${c} · ${CLASS_LABELS[c]}`}
              count={counts[c]}
            />
          ))}
        </div>
      </div>

      {err ? <ErrorNote className="mb-4">{err}</ErrorNote> : null}

      {!loaded ? (
        <Spinner label="Looking for devices…" />
      ) : devices.length === 0 ? (
        <Card>
          <EmptyState icon={<WifiOff className="h-8 w-8" />} title={debounced || classFilter ? 'No devices match' : 'No devices discovered yet'}>
            {debounced || classFilter
              ? 'Try clearing the search or choosing another class.'
              : 'Devices show up here as soon as they request an address or look up a domain through HomeSnitch.'}
          </EmptyState>
        </Card>
      ) : (
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
          {devices.map((d) => {
            const total = d.total_dns_24h || 0
            const blocked = d.blocked_dns_24h || 0
            const pct = total > 0 ? Math.round((blocked / total) * 100) : 0
            return (
              <Link
                key={d.id}
                to={`/devices/${encodeURIComponent(d.id)}`}
                className="group flex flex-col rounded-2xl border border-slate-800/80 bg-slate-900/60 p-4 shadow-lg shadow-black/20 transition hover:border-indigo-500/40 hover:bg-slate-900 focus-visible:outline focus-visible:outline-2 focus-visible:outline-indigo-400"
              >
                <div className="flex items-start justify-between gap-3">
                  <div className="flex min-w-0 items-start gap-3">
                    <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-slate-800 text-slate-300 group-hover:text-indigo-300">
                      <Laptop className="h-5 w-5" aria-hidden />
                    </div>
                    <div className="min-w-0">
                      <p className="truncate text-sm font-semibold text-white">{deviceName(d)}</p>
                      <p className="truncate text-xs text-slate-400">
                        {[d.hostname && d.hostname !== deviceName(d) ? d.hostname : '', d.current_ip].filter(Boolean).join(' · ') || d.primary_mac}
                      </p>
                      <p className="mt-0.5 truncate font-mono text-[11px] text-slate-500">{d.primary_mac}</p>
                    </div>
                  </div>
                  <Badge tone={classTone(d.policy_class)}>{d.policy_class} · {CLASS_LABELS[d.policy_class]}</Badge>
                </div>

                <div className="mt-3 flex flex-wrap gap-1.5">
                  {flagBadges(d).map((b) => (
                    <Badge key={b.label} tone={b.tone}>
                      {b.label}
                    </Badge>
                  ))}
                  {d.block_telemetry ? (
                    <Badge tone="bg-indigo-500/15 text-indigo-300 ring-indigo-500/30">
                      <ShieldCheck className="h-3 w-3" aria-hidden /> Telemetry block
                    </Badge>
                  ) : null}
                </div>

                <div className="mt-4 grid grid-cols-3 gap-2 text-xs">
                  <div className="rounded-lg bg-slate-950/50 px-2.5 py-2">
                    <p className="text-[10px] uppercase tracking-wide text-slate-500">DNS blocked</p>
                    <p className="mt-0.5 font-semibold text-slate-100">
                      {formatNumber(blocked)}
                      <span className="font-normal text-slate-500"> / {formatNumber(total)}</span>
                    </p>
                    <p className="text-[10px] text-slate-500">{pct}% blocked</p>
                  </div>
                  <div className="rounded-lg bg-slate-950/50 px-2.5 py-2">
                    <p className="text-[10px] uppercase tracking-wide text-slate-500">Sent</p>
                    <p className="mt-0.5 inline-flex items-center gap-1 font-semibold text-sky-300">
                      <ArrowUpFromLine className="h-3 w-3" aria-hidden />
                      {formatBytes(d.bytes_out_24h)}
                    </p>
                    <p className="text-[10px] text-slate-500">last 24h</p>
                  </div>
                  <div className="rounded-lg bg-slate-950/50 px-2.5 py-2">
                    <p className="text-[10px] uppercase tracking-wide text-slate-500">Received</p>
                    <p className="mt-0.5 inline-flex items-center gap-1 font-semibold text-emerald-300">
                      <ArrowDownToLine className="h-3 w-3" aria-hidden />
                      {formatBytes(d.bytes_in_24h)}
                    </p>
                    <p className="text-[10px] text-slate-500">last 24h</p>
                  </div>
                </div>

                <div className="mt-3 flex items-center justify-between text-[11px] text-slate-500">
                  <span className="inline-flex items-center gap-1">
                    <Clock className="h-3 w-3" aria-hidden /> Seen {timeAgo(d.last_seen)}
                  </span>
                  {d.vendor && d.vendor !== 'Unknown' ? <span className="truncate">{d.vendor}</span> : <span>Vendor unknown</span>}
                </div>
              </Link>
            )
          })}
        </div>
      )}

      <p className="mt-5 flex items-center gap-1.5 text-[11px] text-slate-600">
        <ShieldAlert className="h-3.5 w-3.5" aria-hidden />
        Devices are identified by MAC address. IoT gadgets that randomise their MAC may appear more than once and can be merged from the device page.
      </p>
    </div>
  )
}

function FilterChip({
  active,
  onClick,
  label,
  count,
}: {
  active: boolean
  onClick: () => void
  label: string
  count?: number
}) {
  return (
    <button
      type="button"
      role="tab"
      aria-selected={active}
      onClick={onClick}
      className={cx(
        'rounded-full px-3 py-1.5 text-xs font-medium transition-colors',
        active
          ? 'bg-indigo-500 text-white'
          : 'bg-slate-800/80 text-slate-300 ring-1 ring-inset ring-slate-700 hover:bg-slate-800 hover:text-white',
      )}
    >
      {label}
      {typeof count === 'number' ? <span className="ml-1 opacity-70">({count})</span> : null}
    </button>
  )
}
