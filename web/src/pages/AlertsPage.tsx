import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  AlertTriangle,
  Bell,
  Check,
  CheckCheck,
  ChevronLeft,
  ChevronRight,
  Info,
  OctagonAlert,
  RefreshCw,
} from 'lucide-react'
import { errorMessage, getAlerts, getDevices, markAlertRead, markAllAlertsRead, mergeDevice, patchDevice } from '../api'
import { useLiveEvent } from '../live'
import { Badge, Button, Card, EmptyState, ErrorNote, PageHeader, Spinner, cx, useToast } from '../components/ui'
import { alertTypeLabel, formatDateTime, severityTone, timeAgo } from '../format'
import { deviceName, type Alert, type DeviceSummary, type WSEvent } from '../types'

const PAGE_SIZE = 25

export default function AlertsPage() {
  const { push } = useToast()
  const [alerts, setAlerts] = useState<Alert[]>([])
  const [total, setTotal] = useState(0)
  const [unread, setUnread] = useState(0)
  const [offset, setOffset] = useState(0)
  const [severity, setSeverity] = useState('')
  const [unreadOnly, setUnreadOnly] = useState(false)
  const [devices, setDevices] = useState<Record<string, DeviceSummary>>({})
  const [err, setErr] = useState('')
  const [loaded, setLoaded] = useState(false)
  const [busy, setBusy] = useState(false)

  const load = useCallback(
    async (quiet = false) => {
      if (!quiet) setBusy(true)
      try {
        const res = await getAlerts({
          severity: severity || undefined,
          unread: unreadOnly || undefined,
          limit: PAGE_SIZE,
          offset,
        })
        setAlerts(res.alerts ?? [])
        setTotal(res.total)
        setUnread(res.unread)
        setErr('')
      } catch (e) {
        setErr(errorMessage(e))
      } finally {
        setLoaded(true)
        setBusy(false)
      }
    },
    [offset, severity, unreadOnly],
  )

  useEffect(() => {
    void load()
  }, [load])

  // Refresh when a new alert arrives over the WebSocket.
  useLiveEvent('alert', () => {
    void load(true)
  })

  useEffect(() => {
    getDevices()
      .then((res) => {
        const m: Record<string, DeviceSummary> = {}
        ;(res.devices ?? []).forEach((d) => {
          m[d.id] = d
        })
        setDevices(m)
      })
      .catch(() => {})
  }, [])

  const markOne = async (a: Alert) => {
    try {
      const res = await markAlertRead(a.id)
      setAlerts((cur) => cur.map((x) => (x.id === a.id ? { ...x, is_read: true } : x)))
      setUnread(res.unread)
    } catch (e) {
      push({ kind: 'error', title: 'Could not mark alert as read', message: errorMessage(e) })
    }
  }

  const markAll = async () => {
    try {
      const res = await markAllAlertsRead()
      setAlerts((cur) => cur.map((x) => ({ ...x, is_read: true })))
      setUnread(0)
      push({ kind: 'success', title: res.updated > 0 ? `Marked ${res.updated} alert${res.updated === 1 ? '' : 's'} as read` : 'No unread alerts' })
      if (unreadOnly) void load()
    } catch (e) {
      push({ kind: 'error', title: 'Could not mark alerts as read', message: errorMessage(e) })
    }
  }

  const quarantineDevice = async (a: Alert) => {
    if (!a.device_id) return
    try {
      await patchDevice(a.device_id, { is_quarantined: true })
      await markAlertRead(a.id).catch(() => undefined)
      push({ kind: 'success', title: 'Device quarantined' })
      void load(true)
    } catch (e) {
      push({ kind: 'error', title: 'Quarantine failed', message: errorMessage(e) })
    }
  }

  const trustDevice = async (a: Alert) => {
    if (!a.device_id) return
    try {
      await patchDevice(a.device_id, { policy_class: 'A', is_quarantined: false })
      await markAlertRead(a.id).catch(() => undefined)
      push({ kind: 'success', title: 'Device trusted (Class A)' })
      void load(true)
    } catch (e) {
      push({ kind: 'error', title: 'Could not update device', message: errorMessage(e) })
    }
  }

  const mergeSuggestion = async (a: Alert) => {
    const primaryId = typeof a.metadata?.primary_device_id === 'string' ? a.metadata.primary_device_id : ''
    if (!primaryId || !a.device_id) return
    try {
      await mergeDevice(primaryId, a.device_id)
      await markAlertRead(a.id).catch(() => undefined)
      push({ kind: 'success', title: 'MAC profiles merged' })
      void load(true)
    } catch (e) {
      push({ kind: 'error', title: 'Merge failed', message: errorMessage(e) })
    }
  }

  const filtersActive = Boolean(severity) || unreadOnly
  const pageEnd = Math.min(offset + PAGE_SIZE, total)
  const pages = useMemo(() => Math.max(1, Math.ceil(total / PAGE_SIZE)), [total])
  const page = Math.floor(offset / PAGE_SIZE) + 1

  const describeMeta = (a: Alert): string[] => {
    const m = a.metadata ?? {}
    const out: string[] = []
    const pushStr = (k: string, label?: string) => {
      const v = m[k]
      if (typeof v === 'string' && v) out.push(`${label ?? k}: ${v}`)
      else if (typeof v === 'number' && v) out.push(`${label ?? k}: ${v}`)
    }
    pushStr('domain', 'Domain')
    pushStr('dst_ip', 'Destination')
    pushStr('country', 'Country')
    pushStr('country_code', 'Country')
    pushStr('asn_org', 'Network')
    pushStr('channel', 'Channel')
    pushStr('method', 'Method')
    pushStr('reason', 'Reason')
    return out
  }

  return (
    <div>
      <PageHeader
        title="Alerts"
        subtitle="Plain-English notices when something unusual happens — new devices, bypass attempts, upload spikes and more."
        actions={
          <>
            <Button
              variant="secondary"
              size="sm"
              icon={<RefreshCw className={cx('h-3.5 w-3.5', busy && 'animate-spin')} />}
              onClick={() => void load()}
            >
              Refresh
            </Button>
            <Button size="sm" variant="secondary" icon={<CheckCheck className="h-3.5 w-3.5" />} onClick={() => void markAll()} disabled={unread === 0}>
              Mark all read
            </Button>
          </>
        }
      />

      <div className="mb-4 flex flex-wrap items-center gap-2">
        {[
          { v: '', l: 'All severities' },
          { v: 'critical', l: 'Critical' },
          { v: 'warning', l: 'Warning' },
          { v: 'info', l: 'Info' },
        ].map((f) => (
          <button
            key={f.v}
            type="button"
            onClick={() => {
              setSeverity(f.v)
              setOffset(0)
            }}
            className={cx(
              'rounded-full px-3 py-1.5 text-xs font-medium transition-colors',
              severity === f.v ? 'bg-indigo-500 text-white' : 'bg-slate-800/80 text-slate-300 ring-1 ring-inset ring-slate-700 hover:bg-slate-800',
            )}
          >
            {f.l}
          </button>
        ))}
        <label className="ml-auto inline-flex cursor-pointer items-center gap-2 text-xs text-slate-300">
          <input
            type="checkbox"
            className="h-4 w-4 rounded border-slate-600 bg-slate-900 accent-indigo-500"
            checked={unreadOnly}
            onChange={(e) => {
              setUnreadOnly(e.target.checked)
              setOffset(0)
            }}
          />
          Unread only
          {unread > 0 ? <Badge tone="bg-indigo-500/15 text-indigo-300 ring-indigo-500/30">{unread} unread</Badge> : null}
        </label>
      </div>

      {err ? <ErrorNote className="mb-4">{err}</ErrorNote> : null}

      <Card>
        {!loaded ? (
          <Spinner label="Loading alerts…" />
        ) : alerts.length === 0 ? (
          <EmptyState
            icon={<Bell className="h-8 w-8" />}
            title={filtersActive ? 'No alerts match these filters' : 'No alerts yet'}
          >
            {filtersActive
              ? 'Try clearing the severity filter or showing read alerts too.'
              : 'You are all caught up. HomeSnitch will raise an alert here — and over Telegram if configured — when it notices something worth your attention.'}
          </EmptyState>
        ) : (
          <ul className="divide-y divide-slate-800/70">
            {alerts.map((a) => {
              const dev = a.device_id ? devices[a.device_id] : undefined
              const meta = describeMeta(a)
              const SevIcon = a.severity === 'critical' ? OctagonAlert : a.severity === 'warning' ? AlertTriangle : Info
              const sevColor = a.severity === 'critical' ? 'text-rose-300 bg-rose-500/10' : a.severity === 'warning' ? 'text-amber-300 bg-amber-500/10' : 'text-sky-300 bg-sky-500/10'
              return (
                <li key={a.id} className={cx('flex gap-3 px-4 py-4 sm:px-5', !a.is_read && 'bg-indigo-500/[0.04]')}>
                  <div className={cx('mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-xl', sevColor)}>
                    <SevIcon className="h-4 w-4" aria-hidden />
                  </div>
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <p className="text-sm font-semibold text-slate-100">{a.title}</p>
                      <Badge tone={severityTone(a.severity)}>{a.severity}</Badge>
                      <Badge>{alertTypeLabel(a.alert_type)}</Badge>
                      {!a.is_read ? (
                        <span className="inline-flex items-center gap-1 text-[10px] font-medium uppercase tracking-wide text-indigo-300">
                          <span className="h-1.5 w-1.5 rounded-full bg-indigo-400" /> Unread
                        </span>
                      ) : null}
                    </div>
                    <p className="mt-1 text-sm leading-relaxed text-slate-300">{a.plain_message}</p>
                    {meta.length > 0 ? (
                      <p className="mt-1.5 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-slate-500">
                        {meta.map((m) => (
                          <span key={m} className="break-all">
                            {m}
                          </span>
                        ))}
                      </p>
                    ) : null}
                    <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-slate-500">
                      <span title={formatDateTime(a.ts)}>{timeAgo(a.ts)} · {formatDateTime(a.ts)}</span>
                      {a.device_id ? (
                        <>
                          <span aria-hidden>·</span>
                          {dev ? (
                            <Link to={`/devices/${encodeURIComponent(a.device_id)}`} className="link">
                              {deviceName(dev)}
                            </Link>
                          ) : (
                            <Link to={`/devices/${encodeURIComponent(a.device_id)}`} className="link">
                              View device
                            </Link>
                          )}
                        </>
                      ) : null}
                    </div>
                    {a.device_id ? (
                      <div className="mt-2.5 flex flex-wrap gap-2">
                        {a.alert_type === 'merge_suggestion' && typeof a.metadata?.primary_device_id === 'string' ? (
                          <Button size="sm" variant="secondary" onClick={() => void mergeSuggestion(a)}>
                            Merge MAC profile
                          </Button>
                        ) : null}
                        {a.alert_type === 'new_device' ? (
                          <Button size="sm" variant="secondary" onClick={() => void trustDevice(a)}>
                            Trust device (Class A)
                          </Button>
                        ) : null}
                        <Button size="sm" variant="ghost" onClick={() => void quarantineDevice(a)}>
                          Quarantine
                        </Button>
                      </div>
                    ) : null}
                  </div>
                  {!a.is_read ? (
                    <button
                      type="button"
                      onClick={() => void markOne(a)}
                      className="mt-0.5 inline-flex h-8 shrink-0 items-center gap-1.5 rounded-lg bg-slate-800 px-2.5 text-xs font-medium text-slate-200 ring-1 ring-inset ring-slate-700 hover:bg-slate-700"
                      title="Mark as read"
                    >
                      <Check className="h-3.5 w-3.5" aria-hidden />
                      <span className="hidden sm:inline">Mark read</span>
                    </button>
                  ) : null}
                </li>
              )
            })}
          </ul>
        )}
      </Card>

      {total > PAGE_SIZE ? (
        <div className="mt-4 flex items-center justify-between text-xs text-slate-400">
          <span>
            Showing {offset + 1}–{pageEnd} of {total} · page {page} of {pages}
          </span>
          <div className="flex gap-2">
            <Button size="sm" variant="secondary" disabled={offset === 0 || busy} onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))} icon={<ChevronLeft className="h-3.5 w-3.5" />}>
              Newer
            </Button>
            <Button size="sm" variant="secondary" disabled={pageEnd >= total || busy} onClick={() => setOffset(offset + PAGE_SIZE)}>
              Older <ChevronRight className="h-3.5 w-3.5" />
            </Button>
          </div>
        </div>
      ) : null}
    </div>
  )
}
