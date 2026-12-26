import { useCallback, useEffect, useState, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import {
  ArrowDownToLine,
  ArrowUpFromLine,
  BadgeCheck,
  Ban,
  FileText,
  Moon,
  Printer,
  RefreshCw,
  ShieldCheck,
  TrendingDown,
} from 'lucide-react'
import { errorMessage, getReceipt } from '../api'
import { BarList } from '../components/charts'
import { Badge, Button, Card, CardHeader, EmptyState, ErrorNote, InfoNote, PageHeader, Spinner, cx } from '../components/ui'
import { categoryLabel, classTone, formatBytes, formatDate, formatDateTime, formatNumber, formatPercent } from '../format'
import type { PolicyClass, Receipt } from '../types'

const CATEGORY_COLORS: Record<string, string> = {
  ads: '#fb7185',
  tracking: '#f97316',
  telemetry: '#a78bfa',
  malware: '#ef4444',
  adult: '#e879f9',
  default: '#818cf8',
}

function catColor(cat: string, idx: number): string {
  return CATEGORY_COLORS[cat] ?? ['#38bdf8', '#34d399', '#fbbf24', '#c084fc'][idx % 4]
}

function hygieneTone(score: number): string {
  if (score >= 80) return 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/30'
  if (score >= 50) return 'bg-amber-500/15 text-amber-300 ring-amber-500/30'
  return 'bg-rose-500/15 text-rose-300 ring-rose-500/30'
}

export default function ReceiptPage() {
  const [rec, setRec] = useState<(Receipt & { assumption_text?: string }) | null>(null)
  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const [err, setErr] = useState('')

  const load = useCallback(async (quiet = false) => {
    if (!quiet) setRefreshing(true)
    try {
      const r = await getReceipt()
      setRec(r)
      setErr('')
    } catch (e) {
      setErr(errorMessage(e))
    } finally {
      setLoading(false)
      setRefreshing(false)
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  if (loading && !rec) return <Spinner label="Adding up the last seven days…" />

  return (
    <div>
      <div className="no-print">
        <PageHeader
          title="Privacy receipt"
          subtitle="A seven-day summary of what HomeSnitch blocked and who was chattiest — ready to print or keep."
          actions={
            <>
              <Button variant="secondary" size="sm" icon={<RefreshCw className={cx('h-3.5 w-3.5', refreshing && 'animate-spin')} />} onClick={() => void load()}>
                Refresh
              </Button>
              <Button size="sm" icon={<Printer className="h-3.5 w-3.5" />} onClick={() => window.print()} disabled={!rec}>
                Print receipt
              </Button>
            </>
          }
        />
        {err ? <ErrorNote className="mb-4">{err}</ErrorNote> : null}
      </div>

      {!rec ? (
        <Card className="no-print">
          <EmptyState icon={<FileText className="h-8 w-8" />} title="Receipt unavailable">
            {err || 'The receipt could not be generated yet.'}
          </EmptyState>
        </Card>
      ) : (
        <div className="print-sheet space-y-5">
          <Card className="print-card overflow-hidden">
            <div className="border-b border-slate-800/70 bg-gradient-to-r from-indigo-500/15 via-slate-900/10 to-sky-500/10 px-5 py-5 sm:px-6">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <p className="text-[11px] font-semibold uppercase tracking-[0.18em] text-indigo-300">HomeSnitch · household privacy receipt</p>
                  <h1 className="mt-1 text-2xl font-bold tracking-tight text-white">
                    {formatDate(rec.window_start)} – {formatDate(rec.window_end)}
                  </h1>
                  <p className="mt-1 text-xs text-slate-400">
                    Generated {formatDateTime(rec.generated_at)} · {rec.active_devices} active device{rec.active_devices === 1 ? '' : 's'}
                  </p>
                </div>
                <Badge tone="bg-emerald-500/15 text-emerald-300 ring-emerald-500/30">
                  <ShieldCheck className="h-3 w-3" aria-hidden /> {formatNumber(rec.blocked_total)} blocked
                </Badge>
              </div>
            </div>
            <div className="grid grid-cols-2 gap-4 px-5 py-5 sm:grid-cols-4 sm:px-6">
              <ReceiptStat label="Trackers & ads blocked" value={formatNumber(rec.blocked_total)} icon={<Ban className="h-4 w-4" />} tone="text-emerald-300" />
              <ReceiptStat label="Lookups allowed" value={formatNumber(rec.allowed_total)} icon={<BadgeCheck className="h-4 w-4" />} tone="text-sky-300" />
              <ReceiptStat label="Let through by bypass" value={formatNumber(rec.bypassed_total)} icon={<ShieldCheck className="h-4 w-4" />} tone="text-amber-300" />
              <ReceiptStat label="Data saved (estimate)" value={formatBytes(rec.bytes_saved_estimate)} icon={<TrendingDown className="h-4 w-4" />} tone="text-indigo-300" />
            </div>
            <div className="border-t border-slate-800/70 px-5 py-4 sm:px-6">
              <InfoNote tone="info">
                {rec.assumption_text ||
                  `Estimated bytes saved assumes roughly ${rec.estimate_assumption_bytes_per_block} bytes per blocked request and is a rough estimate, not a measurement.`}
              </InfoNote>
            </div>
          </Card>

          <div className="grid gap-5 lg:grid-cols-2">
            <Card className="print-card">
              <CardHeader
                title="What was blocked"
                subtitle={`${formatNumber(rec.blocked_total)} blocked lookups by category over seven days.`}
                icon={<Ban className="h-4 w-4" />}
              />
              <div className="p-4 sm:p-5">
                <BarList
                  emptyText="Nothing was blocked in this window."
                  items={Object.entries(rec.blocked_by_category ?? {})
                    .sort((a, b) => b[1] - a[1])
                    .map(([cat, count], idx) => ({
                      label: categoryLabel(cat),
                      value: count,
                      hint: `${formatNumber(count)} · ${formatPercent(count, rec.blocked_total)}`,
                      color: catColor(cat, idx),
                    }))}
                />
              </div>
            </Card>

            <Card className="print-card">
              <CardHeader
                title="Most blocked domains"
                subtitle="The tracker, ad and telemetry hosts your household ran into most."
                icon={<FileText className="h-4 w-4" />}
              />
              <div className="p-4 sm:p-5">
                {(rec.top_blocked_domains?.length ?? 0) === 0 ? (
                  <p className="py-6 text-center text-xs text-slate-500">No blocked domains in this window.</p>
                ) : (
                  <ol className="space-y-2.5">
                    {(rec.top_blocked_domains ?? []).map((d, i) => (
                      <li key={d.domain} className="flex items-center gap-3 text-sm">
                        <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-lg bg-slate-800 text-[11px] font-semibold text-slate-300">
                          {i + 1}
                        </span>
                        <span className="min-w-0 flex-1 break-all font-mono text-xs text-slate-200">{d.domain}</span>
                        <span className="shrink-0 text-xs tabular-nums text-slate-400">{formatNumber(d.count)}×</span>
                      </li>
                    ))}
                  </ol>
                )}
              </div>
            </Card>
          </div>

          <div className="grid gap-5 lg:grid-cols-2">
            <Card className="print-card">
              <CardHeader
                title="Night-time chatter"
                subtitle="Devices that tried to reach blocked trackers between midnight and 6am."
                icon={<Moon className="h-4 w-4" />}
              />
              <div className="p-4 sm:p-5">
                {(rec.top_night_talkers?.length ?? 0) === 0 ? (
                  <p className="py-6 text-center text-xs text-slate-500">Quiet nights — nobody knocked on a blocked tracker after midnight.</p>
                ) : (
                  <ul className="space-y-3">
                    {(rec.top_night_talkers ?? []).map((n) => (
                      <li key={n.device_id} className="flex items-center justify-between gap-3">
                        <div className="flex min-w-0 items-center gap-2.5">
                          <Badge tone={classTone(n.policy_class)}>{n.policy_class}</Badge>
                          <Link to={`/devices/${encodeURIComponent(n.device_id)}`} className="truncate text-sm font-medium text-slate-200 hover:text-white">
                            {n.device_name}
                          </Link>
                        </div>
                        <span className="shrink-0 text-xs tabular-nums text-slate-400">{formatNumber(n.count)} blocked attempt{n.count === 1 ? '' : 's'}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </Card>

            <Card className="print-card">
              <CardHeader title="By policy class" subtitle="How each group of devices contributed over seven days." icon={<ShieldCheck className="h-4 w-4" />} />
              <div className="overflow-x-auto">
                <table className="table-base">
                  <thead>
                    <tr>
                      <th>Class</th>
                      <th className="text-right">Devices</th>
                      <th className="text-right">Blocked</th>
                      <th className="text-right">Sent / Received</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(rec.per_class ?? []).map((c) => (
                      <tr key={c.policy_class}>
                        <td>
                          <Badge tone={classTone(c.policy_class as PolicyClass)}>
                            {c.policy_class} · {c.label}
                          </Badge>
                        </td>
                        <td className="text-right tabular-nums">{c.devices}</td>
                        <td className="text-right tabular-nums">{formatNumber(c.blocked_total)}</td>
                        <td className="text-right text-xs tabular-nums">
                          {formatBytes(c.bytes_out)} / {formatBytes(c.bytes_in)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
          </div>

          <Card className="print-card">
            <CardHeader title="Device by device" subtitle="Hygiene score blends blocked tracker attempts with how much data each device sends out." icon={<BadgeCheck className="h-4 w-4" />} />
            {(rec.per_device?.length ?? 0) === 0 ? (
              <EmptyState title="No devices recorded in this window">Devices appear here once HomeSnitch has seen traffic from them.</EmptyState>
            ) : (
              <div className="overflow-x-auto">
                <table className="table-base">
                  <thead>
                    <tr>
                      <th>Device</th>
                      <th>Class</th>
                      <th className="text-right">Blocked</th>
                      <th className="text-right">Sent</th>
                      <th className="text-right">Received</th>
                      <th>Hygiene</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(rec.per_device ?? []).map((d) => (
                      <tr key={d.device_id}>
                        <td>
                          <Link to={`/devices/${encodeURIComponent(d.device_id)}`} className="font-medium text-slate-100 hover:text-indigo-300">
                            {d.device_name}
                          </Link>
                          {d.hygiene_note ? <p className="mt-0.5 text-[11px] text-slate-500">{d.hygiene_note}</p> : null}
                        </td>
                        <td>
                          <Badge tone={classTone(d.policy_class)}>{d.policy_class}</Badge>
                        </td>
                        <td className="text-right tabular-nums">{formatNumber(d.blocked_total)}</td>
                        <td className="text-right text-xs tabular-nums text-sky-300">
                          <span className="inline-flex items-center gap-1">
                            <ArrowUpFromLine className="h-3 w-3" aria-hidden />
                            {formatBytes(d.bytes_out)}
                          </span>
                        </td>
                        <td className="text-right text-xs tabular-nums text-emerald-300">
                          <span className="inline-flex items-center gap-1">
                            <ArrowDownToLine className="h-3 w-3" aria-hidden />
                            {formatBytes(d.bytes_in)}
                          </span>
                        </td>
                        <td>
                          <Badge tone={hygieneTone(d.hygiene_score)}>{d.hygiene_score}/100</Badge>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>

          <p className="pb-2 text-center text-[11px] text-slate-500">
            Every number on this receipt comes from DNS and traffic records stored on your own HomeSnitch box. Nothing is uploaded anywhere.
          </p>
        </div>
      )}
    </div>
  )
}

function ReceiptStat({ label, value, icon, tone }: { label: string; value: string; icon: ReactNode; tone: string }) {
  return (
    <div>
      <p className="text-[11px] font-medium uppercase tracking-wide text-slate-500">{label}</p>
      <p className={cx('mt-1 inline-flex items-center gap-1.5 text-2xl font-semibold tabular-nums', tone)}>
        {icon}
        {value}
      </p>
    </div>
  )
}
