import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import type { TrafficPoint, TrafficTick } from '../types'
import { formatBytes, formatClock, formatDateTime, formatHourLabel, toMB } from '../format'

interface ChartRow {
  ts: number
  out: number
  in: number
  rawOut: number
  rawIn: number
  packets: number
}

function TrafficTooltip({ active, payload }: { active?: boolean; payload?: Array<{ payload?: ChartRow }> }) {
  if (!active || !payload || payload.length === 0) return null
  const row = payload[0]?.payload
  if (!row) return null
  return (
    <div className="rounded-xl border border-slate-700 bg-slate-900/95 px-3 py-2 text-xs shadow-xl">
      <p className="mb-1 font-medium text-slate-200">{formatDateTime(row.ts)}</p>
      <p className="text-sky-300">Sent: {formatBytes(row.rawOut)}</p>
      <p className="text-emerald-300">Received: {formatBytes(row.rawIn)}</p>
      <p className="text-slate-400">Packets: {row.packets.toLocaleString()}</p>
    </div>
  )
}

// TrafficChart shows outbound and inbound bytes over time on a linear MB scale.
export function TrafficChart({ points, height = 240 }: { points: TrafficPoint[]; height?: number }) {
  const data: ChartRow[] = (points ?? [])
    .slice()
    .sort((a, b) => a.ts - b.ts)
    .map((p) => ({
      ts: p.ts,
      out: toMB(p.bytes_out),
      in: toMB(p.bytes_in),
      rawOut: p.bytes_out,
      rawIn: p.bytes_in,
      packets: p.packets,
    }))

  return (
    <div style={{ width: '100%', height }}>
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data} margin={{ top: 8, right: 8, left: -12, bottom: 0 }}>
          <defs>
            <linearGradient id="gradOut" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#38bdf8" stopOpacity={0.45} />
              <stop offset="100%" stopColor="#38bdf8" stopOpacity={0.03} />
            </linearGradient>
            <linearGradient id="gradIn" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#34d399" stopOpacity={0.4} />
              <stop offset="100%" stopColor="#34d399" stopOpacity={0.03} />
            </linearGradient>
          </defs>
          <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" vertical={false} />
          <XAxis
            dataKey="ts"
            tickFormatter={(v: number) => formatHourLabel(v)}
            tick={{ fill: '#94a3b8', fontSize: 11 }}
            axisLine={{ stroke: '#334155' }}
            tickLine={false}
            minTickGap={28}
          />
          <YAxis
            tick={{ fill: '#94a3b8', fontSize: 11 }}
            axisLine={false}
            tickLine={false}
            width={52}
            tickFormatter={(v: number) => `${v} MB`}
          />
          <Tooltip content={<TrafficTooltip />} />
          <Area
            type="monotone"
            dataKey="out"
            name="Sent"
            stroke="#38bdf8"
            strokeWidth={2}
            fill="url(#gradOut)"
            isAnimationActive={false}
          />
          <Area
            type="monotone"
            dataKey="in"
            name="Received"
            stroke="#34d399"
            strokeWidth={2}
            fill="url(#gradIn)"
            isAnimationActive={false}
          />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  )
}

// LiveSparkline renders real 5-second LAN throughput samples (B/s).
export function LiveSparkline({ ticks, height = 110 }: { ticks: TrafficTick[]; height?: number }) {
  const data = ticks.map((t) => ({
    ts: t.ts,
    outKB: Math.round((t.bytes_out_per_sec / 1024) * 10) / 10,
    inKB: Math.round((t.bytes_in_per_sec / 1024) * 10) / 10,
    rawOut: t.bytes_out_per_sec,
    rawIn: t.bytes_in_per_sec,
    flows: t.active_flows,
  }))
  return (
    <div style={{ width: '100%', height }}>
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data} margin={{ top: 6, right: 6, left: -16, bottom: 0 }}>
          <defs>
            <linearGradient id="liveOut" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#38bdf8" stopOpacity={0.45} />
              <stop offset="100%" stopColor="#38bdf8" stopOpacity={0.02} />
            </linearGradient>
            <linearGradient id="liveIn" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#34d399" stopOpacity={0.4} />
              <stop offset="100%" stopColor="#34d399" stopOpacity={0.02} />
            </linearGradient>
          </defs>
          <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" vertical={false} />
          <XAxis
            dataKey="ts"
            tickFormatter={(v: number) => formatClock(v)}
            tick={{ fill: '#64748b', fontSize: 10 }}
            axisLine={false}
            tickLine={false}
            minTickGap={36}
          />
          <YAxis tick={{ fill: '#64748b', fontSize: 10 }} axisLine={false} tickLine={false} width={48} tickFormatter={(v: number) => `${v} KB/s`} />
          <Tooltip
            content={({ active, payload }) => {
              if (!active || !payload?.length) return null
              const row = payload[0]?.payload as { ts: number; rawOut: number; rawIn: number; flows: number } | undefined
              if (!row) return null
              return (
                <div className="rounded-lg border border-slate-700 bg-slate-900/95 px-2.5 py-1.5 text-[11px] shadow-xl">
                  <p className="font-medium text-slate-200">{formatClock(row.ts)}</p>
                  <p className="text-sky-300">Up: {formatBytes(row.rawOut)}/s</p>
                  <p className="text-emerald-300">Down: {formatBytes(row.rawIn)}/s</p>
                  <p className="text-slate-400">{row.flows} active flows</p>
                </div>
              )
            }}
          />
          <Area type="monotone" dataKey="outKB" stroke="#38bdf8" strokeWidth={1.75} fill="url(#liveOut)" isAnimationActive={false} />
          <Area type="monotone" dataKey="inKB" stroke="#34d399" strokeWidth={1.75} fill="url(#liveIn)" isAnimationActive={false} />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  )
}

// BarList renders labelled horizontal proportion bars without a chart library.
export function BarList({
  items,
  emptyText = 'Nothing to show yet.',
}: {
  items: Array<{ label: string; value: number; hint?: string; color?: string }>
  emptyText?: string
}) {
  if (!items || items.length === 0) {
    return <p className="px-4 py-6 text-center text-xs text-slate-500">{emptyText}</p>
  }
  const max = Math.max(1, ...items.map((i) => i.value))
  return (
    <ul className="space-y-3">
      {items.map((item, idx) => (
        <li key={`${item.label}-${idx}`}>
          <div className="mb-1 flex items-baseline justify-between gap-3 text-xs">
            <span className="min-w-0 truncate font-medium text-slate-200">{item.label}</span>
            <span className="shrink-0 tabular-nums text-slate-400">{item.hint ?? item.value.toLocaleString()}</span>
          </div>
          <div className="h-2 overflow-hidden rounded-full bg-slate-800">
            <div
              className="h-full rounded-full transition-all"
              style={{
                width: `${Math.max(3, Math.round((item.value / max) * 100))}%`,
                backgroundColor: item.color ?? '#818cf8',
              }}
            />
          </div>
        </li>
      ))}
    </ul>
  )
}
