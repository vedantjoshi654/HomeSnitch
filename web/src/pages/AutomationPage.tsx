import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import {
  Bot,
  CalendarClock,
  Clock,
  Pencil,
  Plus,
  RefreshCw,
  ShieldAlert,
  Trash2,
  X,
} from 'lucide-react'
import {
  createSchedule,
  deleteSchedule,
  errorMessage,
  getDevices,
  getPlaybooks,
  listSchedules,
  setPlaybook,
  updateSchedule,
  type ScheduleInput,
} from '../api'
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
  useToast,
} from '../components/ui'
import {
  ALL_DAYS_MASK,
  DAY_LABELS,
  classTone,
  daysText,
  scheduleActionText,
} from '../format'
import {
  CLASS_LABELS,
  POLICY_CLASSES,
  deviceName,
  type DeviceSummary,
  type Schedule,
} from '../types'

interface Draft {
  id?: string
  name: string
  target_type: 'device' | 'class'
  target_id: string
  action: 'quarantine' | 'lan_only'
  start_hhmm: string
  end_hhmm: string
  days_mask: number
  enabled: boolean
}

const EMPTY_DRAFT: Draft = {
  name: '',
  target_type: 'class',
  target_id: 'C',
  action: 'lan_only',
  start_hhmm: '22:00',
  end_hhmm: '07:00',
  days_mask: ALL_DAYS_MASK,
  enabled: true,
}

const PLAYBOOK_INFO: Record<string, { title: string; body: string }> = {
  A: {
    title: 'Class A · Family',
    body: 'If a family laptop or phone starts scanning other devices on your network, automatically quarantine it, raise a critical alert and open a bypass-free investigation window.',
  },
  B: {
    title: 'Class B · Media',
    body: 'If a TV, console or streaming box starts scanning the local network, automatically cut off its internet access and raise a critical alert.',
  },
  C: {
    title: 'Class C · Smart Home / IoT',
    body: 'If an IoT gadget turns on other devices or tries to reach unusual internal addresses, automatically quarantine it so it cannot spread, and alert you.',
  },
  D: {
    title: 'Class D · New / Guest',
    body: 'If a new or guest device scans the local network, automatically quarantine it and mark the alert for review.',
  },
}

const TIME_RE = /^([01]\d|2[0-3]):[0-5]\d$/

export default function AutomationPage() {
  const { push } = useToast()
  const [schedules, setSchedules] = useState<Schedule[]>([])
  const [playbooks, setPlaybooks] = useState<Record<string, boolean>>({})
  const [devices, setDevices] = useState<DeviceSummary[]>([])
  const [loaded, setLoaded] = useState(false)
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState(false)
  const [pbBusy, setPbBusy] = useState('')
  const [draft, setDraft] = useState<Draft | null>(null)
  const [formErr, setFormErr] = useState('')

  const load = useCallback(async (quiet = false) => {
    if (!quiet) setBusy(true)
    try {
      const [sc, pb, dv] = await Promise.all([
        listSchedules(),
        getPlaybooks(),
        getDevices().catch(() => ({ devices: [], generated_at: 0 })),
      ])
      setSchedules(sc.schedules ?? [])
      setPlaybooks(pb.playbooks ?? {})
      setDevices(dv.devices ?? [])
      setErr('')
    } catch (e) {
      setErr(errorMessage(e))
    } finally {
      setLoaded(true)
      setBusy(false)
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  const deviceById = useMemo(() => {
    const m: Record<string, DeviceSummary> = {}
    devices.forEach((d) => {
      m[d.id] = d
    })
    return m
  }, [devices])

  const targetLabel = (s: { target_type: string; target_id: string }) => {
    if (s.target_type === 'class') return `Class ${s.target_id} · ${CLASS_LABELS[s.target_id as keyof typeof CLASS_LABELS] ?? s.target_id}`
    const d = deviceById[s.target_id]
    return d ? deviceName(d) : `Device ${s.target_id.slice(0, 8)}`
  }

  const startNew = () => {
    setFormErr('')
    setDraft({ ...EMPTY_DRAFT, target_id: 'C' })
  }

  const startEdit = (s: Schedule) => {
    setFormErr('')
    setDraft({
      id: s.id,
      name: s.name,
      target_type: s.target_type === 'device' ? 'device' : 'class',
      target_id: s.target_id,
      action: s.action === 'quarantine' ? 'quarantine' : 'lan_only',
      start_hhmm: s.start_hhmm,
      end_hhmm: s.end_hhmm,
      days_mask: s.days_mask,
      enabled: s.enabled,
    })
  }

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault()
    if (!draft) return
    setFormErr('')
    if (!draft.name.trim()) {
      setFormErr('Give the schedule a name, such as “Kids devices after bedtime”.')
      return
    }
    if (!draft.target_id) {
      setFormErr(draft.target_type === 'device' ? 'Choose a device.' : 'Choose a class.')
      return
    }
    if (!TIME_RE.test(draft.start_hhmm) || !TIME_RE.test(draft.end_hhmm)) {
      setFormErr('Enter valid start and end times (HH:MM, 24-hour clock).')
      return
    }
    if (draft.start_hhmm === draft.end_hhmm) {
      setFormErr('Start and end cannot be the same. To cover the whole day, use 00:00 to 23:59 or set the action permanently on the device.')
      return
    }
    if (draft.days_mask === 0) {
      setFormErr('Pick at least one day.')
      return
    }
    const input: ScheduleInput = {
      name: draft.name.trim(),
      target_type: draft.target_type,
      target_id: draft.target_id,
      action: draft.action,
      start_hhmm: draft.start_hhmm,
      end_hhmm: draft.end_hhmm,
      days_mask: draft.days_mask,
      enabled: draft.enabled,
    }
    setBusy(true)
    try {
      if (draft.id) {
        await updateSchedule(draft.id, input)
        push({ kind: 'success', title: 'Schedule updated' })
      } else {
        await createSchedule(input)
        push({ kind: 'success', title: 'Schedule created' })
      }
      setDraft(null)
      await load(true)
    } catch (err) {
      setFormErr(errorMessage(err))
    } finally {
      setBusy(false)
    }
  }

  const remove = async (s: Schedule) => {
    if (!window.confirm(`Delete the schedule “${s.name}”? Devices affected by it will be released immediately.`)) return
    setBusy(true)
    try {
      await deleteSchedule(s.id)
      push({ kind: 'success', title: 'Schedule deleted' })
      await load(true)
    } catch (e) {
      push({ kind: 'error', title: 'Could not delete schedule', message: errorMessage(e) })
    } finally {
      setBusy(false)
    }
  }

  const toggleEnabled = async (s: Schedule) => {
    setBusy(true)
    try {
      await updateSchedule(s.id, {
        name: s.name,
        target_type: s.target_type,
        target_id: s.target_id,
        action: s.action,
        start_hhmm: s.start_hhmm,
        end_hhmm: s.end_hhmm,
        days_mask: s.days_mask,
        enabled: !s.enabled,
      })
      push({ kind: 'success', title: !s.enabled ? 'Schedule enabled' : 'Schedule paused' })
      await load(true)
    } catch (e) {
      push({ kind: 'error', title: 'Could not update schedule', message: errorMessage(e) })
    } finally {
      setBusy(false)
    }
  }

  const togglePlaybook = async (cls: string, enabled: boolean) => {
    setPbBusy(cls)
    try {
      const res = await setPlaybook(cls, enabled)
      setPlaybooks(res.playbooks ?? {})
      push({
        kind: 'success',
        title: enabled ? `Automatic response armed for Class ${cls}` : `Automatic response disarmed for Class ${cls}`,
      })
    } catch (e) {
      push({ kind: 'error', title: 'Could not change the playbook', message: errorMessage(e) })
    } finally {
      setPbBusy('')
    }
  }

  const toggleDay = (bit: number) => {
    setDraft((d) => (d ? { ...d, days_mask: d.days_mask ^ (1 << bit) } : d))
  }

  const overnight = draft && draft.start_hhmm > draft.end_hhmm

  return (
    <div>
      <PageHeader
        title="Automation"
        subtitle="Recurring schedules that switch restrictions on and off, plus automatic responses to suspicious behaviour."
        actions={
          <>
            <Button variant="secondary" size="sm" icon={<RefreshCw className="h-3.5 w-3.5" />} onClick={() => void load()} loading={busy && !draft}>
              Refresh
            </Button>
            <Button size="sm" icon={<Plus className="h-4 w-4" />} onClick={startNew}>
              New schedule
            </Button>
          </>
        }
      />

      {err ? <ErrorNote className="mb-4">{err}</ErrorNote> : null}

      {draft ? (
        <Card className="mb-5">
          <CardHeader
            title={draft.id ? 'Edit schedule' : 'New schedule'}
            subtitle="Outside the window nothing changes. Inside it, the chosen action is applied on top of each device's own rules."
            icon={<CalendarClock className="h-4 w-4" />}
            action={
              <button
                type="button"
                onClick={() => setDraft(null)}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
                aria-label="Close schedule form"
              >
                <X className="h-4 w-4" />
              </button>
            }
          />
          <form onSubmit={onSubmit} className="space-y-4 p-4 sm:p-5" noValidate>
            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <label className="label" htmlFor="sc-name">
                  Name
                </label>
                <input
                  id="sc-name"
                  className="input"
                  placeholder="e.g. School nights"
                  maxLength={80}
                  value={draft.name}
                  onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                />
              </div>
              <div>
                <label className="label" htmlFor="sc-action">
                  Action while active
                </label>
                <select
                  id="sc-action"
                  className="input"
                  value={draft.action}
                  onChange={(e) => setDraft({ ...draft, action: e.target.value as Draft['action'] })}
                >
                  <option value="lan_only">Local network only</option>
                  <option value="quarantine">Block internet access (quarantine)</option>
                </select>
              </div>
              <div>
                <span className="label">Applies to</span>
                <div className="flex gap-2">
                  {(['class', 'device'] as const).map((t) => (
                    <button
                      key={t}
                      type="button"
                      onClick={() =>
                        setDraft({
                          ...draft,
                          target_type: t,
                          target_id: t === 'class' ? 'C' : (devices[0]?.id ?? ''),
                        })
                      }
                      className={
                        draft.target_type === t
                          ? 'flex-1 rounded-lg bg-indigo-500 px-3 py-2 text-xs font-medium text-white'
                          : 'flex-1 rounded-lg bg-slate-800 px-3 py-2 text-xs font-medium text-slate-300 ring-1 ring-inset ring-slate-700 hover:bg-slate-700'
                      }
                    >
                      {t === 'class' ? 'A whole class' : 'One device'}
                    </button>
                  ))}
                </div>
              </div>
              <div>
                {draft.target_type === 'class' ? (
                  <>
                    <label className="label" htmlFor="sc-target-class">
                      Class
                    </label>
                    <select
                      id="sc-target-class"
                      className="input"
                      value={draft.target_id}
                      onChange={(e) => setDraft({ ...draft, target_id: e.target.value })}
                    >
                      {POLICY_CLASSES.map((c) => (
                        <option key={c} value={c}>
                          {c} · {CLASS_LABELS[c]}
                        </option>
                      ))}
                    </select>
                  </>
                ) : (
                  <>
                    <label className="label" htmlFor="sc-target-device">
                      Device
                    </label>
                    <select
                      id="sc-target-device"
                      className="input"
                      value={draft.target_id}
                      onChange={(e) => setDraft({ ...draft, target_id: e.target.value })}
                    >
                      <option value="">Choose a device…</option>
                      {devices.map((d) => (
                        <option key={d.id} value={d.id}>
                          {deviceName(d)} ({d.current_ip || d.primary_mac})
                        </option>
                      ))}
                    </select>
                  </>
                )}
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="label" htmlFor="sc-start">
                    Starts
                  </label>
                  <input
                    id="sc-start"
                    type="time"
                    className="input"
                    value={draft.start_hhmm}
                    onChange={(e) => setDraft({ ...draft, start_hhmm: e.target.value })}
                  />
                </div>
                <div>
                  <label className="label" htmlFor="sc-end">
                    Ends
                  </label>
                  <input
                    id="sc-end"
                    type="time"
                    className="input"
                    value={draft.end_hhmm}
                    onChange={(e) => setDraft({ ...draft, end_hhmm: e.target.value })}
                  />
                </div>
              </div>
              <div>
                <span className="label">Days</span>
                <div className="flex flex-wrap gap-1.5">
                  {DAY_LABELS.map((label, i) => {
                    const on = Boolean(draft.days_mask & (1 << i))
                    return (
                      <button
                        key={label}
                        type="button"
                        aria-pressed={on}
                        onClick={() => toggleDay(i)}
                        className={
                          on
                            ? 'rounded-lg bg-indigo-500 px-2.5 py-2 text-xs font-semibold text-white'
                            : 'rounded-lg bg-slate-800 px-2.5 py-2 text-xs font-medium text-slate-400 ring-1 ring-inset ring-slate-700 hover:text-slate-200'
                        }
                      >
                        {label}
                      </button>
                    )
                  })}
                </div>
              </div>
            </div>

            {overnight ? (
              <InfoNote>
                This window runs overnight: it starts at {draft.start_hhmm} and ends at {draft.end_hhmm} the next morning.
              </InfoNote>
            ) : null}

            <label className="inline-flex cursor-pointer items-center gap-3 text-sm text-slate-200">
              <Toggle checked={draft.enabled} onChange={(v) => setDraft({ ...draft, enabled: v })} label="Enabled" />
              Enabled
            </label>

            {formErr ? <ErrorNote>{formErr}</ErrorNote> : null}

            <div className="flex flex-wrap justify-end gap-2 border-t border-slate-800/70 pt-4">
              <Button variant="ghost" onClick={() => setDraft(null)}>
                Cancel
              </Button>
              <Button type="submit" loading={busy}>
                {draft.id ? 'Save changes' : 'Create schedule'}
              </Button>
            </div>
          </form>
        </Card>
      ) : null}

      <div className="grid gap-5 lg:grid-cols-5">
        <Card className="lg:col-span-3">
          <CardHeader title="Schedules" subtitle="Recurring windows, evaluated every few seconds on the daemon." icon={<Clock className="h-4 w-4" />} />
          {!loaded ? (
            <Spinner label="Loading schedules…" />
          ) : schedules.length === 0 ? (
            <EmptyState icon={<CalendarClock className="h-8 w-8" />} title="No schedules yet">
              Create one to put devices to “sleep” at night — for example, limit Smart Home / IoT gadgets to the local network between 22:00 and 07:00.
            </EmptyState>
          ) : (
            <ul className="divide-y divide-slate-800/70">
              {schedules.map((s) => (
                <li key={s.id} className="flex flex-col gap-3 px-4 py-4 sm:flex-row sm:items-start sm:justify-between sm:px-5">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <p className="text-sm font-semibold text-slate-100">{s.name}</p>
                      {s.enabled ? (
                        <Badge tone="bg-emerald-500/15 text-emerald-300 ring-emerald-500/30">Enabled</Badge>
                      ) : (
                        <Badge tone="bg-slate-500/15 text-slate-400 ring-slate-500/30">Paused</Badge>
                      )}
                    </div>
                    <p className="mt-1 text-xs text-slate-300">
                      <span className="font-medium">{scheduleActionText(s.action)}</span> for{' '}
                      <span className="font-medium">{targetLabel(s)}</span>
                    </p>
                    <p className="mt-0.5 text-xs text-slate-500">
                      {s.start_hhmm}–{s.end_hhmm}
                      {s.start_hhmm > s.end_hhmm ? ' (next day)' : ''} · {daysText(s.days_mask)}
                    </p>
                    {s.target_type === 'device' ? (
                      <Link to={`/devices/${encodeURIComponent(s.target_id)}`} className="link mt-1 inline-block text-[11px]">
                        Open device →
                      </Link>
                    ) : s.target_type === 'class' ? (
                      <Link to={`/devices?class=${encodeURIComponent(s.target_id)}`} className="link mt-1 inline-block text-[11px]">
                        View class devices →
                      </Link>
                    ) : null}
                  </div>
                  <div className="flex shrink-0 flex-wrap items-center gap-2">
                    <Toggle checked={s.enabled} onChange={() => void toggleEnabled(s)} disabled={busy} label={`Toggle ${s.name}`} />
                    <Button size="sm" variant="secondary" icon={<Pencil className="h-3.5 w-3.5" />} onClick={() => startEdit(s)} disabled={busy}>
                      Edit
                    </Button>
                    <Button size="sm" variant="ghost" icon={<Trash2 className="h-3.5 w-3.5" />} onClick={() => void remove(s)} disabled={busy} aria-label={`Delete ${s.name}`}>
                      Delete
                    </Button>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </Card>

        <Card className="lg:col-span-2">
          <CardHeader title="Automatic playbooks" subtitle="Let HomeSnitch respond instantly when it spots a device scanning your local network." icon={<Bot className="h-4 w-4" />} />
          <div className="space-y-3 p-4">
            <InfoNote tone="warning">
              <strong>Lateral scans</strong> are detected when one device contacts many different internal addresses in a short time. If a class's playbook is on, the device is quarantined automatically and a critical alert is raised. Playbooks are off by default.
            </InfoNote>
            {POLICY_CLASSES.map((c) => {
              const info = PLAYBOOK_INFO[c]
              const on = Boolean(playbooks[c])
              return (
                <div key={c} className="rounded-xl border border-slate-800 bg-slate-950/40 p-3.5">
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <Badge tone={classTone(c)}>{c}</Badge>
                        <p className="text-sm font-medium text-slate-100">{info.title}</p>
                      </div>
                    </div>
                    <Toggle checked={on} onChange={(v) => void togglePlaybook(c, v)} disabled={pbBusy === c} label={`Auto-quarantine on lateral scan for class ${c}`} />
                  </div>
                  <p className="mt-2 text-xs leading-relaxed text-slate-400">{info.body}</p>
                  <p className="mt-1.5 inline-flex items-center gap-1 text-[11px] font-medium">
                    {on ? (
                      <span className="text-amber-300">
                        <ShieldAlert className="mr-1 inline h-3 w-3" aria-hidden />
                        Armed — suspicious scans from class {c} devices trigger automatic quarantine.
                      </span>
                    ) : (
                      <span className="text-slate-500">Off — scans are logged and alerted but never auto-quarantined.</span>
                    )}
                  </p>
                </div>
              )
            })}
          </div>
        </Card>
      </div>
    </div>
  )
}
