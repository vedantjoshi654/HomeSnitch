import type {
  Alert,
  AndroidSyncReport,
  APIToken,
  BlocklistSearch,
  ConfigBundle,
  Device,
  DeviceDetail,
  DeviceSummary,
  DNSLog,
  DomainOverride,
  ListStatus,
  Overview,
  PairingInfo,
  Receipt,
  Schedule,
  SessionInfo,
  Settings,
  TrafficPoint,
} from './types'

let csrfToken = ''
let unauthorizedHandler: (() => void) | null = null

export function setCsrfToken(token: string | undefined | null): void {
  csrfToken = token ?? ''
}

export function setUnauthorizedHandler(fn: (() => void) | null): void {
  unauthorizedHandler = fn
}

export class ApiError extends Error {
  status: number
  code: string
  retryAfter?: number

  constructor(message: string, status: number, code = '', retryAfter?: number) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.code = code
    this.retryAfter = retryAfter
  }
}

interface RequestOptions {
  method?: string
  body?: unknown
  rawBody?: BodyInit
  headers?: Record<string, string>
  signal?: AbortSignal
}

async function request<T>(path: string, opts: RequestOptions = {}): Promise<T> {
  const method = (opts.method ?? 'GET').toUpperCase()
  const headers: Record<string, string> = { Accept: 'application/json', ...(opts.headers ?? {}) }
  let body: BodyInit | undefined
  if (opts.rawBody !== undefined) {
    body = opts.rawBody
  } else if (opts.body !== undefined) {
    headers['Content-Type'] = 'application/json'
    body = JSON.stringify(opts.body)
  }
  if (method !== 'GET' && method !== 'HEAD' && csrfToken) {
    headers['X-CSRF-Token'] = csrfToken
  }
  let res: Response
  try {
    res = await fetch(path, { method, headers, body, credentials: 'same-origin', signal: opts.signal })
  } catch (err) {
    if ((err as Error)?.name === 'AbortError') throw err
    throw new ApiError('Cannot reach the HomeSnitch daemon. Check that it is running and try again.', 0, 'network_error')
  }
  const text = await res.text()
  let data: unknown = null
  if (text) {
    try {
      data = JSON.parse(text)
    } catch {
      data = text
    }
  }
  if (!res.ok) {
    const eb = (data ?? {}) as { error?: string; message?: string; retry_after?: number }
    const message =
      typeof eb.message === 'string' && eb.message
        ? eb.message
        : typeof data === 'string' && data && data.length < 200
          ? data
          : `Request failed (HTTP ${res.status})`
    const err = new ApiError(message, res.status, eb.error ?? '', eb.retry_after)
    const isAuthCall = path === '/api/login' || path === '/api/setup' || path === '/api/session'
    if (res.status === 401 && !isAuthCall) unauthorizedHandler?.()
    throw err
  }
  return data as T
}

export function errorMessage(err: unknown): string {
  if (err instanceof ApiError) return err.message
  if (err instanceof Error) return err.message
  return 'Something went wrong.'
}

// ---------- auth ----------

export const getSession = () => request<SessionInfo>('/api/session')

export const setupPassword = (password: string) =>
  request<SessionInfo>('/api/setup', { method: 'POST', body: { password } })

export const login = (password: string) =>
  request<SessionInfo>('/api/login', { method: 'POST', body: { password } })

export const logout = () => request<{ ok: boolean }>('/api/logout', { method: 'POST' })

// ---------- overview / devices ----------

export const getOverview = () => request<Overview>('/api/overview')

export const getDevices = (params: { class?: string; q?: string } = {}) => {
  const qs = new URLSearchParams()
  if (params.class) qs.set('class', params.class)
  if (params.q) qs.set('q', params.q)
  const suffix = qs.toString() ? `?${qs.toString()}` : ''
  return request<{ devices: DeviceSummary[]; generated_at: number }>(`/api/devices${suffix}`)
}

export const getDevice = (id: string) => request<DeviceDetail>(`/api/devices/${encodeURIComponent(id)}`)

export type PolicyPatch = Partial<{
  custom_name: string
  policy_class: string
  is_quarantined: boolean
  is_lan_only: boolean
  block_telemetry: boolean
  arp_intercept: boolean
  device_type: string
}>

export const patchDevice = (id: string, patch: PolicyPatch) =>
  request<{ device: Device }>(`/api/devices/${encodeURIComponent(id)}/policy`, { method: 'PATCH', body: patch })

export const setBypass = (id: string, minutes: number) =>
  request<{ device: DeviceSummary; bypass_until: number }>(`/api/devices/${encodeURIComponent(id)}/bypass`, {
    method: 'POST',
    body: { minutes },
  })

export const clearBypass = (id: string) =>
  request<{ device: DeviceSummary }>(`/api/devices/${encodeURIComponent(id)}/bypass`, { method: 'DELETE' })

export const mergeDevice = (id: string, secondaryId: string) =>
  request<{ ok: boolean; primary_id: string; merged_id: string }>(`/api/devices/${encodeURIComponent(id)}/merge`, {
    method: 'POST',
    body: { secondary_id: secondaryId },
  })

export const addOverride = (id: string, domain: string, action: 'allow' | 'block') =>
  request<{ overrides: DomainOverride[] }>(`/api/devices/${encodeURIComponent(id)}/overrides`, {
    method: 'POST',
    body: { domain, action },
  })

export const deleteOverride = (id: string, domain: string) =>
  request<{ overrides: DomainOverride[] }>(
    `/api/devices/${encodeURIComponent(id)}/overrides/${encodeURIComponent(domain)}`,
    { method: 'DELETE' },
  )

export const getDeviceTraffic = (id: string, hours: number) =>
  request<{ device_id: string; hours: number; points: TrafficPoint[] }>(
    `/api/devices/${encodeURIComponent(id)}/traffic?hours=${hours}`,
  )

// ---------- alerts / receipt ----------

export const getAlerts = (params: { severity?: string; unread?: boolean; device_id?: string; limit?: number; offset?: number } = {}) => {
  const qs = new URLSearchParams()
  if (params.severity) qs.set('severity', params.severity)
  if (params.unread) qs.set('unread', '1')
  if (params.device_id) qs.set('device_id', params.device_id)
  if (params.limit !== undefined) qs.set('limit', String(params.limit))
  if (params.offset !== undefined) qs.set('offset', String(params.offset))
  const suffix = qs.toString() ? `?${qs.toString()}` : ''
  return request<{ alerts: Alert[]; total: number; unread: number; limit: number; offset: number }>(`/api/alerts${suffix}`)
}

export const markAlertRead = (id: number) =>
  request<{ ok: boolean; id: number; unread: number }>(`/api/alerts/${id}/read`, { method: 'POST' })

export const markAllAlertsRead = () =>
  request<{ ok: boolean; updated: number; unread: number }>('/api/alerts/read-all', { method: 'POST' })

export const getReceipt = () => request<Receipt>('/api/receipt')

// ---------- schedules / playbooks ----------

export const listSchedules = () => request<{ schedules: Schedule[] }>('/api/schedules')

export type ScheduleInput = Omit<Schedule, 'id'>

export const createSchedule = (sc: ScheduleInput) =>
  request<{ schedule: Schedule }>('/api/schedules', { method: 'POST', body: sc })

export const updateSchedule = (id: string, sc: ScheduleInput) =>
  request<{ schedule: Schedule }>(`/api/schedules/${encodeURIComponent(id)}`, { method: 'PUT', body: sc })

export const deleteSchedule = (id: string) =>
  request<{ ok: boolean; id: string }>(`/api/schedules/${encodeURIComponent(id)}`, { method: 'DELETE' })

export const getPlaybooks = () => request<{ playbooks: Record<string, boolean> }>('/api/playbooks')

export const setPlaybook = (cls: string, enabled: boolean) =>
  request<{ playbooks: Record<string, boolean> }>(`/api/playbooks/${cls}`, { method: 'PUT', body: { enabled } })

// ---------- settings / lists ----------

export const getSettings = () => request<Settings>('/api/settings')

export const testTelegram = () =>
  request<{ ok: boolean; message: string }>('/api/settings/telegram/test', { method: 'POST' })

export const getLists = () => request<ListStatus>('/api/lists')

export const refreshLists = () =>
  request<{ started: boolean; message: string; lists: ListStatus }>('/api/lists/refresh', { method: 'POST' })

export const searchBlocklist = (q: string, limit = 50) =>
  request<BlocklistSearch>(`/api/blocklist?q=${encodeURIComponent(q)}&limit=${limit}`)

// ---------- tokens / pairing / bundles ----------

export const listTokens = () => request<{ tokens: APIToken[] }>('/api/tokens')

export const createToken = (name: string) =>
  request<{ token: APIToken; pairing: PairingInfo }>('/api/tokens', { method: 'POST', body: { name } })

export const revokeToken = (id: string) =>
  request<{ ok: boolean; id: string }>(`/api/tokens/${encodeURIComponent(id)}`, { method: 'DELETE' })

export const getAndroidSyncs = () => request<{ shields: AndroidSyncReport[] }>('/api/android/sync')

export const importBundle = (raw: string) =>
  request<{ ok: boolean; devices: number; overrides: number; schedules: number; playbooks?: Record<string, boolean>; sha256: string }>(
    '/api/bundle/import',
    { method: 'POST', rawBody: raw, headers: { 'Content-Type': 'application/json' } },
  )

export async function exportBundle(): Promise<{ blob: Blob; filename: string; sha256: string; bundle: ConfigBundle }> {
  const res = await fetch('/api/bundle/export', { credentials: 'same-origin', headers: { Accept: 'application/json' } })
  if (!res.ok) {
    let message = `Export failed (HTTP ${res.status})`
    try {
      const body = (await res.json()) as { message?: string }
      if (body.message) message = body.message
    } catch {
      /* keep default */
    }
    throw new ApiError(message, res.status, 'export_failed')
  }
  const raw = await res.text()
  const filenameMatch = /filename="?([^";]+)"?/.exec(res.headers.get('Content-Disposition') ?? '')
  return {
    blob: new Blob([raw], { type: 'application/json' }),
    filename: filenameMatch?.[1] ?? 'homesnitch-config.json',
    sha256: res.headers.get('X-Bundle-SHA256') ?? '',
    bundle: JSON.parse(raw) as ConfigBundle,
  }
}

// Re-exported for callers that only need the type.
export type { DNSLog }
