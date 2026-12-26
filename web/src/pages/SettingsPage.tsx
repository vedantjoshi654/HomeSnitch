import { useCallback, useEffect, useRef, useState, type ChangeEvent } from 'react'
import { Link } from 'react-router-dom'
import { toDataURL } from 'qrcode'
import {
  AlertTriangle,
  ArrowRight,
  Check,
  Copy,
  Database,
  Download,
  FileJson,
  KeyRound,
  MapPin,
  RefreshCw,
  Search,
  Send,
  Server,
  ShieldCheck,
  Smartphone,
  Trash2,
  Upload,
  X,
} from 'lucide-react'
import {
  ApiError,
  createToken,
  errorMessage,
  exportBundle,
  getLists,
  getSettings,
  importBundle,
  listTokens,
  refreshLists,
  revokeToken,
  searchBlocklist,
  testTelegram,
} from '../api'
import {
  Badge,
  Button,
  Card,
  CardHeader,
  EmptyState,
  ErrorNote,
  InfoNote,
  Modal,
  PageHeader,
  Spinner,
  cx,
  useToast,
} from '../components/ui'
import { categoryLabel, copyText, formatDateTime, formatNumber, formatUptime, timeAgo } from '../format'
import type { APIToken, BlocklistSearch, ListStatus, PairingInfo, Settings } from '../types'

interface NewToken {
  token: APIToken
  pairing: PairingInfo
}

interface ImportResult {
  devices: number
  overrides: number
  schedules: number
  sha256: string
}

export default function SettingsPage() {
  const { push } = useToast()
  const [settings, setSettings] = useState<Settings | null>(null)
  const [lists, setLists] = useState<ListStatus | null>(null)
  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const [err, setErr] = useState('')

  // Telegram
  const [tgBusy, setTgBusy] = useState(false)

  // Blocklist
  const [refreshBusy, setRefreshBusy] = useState(false)
  const [searchQ, setSearchQ] = useState('')
  const [searching, setSearching] = useState(false)
  const [searchRes, setSearchRes] = useState<BlocklistSearch | null>(null)
  const [searchErr, setSearchErr] = useState('')

  // Tokens / pairing
  const [tokens, setTokens] = useState<APIToken[]>([])
  const [tokenName, setTokenName] = useState('')
  const [tokenBusy, setTokenBusy] = useState(false)
  const [newToken, setNewToken] = useState<NewToken | null>(null)
  const [qr, setQr] = useState('')
  const [tokenErr, setTokenErr] = useState('')

  // Bundle
  const [exportBusy, setExportBusy] = useState(false)
  const [exportedSha, setExportedSha] = useState('')
  const [importText, setImportText] = useState('')
  const [importBusy, setImportBusy] = useState(false)
  const [importErr, setImportErr] = useState('')
  const [importResult, setImportResult] = useState<ImportResult | null>(null)
  const fileRef = useRef<HTMLInputElement>(null)

  const load = useCallback(async (quiet = false) => {
    if (!quiet) setRefreshing(true)
    try {
      const [s, l, t] = await Promise.all([
        getSettings(),
        getLists().catch(() => null),
        listTokens().catch(() => null),
      ])
      setSettings(s)
      if (l) setLists(l)
      else if (s.lists) setLists(s.lists)
      if (t) setTokens(t.tokens ?? [])
      setErr('')
      return s
    } catch (e) {
      setErr(errorMessage(e))
      return null
    } finally {
      setLoading(false)
      setRefreshing(false)
    }
  }, [])

  useEffect(() => {
    let alive = true
    let timer: number | undefined
    const tick = async () => {
      if (!alive) return
      await load(true)
      timer = window.setTimeout(tick, 15000)
    }
    void load().then(() => {
      timer = window.setTimeout(tick, 15000)
    })
    return () => {
      alive = false
      window.clearTimeout(timer)
    }
  }, [load])

  // Poll the blocklist status quickly while a refresh is running.
  const listRefreshing = Boolean(lists?.refreshing)
  useEffect(() => {
    if (!listRefreshing) return
    const t = window.setInterval(() => {
      getLists()
        .then((l) => setLists(l))
        .catch(() => {})
    }, 2500)
    return () => window.clearInterval(t)
  }, [listRefreshing])

  // Render the pairing QR when a token is freshly created.
  useEffect(() => {
    if (!newToken) {
      setQr('')
      return
    }
    let cancelled = false
    toDataURL(newToken.pairing.payload, {
      width: 360,
      margin: 2,
      errorCorrectionLevel: 'M',
      color: { dark: '#0f172a', light: '#ffffff' },
    })
      .then((url) => {
        if (!cancelled) setQr(url)
      })
      .catch(() => {
        if (!cancelled) setQr('')
      })
    return () => {
      cancelled = true
    }
  }, [newToken])

  const onTestTelegram = async () => {
    setTgBusy(true)
    try {
      const res = await testTelegram()
      push({ kind: 'success', title: 'Telegram test sent', message: res.message })
    } catch (e) {
      push({ kind: 'error', title: 'Telegram test failed', message: errorMessage(e) })
    } finally {
      setTgBusy(false)
    }
  }

  const onRefreshLists = async () => {
    setRefreshBusy(true)
    try {
      const res = await refreshLists()
      setLists(res.lists)
      if (res.started) {
        push({ kind: 'info', title: 'Refreshing blocklists', message: res.message })
      } else {
        push({ kind: 'info', title: 'Already refreshing', message: res.message })
      }
    } catch (e) {
      if (e instanceof ApiError && e.code === 'fetch_disabled') {
        push({ kind: 'info', title: 'Automatic fetching is off', message: e.message })
      } else {
        push({ kind: 'error', title: 'Could not start a refresh', message: errorMessage(e) })
      }
    } finally {
      setRefreshBusy(false)
    }
  }

  const onSearch = async () => {
    const q = searchQ.trim()
    if (q.length < 2) {
      setSearchErr('Type at least two characters to search the blocklist.')
      setSearchRes(null)
      return
    }
    setSearching(true)
    setSearchErr('')
    try {
      const res = await searchBlocklist(q, 50)
      setSearchRes(res)
    } catch (e) {
      setSearchErr(errorMessage(e))
    } finally {
      setSearching(false)
    }
  }

  const onCreateToken = async () => {
    setTokenErr('')
    const name = tokenName.trim()
    if (!name) {
      setTokenErr('Give the token a name so you remember where it is used.')
      return
    }
    setTokenBusy(true)
    try {
      const res = await createToken(name)
      setNewToken({ token: res.token, pairing: res.pairing })
      setTokenName('')
      const t = await listTokens().catch(() => null)
      if (t) setTokens(t.tokens ?? [])
    } catch (e) {
      setTokenErr(errorMessage(e))
    } finally {
      setTokenBusy(false)
    }
  }

  const onRevokeToken = async (tok: APIToken) => {
    if (!window.confirm(`Revoke the token “${tok.name}”? Any device using it will be signed out immediately.`)) return
    setTokenBusy(true)
    try {
      await revokeToken(tok.id)
      push({ kind: 'success', title: `Token “${tok.name}” revoked` })
      const t = await listTokens().catch(() => null)
      if (t) setTokens(t.tokens ?? [])
    } catch (e) {
      push({ kind: 'error', title: 'Could not revoke token', message: errorMessage(e) })
    } finally {
      setTokenBusy(false)
    }
  }

  const onExport = async () => {
    setExportBusy(true)
    try {
      const res = await exportBundle()
      const url = URL.createObjectURL(res.blob)
      const a = document.createElement('a')
      a.href = url
      a.download = res.filename
      document.body.appendChild(a)
      a.click()
      a.remove()
      window.setTimeout(() => URL.revokeObjectURL(url), 2000)
      setExportedSha(res.sha256)
      push({ kind: 'success', title: 'Configuration exported', message: `${res.filename} · ${res.bundle.devices?.length ?? 0} device(s), ${res.bundle.overrides?.length ?? 0} rule(s), ${res.bundle.schedules?.length ?? 0} schedule(s).` })
    } catch (e) {
      push({ kind: 'error', title: 'Export failed', message: errorMessage(e) })
    } finally {
      setExportBusy(false)
    }
  }

  const onPickFile = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    setImportErr('')
    if (file.size > 4 * 1024 * 1024) {
      setImportErr('That file is larger than 4 MB, which is the import limit.')
      return
    }
    file
      .text()
      .then((text) => {
        setImportText(text)
        setImportResult(null)
      })
      .catch(() => setImportErr('Could not read that file.'))
    e.target.value = ''
  }

  const onImport = async () => {
    setImportErr('')
    setImportResult(null)
    if (!importText.trim()) {
      setImportErr('Paste an exported bundle or choose a .json file first.')
      return
    }
    setImportBusy(true)
    try {
      const res = await importBundle(importText)
      setImportResult({ devices: res.devices, overrides: res.overrides, schedules: res.schedules, sha256: res.sha256 })
      push({ kind: 'success', title: 'Configuration imported', message: `${res.devices} device(s), ${res.overrides} domain rule(s), ${res.schedules} schedule(s) updated.` })
      setImportText('')
      await load(true)
    } catch (e) {
      setImportErr(errorMessage(e))
    } finally {
      setImportBusy(false)
    }
  }

  const copy = async (label: string, text: string) => {
    try {
      await copyText(text)
      push({ kind: 'success', title: `${label} copied` })
    } catch {
      push({ kind: 'error', title: 'Copy failed', message: 'Select the text and copy it manually.' })
    }
  }

  if (loading && !settings) return <Spinner label="Loading settings…" />

  const tg = settings?.telegram
  const geo = settings?.geoip
  const dnsStats = settings?.dns_stats

  return (
    <div>
      <PageHeader
        title="Settings"
        subtitle="System health, alerts, blocklists, companion pairing and backups — all stored on this HomeSnitch box."
        actions={
          <Button variant="secondary" size="sm" icon={<RefreshCw className={cx('h-3.5 w-3.5', refreshing && 'animate-spin')} />} onClick={() => void load()}>
            Refresh
          </Button>
        }
      />

      {err ? <ErrorNote className="mb-4">{err}</ErrorNote> : null}

      {!settings ? (
        <Card>
          <EmptyState icon={<Server className="h-8 w-8" />} title="Settings unavailable">
            {err || 'The daemon did not return its settings.'}
          </EmptyState>
        </Card>
      ) : (
        <div className="space-y-5">
          {/* ---------- System status ---------- */}
          <Card>
            <CardHeader
              title="System status"
              subtitle={`HomeSnitch ${settings.version} · up ${formatUptime(settings.uptime_seconds)}`}
              icon={<Server className="h-4 w-4" />}
              action={
                <Link to="/automation" className="inline-flex items-center gap-1 text-xs font-medium text-indigo-300 hover:text-indigo-200">
                  Schedules & playbooks <ArrowRight className="h-3.5 w-3.5" />
                </Link>
              }
            />
            <div className="grid gap-px bg-slate-800/70 sm:grid-cols-2 lg:grid-cols-3">
              <StatusCell label="Dashboard address" value={settings.http_addr || '—'} ok />
              <StatusCell
                label="DNS sinkhole"
                value={settings.dns_addr || 'not listening'}
                ok={settings.dns_listening}
                detail={settings.dns_error || (settings.dns_listening ? 'Answering DNS on the LAN' : 'DNS listener is not running')}
              />
              <StatusCell
                label="eBPF traffic inspector"
                value={settings.ebpf_active ? (settings.ebpf_attached ? 'Active & attached' : 'Loaded, not attached') : 'Not active'}
                ok={settings.ebpf_active && settings.ebpf_attached}
                detail={settings.ebpf_error || (settings.ebpf_active ? `Interface ${settings.interface}` : 'Running in DNS-only mode')}
              />
              <StatusCell label="Capture interface" value={settings.interface || '—'} ok={Boolean(settings.interface)} detail={settings.host_ip ? `Host IP ${settings.host_ip}` : undefined} />
              <StatusCell
                label="ARP interception"
                value={settings.arp_intercept_enabled ? 'Enabled (opt-in)' : 'Off (safe default)'}
                ok
                detail={settings.arp_intercept_enabled ? 'Eligible IoT devices can be redirected' : 'Start with --enable-arp-intercept to use it'}
              />
              <StatusCell
                label="GeoIP enrichment"
                value={geo ? `${geo.city_db ? 'City ✓' : 'City ✗'} · ${geo.asn_db ? 'ASN ✓' : 'ASN ✗'}` : 'Not configured'}
                ok={Boolean(geo?.city_db || geo?.asn_db)}
                detail={geo ? (geo.city_db || geo.asn_db ? 'Databases loaded from the data directory' : 'Drop GeoLite2-City.mmdb and GeoLite2-ASN.mmdb into the geoip folder') : 'No GeoIP status reported'}
              />
            </div>
            {geo?.warnings && geo.warnings.length > 0 ? (
              <div className="border-t border-slate-800/70 p-4">
                <InfoNote tone="warning">
                  <p className="mb-1 font-medium">GeoIP notices</p>
                  <ul className="list-inside list-disc space-y-0.5 text-xs">
                    {geo.warnings.map((w, i) => (
                      <li key={i}>{w}</li>
                    ))}
                  </ul>
                </InfoNote>
              </div>
            ) : null}
            {dnsStats ? (
              <div className="flex flex-wrap items-center gap-x-5 gap-y-1 border-t border-slate-800/70 px-5 py-3 text-[11px] text-slate-400">
                <span>DNS queries handled: <strong className="text-slate-200">{formatNumber(dnsStats.total_queries)}</strong></span>
                <span>Blocked: <strong className="text-rose-300">{formatNumber(dnsStats.blocked)}</strong></span>
                <span>Allowed: <strong className="text-emerald-300">{formatNumber(dnsStats.allowed)}</strong></span>
                <span>Cache: <strong className="text-slate-200">{dnsStats.cache_hits + dnsStats.cache_misses > 0 ? Math.round((dnsStats.cache_hits / (dnsStats.cache_hits + dnsStats.cache_misses)) * 100) : 0}% hit rate</strong> · {dnsStats.cache_size} entries</span>
                {dnsStats.dropped_logs > 0 ? <span>Dropped log rows: {dnsStats.dropped_logs}</span> : null}
              </div>
            ) : null}
          </Card>

          {/* ---------- Telegram ---------- */}
          <Card>
            <CardHeader title="Telegram alerts" subtitle="Push alerts to your phone through a Telegram bot you control." icon={<Send className="h-4 w-4" />} />
            <div className="space-y-3 p-4 sm:p-5">
              <div className="flex flex-wrap items-center gap-2">
                {tg?.configured ? (
                  <Badge tone="bg-emerald-500/15 text-emerald-300 ring-emerald-500/30">
                    <Check className="h-3 w-3" aria-hidden /> Bot token & chat ID configured
                  </Badge>
                ) : (
                  <Badge tone="bg-amber-500/15 text-amber-300 ring-amber-500/30">
                    <AlertTriangle className="h-3 w-3" aria-hidden /> Not configured
                  </Badge>
                )}
                {tg?.chat_id_set && tg?.configured ? <Badge>Chat ID set</Badge> : null}
              </div>
              <p className="text-xs leading-relaxed text-slate-400">
                {tg?.note ||
                  (tg?.configured
                    ? 'Alerts are mirrored to your Telegram chat when new issues are detected.'
                    : 'To enable Telegram alerts, start HomeSnitch with --telegram-token <bot token> --telegram-chat-id <chat id>, or set telegram_token and telegram_chat_id in the config file. Credentials live only on this box.')}
              </p>
              <div className="flex flex-wrap items-center gap-2">
                <Button size="sm" variant="secondary" loading={tgBusy} disabled={!tg?.configured} onClick={() => void onTestTelegram()} icon={<Send className="h-3.5 w-3.5" />}>
                  Send test message
                </Button>
                {!tg?.configured ? <span className="text-[11px] text-slate-500">Configure a bot to enable the test.</span> : null}
              </div>
            </div>
          </Card>

          {/* ---------- Blocklists ---------- */}
          <Card>
            <CardHeader
              title="Blocklists"
              subtitle="Tracker, ad, telemetry and malware domains used by the DNS sinkhole and telemetry blocking."
              icon={<ShieldCheck className="h-4 w-4" />}
              action={
                <Button
                  size="sm"
                  variant="secondary"
                  loading={refreshBusy || listRefreshing}
                  disabled={refreshBusy}
                  onClick={() => void onRefreshLists()}
                  icon={<RefreshCw className="h-3.5 w-3.5" />}
                >
                  {listRefreshing ? 'Refreshing…' : 'Refresh lists'}
                </Button>
              }
            />
            <div className="space-y-4 p-4 sm:p-5">
              {lists ? (
                <>
                  <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                    <MiniBox label="Rules loaded" value={formatNumber(lists.rules)} />
                    <MiniBox label="Built-in telemetry" value={formatNumber(lists.builtin_rules)} />
                    <MiniBox label="Last successful refresh" value={lists.last_refresh ? timeAgo(lists.last_refresh) : 'never'} />
                    <MiniBox label="Remote fetching" value={lists.fetch_enabled ? 'Allowed' : 'Off'} />
                  </div>
                  {!lists.fetch_enabled ? (
                    <InfoNote>
                      Remote blocklist fetching is turned off on this daemon (start without <code>--no-list-fetch</code> to let HomeSnitch download fresh tracker lists).{lists.rules > 0 ? ' The built-in telemetry seeds and the last cached lists are still blocking.' : ''}
                    </InfoNote>
                  ) : null}
                  {lists.refreshing ? (
                    <InfoNote tone="info">A refresh is running in the background. This can take a minute or two depending on the list providers.</InfoNote>
                  ) : null}
                  {lists.errors && lists.errors.length > 0 ? (
                    <InfoNote tone="warning">
                      <p className="mb-1 font-medium">Last refresh reported problems</p>
                      <ul className="list-inside list-disc space-y-0.5 text-xs">
                        {lists.errors.slice(0, 6).map((e, i) => (
                          <li key={i} className="break-all">
                            {e}
                          </li>
                        ))}
                      </ul>
                    </InfoNote>
                  ) : null}

                  {lists.categories && Object.keys(lists.categories).length > 0 ? (
                    <div className="flex flex-wrap gap-1.5">
                      {Object.entries(lists.categories)
                        .sort((a, b) => b[1] - a[1])
                        .map(([cat, n]) => (
                          <Badge key={cat}>
                            {categoryLabel(cat)}: {formatNumber(n)}
                          </Badge>
                        ))}
                    </div>
                  ) : null}

                  {lists.sources && lists.sources.length > 0 ? (
                    <div className="overflow-x-auto rounded-xl border border-slate-800">
                      <table className="table-base">
                        <thead>
                          <tr>
                            <th>List source</th>
                            <th>Category</th>
                            <th className="text-right">Rules</th>
                            <th>Status</th>
                            <th>Last success</th>
                          </tr>
                        </thead>
                        <tbody>
                          {lists.sources.map((src) => (
                            <tr key={src.name}>
                              <td className="text-xs font-medium text-slate-200">{src.name}</td>
                              <td className="text-xs">{categoryLabel(src.category)}</td>
                              <td className="text-right text-xs tabular-nums">{formatNumber(src.rules)}</td>
                              <td>
                                {src.error ? (
                                  <span className="inline-block max-w-[16rem] truncate text-xs text-amber-300" title={src.error}>
                                    {src.cached ? 'Using cached copy' : 'Failed'}: {src.error}
                                  </span>
                                ) : src.cached ? (
                                  <Badge tone="bg-emerald-500/15 text-emerald-300 ring-emerald-500/30">Cached</Badge>
                                ) : (
                                  <Badge>Bundled</Badge>
                                )}
                              </td>
                              <td className="whitespace-nowrap text-xs text-slate-400">{src.last_success ? timeAgo(src.last_success) : 'never'}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ) : null}
                </>
              ) : (
                <p className="text-sm text-slate-400">Blocklist status is not available from the daemon.</p>
              )}

              <div className="rounded-xl border border-slate-800 bg-slate-950/40 p-3.5">
                <p className="mb-2 text-xs font-medium text-slate-300">Search what is blocked</p>
                <div className="flex gap-2">
                  <div className="relative flex-1">
                    <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" aria-hidden />
                    <input
                      className="input pl-9 font-mono text-xs"
                      placeholder="e.g. analytics, doubleclick, telemetry…"
                      value={searchQ}
                      onChange={(e) => setSearchQ(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') void onSearch()
                      }}
                      aria-label="Search blocklist"
                    />
                  </div>
                  <Button size="sm" variant="secondary" loading={searching} onClick={() => void onSearch()}>
                    Search
                  </Button>
                </div>
                {searchErr ? <p className="mt-2 text-xs text-amber-300">{searchErr}</p> : null}
                {searchRes ? (
                  <div className="mt-3">
                    <p className="mb-2 text-[11px] text-slate-500">
                      {searchRes.results.length === 0
                        ? `No matching rules for “${searchRes.query}” in ${formatNumber(searchRes.total)} loaded rules.`
                        : `Showing ${searchRes.results.length} of ${formatNumber(searchRes.total)} loaded rules matching “${searchRes.query}”.`}
                    </p>
                    {searchRes.results.length > 0 ? (
                      <ul className="max-h-64 divide-y divide-slate-800 overflow-y-auto rounded-lg border border-slate-800">
                        {searchRes.results.map((r) => (
                          <li key={`${r.domain}-${r.category}`} className="flex items-center justify-between gap-3 px-3 py-2">
                            <span className="break-all font-mono text-xs text-slate-200">{r.domain}</span>
                            <Badge>{categoryLabel(r.category)}</Badge>
                          </li>
                        ))}
                      </ul>
                    ) : null}
                  </div>
                ) : null}
                <p className="mt-2 text-[11px] text-slate-500">
                  Need to allow or block a specific site for one device? Do it from that device's page under “Your domain rules”.
                </p>
              </div>
            </div>
          </Card>

          {/* ---------- Companion app pairing ---------- */}
          <Card>
            <CardHeader
              title="Companion app & API tokens"
              subtitle="Pair the optional Android app with a QR code, or create bearer tokens for scripts."
              icon={<Smartphone className="h-4 w-4" />}
            />
            <div className="space-y-4 p-4 sm:p-5">
              <div className="flex flex-col gap-2 sm:flex-row">
                <input
                  className="input flex-1"
                  placeholder="Token name, e.g. Sam's phone"
                  value={tokenName}
                  maxLength={64}
                  onChange={(e) => setTokenName(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') void onCreateToken()
                  }}
                  aria-label="New token name"
                />
                <Button loading={tokenBusy} onClick={() => void onCreateToken()} icon={<KeyRound className="h-4 w-4" />}>
                  Create token & pairing QR
                </Button>
              </div>
              {tokenErr ? <ErrorNote>{tokenErr}</ErrorNote> : null}
              <p className="text-[11px] leading-relaxed text-slate-500">
                Tokens grant access to the REST API. Pairing QR codes also carry the dashboard URL so the Android app can connect over your home network or Tailscale. Treat them like passwords — the plaintext token is shown only once.
              </p>

              {tokens.length === 0 ? (
                <p className="rounded-xl border border-dashed border-slate-800 px-3 py-4 text-center text-xs text-slate-500">
                  No API tokens yet. Create one when you are ready to pair the Android app.
                </p>
              ) : (
                <div className="overflow-x-auto rounded-xl border border-slate-800">
                  <table className="table-base">
                    <thead>
                      <tr>
                        <th>Name</th>
                        <th>Created</th>
                        <th>Last used</th>
                        <th>Status</th>
                        <th />
                      </tr>
                    </thead>
                    <tbody>
                      {tokens.map((t) => {
                        const revoked = Boolean(t.revoked_at)
                        return (
                          <tr key={t.id}>
                            <td className="text-xs font-medium text-slate-100">{t.name}</td>
                            <td className="whitespace-nowrap text-xs text-slate-400">{formatDateTime(t.created_at)}</td>
                            <td className="whitespace-nowrap text-xs text-slate-400">{t.last_used_at ? timeAgo(t.last_used_at) : 'never'}</td>
                            <td>
                              {revoked ? (
                                <Badge tone="bg-rose-500/15 text-rose-300 ring-rose-500/30">Revoked</Badge>
                              ) : (
                                <Badge tone="bg-emerald-500/15 text-emerald-300 ring-emerald-500/30">Active</Badge>
                              )}
                            </td>
                            <td className="text-right">
                              {!revoked ? (
                                <Button size="sm" variant="ghost" loading={tokenBusy} onClick={() => void onRevokeToken(t)} icon={<Trash2 className="h-3.5 w-3.5" />}>
                                  Revoke
                                </Button>
                              ) : null}
                            </td>
                          </tr>
                        )
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </Card>

          {/* ---------- Backup / bundle ---------- */}
          <Card>
            <CardHeader
              title="Backup & restore"
              subtitle="Export your device names, policy classes, rules, schedules and playbooks as a signed bundle."
              icon={<Database className="h-4 w-4" />}
            />
            <div className="grid gap-5 p-4 sm:p-5 lg:grid-cols-2">
              <div className="space-y-3">
                <h3 className="text-sm font-semibold text-slate-100">Export configuration</h3>
                <p className="text-xs leading-relaxed text-slate-400">
                  The downloaded JSON contains your device customisations, per-device domain rules, schedules and playbook switches. It includes a SHA-256 signature so an edited or corrupted file is rejected on import. Traffic history, DNS logs and tokens are never exported.
                </p>
                <Button loading={exportBusy} onClick={() => void onExport()} icon={<Download className="h-4 w-4" />}>
                  Export bundle (.json)
                </Button>
                {exportedSha ? (
                  <p className="break-all rounded-lg bg-slate-950/60 px-3 py-2 font-mono text-[11px] text-slate-400">
                    Last export SHA-256: <span className="text-slate-200">{exportedSha}</span>
                  </p>
                ) : null}
              </div>

              <div className="space-y-3">
                <h3 className="text-sm font-semibold text-slate-100">Import configuration</h3>
                <p className="text-xs leading-relaxed text-slate-400">
                  Importing patches devices that already exist on this box (matched by MAC address). It does not create new devices — if the file has a device this box has not discovered yet, that entry is skipped.
                </p>
                <div className="flex flex-wrap gap-2">
                  <input ref={fileRef} type="file" accept=".json,application/json" className="hidden" onChange={onPickFile} />
                  <Button size="sm" variant="secondary" onClick={() => fileRef.current?.click()} icon={<FileJson className="h-3.5 w-3.5" />}>
                    Choose bundle file…
                  </Button>
                  {importText ? (
                    <Button size="sm" variant="ghost" onClick={() => setImportText('')} icon={<X className="h-3.5 w-3.5" />}>
                      Clear
                    </Button>
                  ) : null}
                </div>
                <textarea
                  className="input h-28 resize-y font-mono text-[11px]"
                  placeholder="…or paste the exported bundle JSON here"
                  value={importText}
                  onChange={(e) => setImportText(e.target.value)}
                  aria-label="Bundle JSON"
                />
                {importErr ? <ErrorNote>{importErr}</ErrorNote> : null}
                {importResult ? (
                  <InfoNote tone="success">
                    Imported and verified (SHA-256 <span className="break-all font-mono">{importResult.sha256.slice(0, 16)}…</span>):{' '}
                    {importResult.devices} device(s), {importResult.overrides} domain rule(s), {importResult.schedules} schedule(s) updated.
                  </InfoNote>
                ) : null}
                <Button loading={importBusy} disabled={!importText.trim()} onClick={() => void onImport()} icon={<Upload className="h-4 w-4" />}>
                  Verify & import
                </Button>
              </div>
            </div>
          </Card>
        </div>
      )}

      {/* ---------- Pairing modal ---------- */}
      <Modal
        open={Boolean(newToken)}
        title="Pair the Android app"
        onClose={() => setNewToken(null)}
        footer={
          <Button variant="secondary" onClick={() => setNewToken(null)}>
            Done — I have saved the token
          </Button>
        }
      >
        {newToken ? (
          <div className="space-y-4">
            <InfoNote tone="warning">
              <strong>Save this token now.</strong> It is shown only once. Anyone with it can control HomeSnitch through the API until you revoke it.
            </InfoNote>
            <div className="flex flex-col items-center gap-3">
              <div className="rounded-2xl bg-white p-3 shadow-inner">
                {qr ? (
                  <img src={qr} alt="Pairing QR code" className="h-56 w-56" />
                ) : (
                  <div className="flex h-56 w-56 items-center justify-center text-xs text-slate-500">Generating QR…</div>
                )}
              </div>
              <p className="text-center text-xs text-slate-400">
                Open the HomeSnitch Android app and scan this code to connect as <span className="font-medium text-slate-200">{newToken.token.name}</span>.
              </p>
            </div>
            <div className="space-y-2">
              <CopyRow label="Daemon URL" value={newToken.pairing.url} onCopy={() => void copy('URL', newToken.pairing.url)} mono />
              {newToken.pairing.lan_url && newToken.pairing.lan_url !== newToken.pairing.url ? (
                <CopyRow label="LAN URL" value={newToken.pairing.lan_url} onCopy={() => void copy('LAN URL', newToken.pairing.lan_url ?? '')} mono />
              ) : null}
              {newToken.pairing.tailscale_url ? (
                <CopyRow label="Tailscale URL" value={newToken.pairing.tailscale_url} onCopy={() => void copy('Tailscale URL', newToken.pairing.tailscale_url ?? '')} mono />
              ) : null}
              <CopyRow label="API token" value={newToken.token.token ?? newToken.pairing.token} onCopy={() => void copy('Token', newToken.token.token ?? newToken.pairing.token)} mono secret />
              <CopyRow label="Pairing payload" value={newToken.pairing.payload} onCopy={() => void copy('Payload', newToken.pairing.payload)} mono />
            </div>
            {qr ? (
              <a
                href={qr}
                download={`homesnitch-pairing-${newToken.token.name.replace(/[^a-z0-9]+/gi, '-').toLowerCase()}.png`}
                className="inline-flex items-center gap-1.5 text-xs font-medium text-indigo-300 hover:text-indigo-200"
              >
                <Download className="h-3.5 w-3.5" aria-hidden /> Download QR image
              </a>
            ) : null}
          </div>
        ) : null}
      </Modal>
    </div>
  )
}

function StatusCell({ label, value, ok, detail }: { label: string; value: string; ok?: boolean; detail?: string }) {
  return (
    <div className="bg-slate-900/80 px-4 py-3.5 sm:px-5">
      <div className="flex items-center justify-between gap-2">
        <p className="text-[11px] font-medium uppercase tracking-wide text-slate-500">{label}</p>
        <span className={cx('h-2 w-2 shrink-0 rounded-full', ok ? 'bg-emerald-400' : 'bg-slate-600')} aria-hidden />
      </div>
      <p className="mt-1 break-all text-sm font-medium text-slate-100">{value}</p>
      {detail ? <p className="mt-0.5 break-words text-[11px] text-slate-400">{detail}</p> : null}
    </div>
  )
}

function MiniBox({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-950/40 px-3 py-2.5">
      <p className="text-[10px] font-medium uppercase tracking-wide text-slate-500">{label}</p>
      <p className="mt-0.5 truncate text-sm font-semibold text-slate-100" title={value}>
        {value}
      </p>
    </div>
  )
}

function CopyRow({
  label,
  value,
  onCopy,
  mono,
  secret,
}: {
  label: string
  value: string
  onCopy: () => void
  mono?: boolean
  secret?: boolean
}) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-950/50 px-3 py-2">
      <div className="mb-1 flex items-center justify-between">
        <span className="text-[10px] font-medium uppercase tracking-wide text-slate-500">{label}</span>
        <button type="button" onClick={onCopy} className="inline-flex items-center gap-1 text-[11px] font-medium text-indigo-300 hover:text-indigo-200">
          <Copy className="h-3 w-3" aria-hidden /> Copy
        </button>
      </div>
      <p className={cx('break-all text-xs text-slate-200', mono && 'font-mono', secret && 'select-all blur-[3px] transition hover:blur-none')}>{value}</p>
    </div>
  )
}
