import { useEffect, useState, type ReactNode } from 'react'
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom'
import {
  Activity,
  Bell,
  ChevronRight,
  Clock,
  LayoutDashboard,
  LogOut,
  MonitorSmartphone,
  ReceiptText,
  Settings as SettingsIcon,
  ShieldCheck,
  Wifi,
  WifiOff,
} from 'lucide-react'
import { errorMessage, getOverview, logout } from '../api'
import { useAuth } from '../auth'
import { useLive, useLiveEvent } from '../live'
import { alertTypeLabel } from '../format'
import { cx, useToast } from './ui'
import type { Alert, Overview, WSEvent } from '../types'

interface NavItem {
  to: string
  label: string
  icon: typeof LayoutDashboard
  end?: boolean
  badge?: number
}

function LiveBadge() {
  const { status } = useLive()
  const map = {
    connected: { label: 'Live', cls: 'text-emerald-300 bg-emerald-500/10 ring-emerald-500/30', Icon: Wifi },
    connecting: { label: 'Connecting', cls: 'text-amber-300 bg-amber-500/10 ring-amber-500/30', Icon: Activity },
    offline: { label: 'Offline', cls: 'text-slate-400 bg-slate-500/10 ring-slate-500/30', Icon: WifiOff },
  }[status]
  return (
    <span className={cx('inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-[11px] font-medium ring-1 ring-inset', map.cls)}>
      <map.Icon className={cx('h-3 w-3', status === 'connecting' && 'animate-pulse')} aria-hidden />
      {map.label}
    </span>
  )
}

export default function Layout() {
  const { session, signOutLocal } = useAuth()
  const { push } = useToast()
  const navigate = useNavigate()
  const location = useLocation()
  const [unread, setUnread] = useState(0)
  const [signingOut, setSigningOut] = useState(false)

  // Keep the unread alert badge current from the periodic overview feed.
  useEffect(() => {
    let alive = true
    getOverview()
      .then((ov) => {
        if (alive) setUnread(ov.unread_alerts)
      })
      .catch(() => {})
    return () => {
      alive = false
    }
  }, [])

  useLiveEvent('overview', (ev: WSEvent) => {
    const ov = ev.payload as Overview | undefined
    if (ov && typeof ov.unread_alerts === 'number') setUnread(ov.unread_alerts)
  })

  // New alerts appear as toasts everywhere in the dashboard.
  useLiveEvent('alert', (ev: WSEvent) => {
    const a = ev.payload as Alert
    if (!a || !a.title) return
    setUnread((n) => n + 1)
    push({
      kind: 'alert',
      title: `${alertTypeLabel(a.alert_type)}: ${a.title}`,
      message: a.plain_message,
    })
  })

  useEffect(() => {
    window.scrollTo({ top: 0 })
  }, [location.pathname])

  const onSignOut = async () => {
    setSigningOut(true)
    try {
      await logout()
    } catch (err) {
      // Even if the session already expired, clear local state.
      if (!/unauthorized|not authenticated/i.test(errorMessage(err))) {
        push({ kind: 'error', title: 'Sign out failed', message: errorMessage(err) })
        setSigningOut(false)
        return
      }
    }
    signOutLocal()
    navigate('/')
  }

  const badge = unread > 99 ? '99+' : unread > 0 ? String(unread) : undefined

  const mainNav: NavItem[] = [
    { to: '/', label: 'Overview', icon: LayoutDashboard, end: true },
    { to: '/devices', label: 'Devices', icon: MonitorSmartphone },
    { to: '/alerts', label: 'Alerts', icon: Bell, badge: unread },
    { to: '/receipt', label: 'Receipt', icon: ReceiptText },
    { to: '/automation', label: 'Automation', icon: Clock },
    { to: '/settings', label: 'Settings', icon: SettingsIcon },
  ]

  const mobileNav: NavItem[] = [
    { to: '/', label: 'Home', icon: LayoutDashboard, end: true },
    { to: '/devices', label: 'Devices', icon: MonitorSmartphone },
    { to: '/alerts', label: 'Alerts', icon: Bell, badge: unread },
    { to: '/receipt', label: 'Receipt', icon: ReceiptText },
    { to: '/settings', label: 'Settings', icon: SettingsIcon },
  ]

  return (
    <div className="min-h-screen md:flex">
      {/* Desktop sidebar */}
      <aside className="no-print fixed inset-y-0 left-0 z-30 hidden w-60 flex-col border-r border-slate-800/80 bg-slate-950/80 backdrop-blur md:flex">
        <div className="flex items-center gap-3 px-5 py-5">
          <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-indigo-500 to-sky-500">
            <ShieldCheck className="h-5 w-5 text-white" aria-hidden />
          </div>
          <div className="min-w-0">
            <p className="text-sm font-bold tracking-tight text-white">HomeSnitch</p>
            <p className="truncate text-[11px] text-slate-500">Home network transparency</p>
          </div>
        </div>
        <nav className="flex-1 space-y-1 px-3 py-2" aria-label="Main">
          {mainNav.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.end}
              className={({ isActive }) =>
                cx(
                  'group flex items-center gap-3 rounded-xl px-3 py-2 text-sm font-medium transition-colors',
                  isActive ? 'bg-indigo-500/15 text-white ring-1 ring-inset ring-indigo-500/30' : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-100',
                )
              }
            >
              <item.icon className="h-4 w-4 shrink-0" aria-hidden />
              <span className="flex-1">{item.label}</span>
              {item.badge ? <BadgeCount count={item.badge} /> : null}
            </NavLink>
          ))}
        </nav>
        <div className="border-t border-slate-800/80 p-3">
          <div className="mb-2 flex items-center justify-between px-2">
            <span className="text-[11px] text-slate-500">Signed in as admin</span>
            <LiveBadge />
          </div>
          <button
            type="button"
            onClick={onSignOut}
            disabled={signingOut}
            className="flex w-full items-center gap-2 rounded-xl px-3 py-2 text-sm text-slate-400 transition-colors hover:bg-slate-800/60 hover:text-white disabled:opacity-50"
          >
            <LogOut className="h-4 w-4" aria-hidden />
            Sign out
          </button>
        </div>
      </aside>

      {/* Main column */}
      <div className="flex min-w-0 flex-1 flex-col md:pl-60">
        {/* Mobile top bar */}
        <header className="no-print sticky top-0 z-20 flex items-center justify-between border-b border-slate-800/80 bg-slate-950/85 px-4 py-3 backdrop-blur md:hidden">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-gradient-to-br from-indigo-500 to-sky-500">
              <ShieldCheck className="h-4 w-4 text-white" aria-hidden />
            </div>
            <span className="text-sm font-bold tracking-tight text-white">HomeSnitch</span>
          </div>
          <div className="flex items-center gap-2">
            <LiveBadge />
            <button
              type="button"
              onClick={onSignOut}
              disabled={signingOut}
              className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white disabled:opacity-50"
              aria-label="Sign out"
            >
              <LogOut className="h-4 w-4" />
            </button>
          </div>
        </header>

        <main className="mx-auto w-full max-w-6xl flex-1 px-4 pb-28 pt-5 sm:px-6 md:pb-10 md:pt-8">
          <Outlet />
        </main>
      </div>

      {/* Mobile bottom nav */}
      <nav
        className="no-print fixed inset-x-0 bottom-0 z-30 grid grid-cols-5 border-t border-slate-800 bg-slate-950/95 pb-[env(safe-area-inset-bottom)] backdrop-blur md:hidden"
        aria-label="Main"
      >
        {mobileNav.map((item) => (
          <NavLink
            key={item.to}
            to={item.to}
            end={item.end}
            className={({ isActive }) =>
              cx(
                'relative flex flex-col items-center gap-1 px-1 py-2.5 text-[10px] font-medium transition-colors',
                isActive ? 'text-indigo-300' : 'text-slate-500 hover:text-slate-300',
              )
            }
          >
            <span className="relative">
              <item.icon className="h-5 w-5" aria-hidden />
              {item.badge ? (
                <span className="absolute -right-2 -top-1.5 flex h-4 min-w-[1rem] items-center justify-center rounded-full bg-rose-500 px-1 text-[9px] font-bold leading-none text-white">
                  {item.badge}
                </span>
              ) : null}
            </span>
            {item.label}
          </NavLink>
        ))}
      </nav>
    </div>
  )
}

function BadgeCount({ count }: { count: number }) {
  const value = count > 99 ? '99+' : String(count)
  return (
    <span className="flex h-5 min-w-[1.25rem] items-center justify-center rounded-full bg-rose-500/90 px-1.5 text-[10px] font-bold text-white">
      {value}
    </span>
  )
}

// Breadcrumb back link used by sub-pages.
export function BackLink({ to, children }: { to: string; children: ReactNode }) {
  return (
    <NavLink to={to} className="mb-4 inline-flex items-center gap-1 text-xs font-medium text-slate-400 hover:text-slate-200">
      <ChevronRight className="h-3.5 w-3.5 rotate-180" aria-hidden />
      {children}
    </NavLink>
  )
}
