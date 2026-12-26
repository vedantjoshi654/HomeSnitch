import { Navigate, Route, Routes } from 'react-router-dom'
import { Loader2, ShieldAlert } from 'lucide-react'
import { AuthProvider, useAuth } from './auth'
import { LiveProvider } from './live'
import Layout from './components/Layout'
import { Button, ToastProvider } from './components/ui'
import AuthPage from './pages/AuthPage'
import OverviewPage from './pages/OverviewPage'
import DevicesPage from './pages/DevicesPage'
import DeviceDetailPage from './pages/DeviceDetailPage'
import AlertsPage from './pages/AlertsPage'
import ReceiptPage from './pages/ReceiptPage'
import AutomationPage from './pages/AutomationPage'
import SettingsPage from './pages/SettingsPage'

function Dashboard() {
  return (
    <LiveProvider>
      <Routes>
        <Route element={<Layout />}>
          <Route index element={<OverviewPage />} />
          <Route path="devices" element={<DevicesPage />} />
          <Route path="devices/:id" element={<DeviceDetailPage />} />
          <Route path="alerts" element={<AlertsPage />} />
          <Route path="receipt" element={<ReceiptPage />} />
          <Route path="automation" element={<AutomationPage />} />
          <Route path="settings" element={<SettingsPage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </LiveProvider>
  )
}

function Gate() {
  const { session, loading, refresh } = useAuth()
  if (loading) {
    return (
      <div className="flex min-h-screen flex-col items-center justify-center gap-3 text-slate-400">
        <Loader2 className="h-6 w-6 animate-spin text-indigo-400" aria-hidden />
        <p className="text-sm">Contacting the HomeSnitch daemon…</p>
      </div>
    )
  }
  if (!session) {
    return (
      <div className="flex min-h-screen items-center justify-center px-4">
        <div className="max-w-sm rounded-2xl border border-rose-500/30 bg-rose-500/10 p-6 text-center">
          <ShieldAlert className="mx-auto mb-3 h-8 w-8 text-rose-300" aria-hidden />
          <h1 className="text-base font-semibold text-white">Cannot reach HomeSnitch</h1>
          <p className="mt-1 text-sm text-rose-100/80">
            The dashboard could not talk to the daemon. Check that HomeSnitch is running, then try again.
          </p>
          <Button className="mt-4" onClick={() => void refresh()}>
            Try again
          </Button>
        </div>
      </div>
    )
  }
  if (session.setup_required || !session.authenticated) {
    return <AuthPage />
  }
  return <Dashboard />
}

export default function App() {
  return (
    <ToastProvider>
      <AuthProvider>
        <Gate />
      </AuthProvider>
    </ToastProvider>
  )
}
