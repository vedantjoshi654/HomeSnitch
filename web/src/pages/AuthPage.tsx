import { useState, type FormEvent } from 'react'
import { Eye, EyeOff, KeyRound, Lock, ShieldCheck } from 'lucide-react'
import { errorMessage, login, setupPassword } from '../api'
import { useAuth } from '../auth'
import { Button, ErrorNote } from '../components/ui'

// AuthPage is the first-run setup screen and the normal login screen. It is
// shown whenever the daemon reports that no password is set or the visitor is
// not authenticated.
export default function AuthPage() {
  const { session, applySession } = useAuth()
  const setup = Boolean(session?.setup_required)
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [show, setShow] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault()
    setError('')
    if (setup) {
      if (password.length < 8) {
        setError('Choose a password with at least 8 characters.')
        return
      }
      if (password.length > 72) {
        setError('The password must be 72 characters or fewer.')
        return
      }
      if (password !== confirm) {
        setError('The two passwords do not match.')
        return
      }
    }
    if (!password) {
      setError('Enter your password.')
      return
    }
    setBusy(true)
    try {
      const next = setup ? await setupPassword(password) : await login(password)
      applySession(next)
    } catch (err) {
      setError(errorMessage(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center px-4 py-10">
      <div className="w-full max-w-md">
        <div className="mb-7 flex flex-col items-center text-center">
          <div className="mb-4 flex h-14 w-14 items-center justify-center rounded-2xl bg-gradient-to-br from-indigo-500 to-sky-500 shadow-lg shadow-indigo-950/60">
            <ShieldCheck className="h-7 w-7 text-white" aria-hidden />
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-white">HomeSnitch</h1>
          <p className="mt-1 text-sm text-slate-400">See what every device on your network is doing.</p>
        </div>

        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-6 shadow-xl">
          <div className="mb-5 flex items-start gap-3">
            <div className="mt-0.5 rounded-lg bg-indigo-500/15 p-1.5 text-indigo-300">
              {setup ? <KeyRound className="h-4 w-4" aria-hidden /> : <Lock className="h-4 w-4" aria-hidden />}
            </div>
            <div>
              <h2 className="text-base font-semibold text-white">
                {setup ? 'Create your admin password' : 'Sign in'}
              </h2>
              <p className="mt-0.5 text-xs leading-relaxed text-slate-400">
                {setup
                  ? 'This password protects the dashboard, settings and companion pairing. It stays on this HomeSnitch box.'
                  : 'Enter the admin password for this HomeSnitch box.'}
              </p>
            </div>
          </div>

          <form onSubmit={onSubmit} className="space-y-4" noValidate>
            <div>
              <label htmlFor="hs-password" className="label">
                {setup ? 'New password' : 'Password'}
              </label>
              <div className="relative">
                <input
                  id="hs-password"
                  className="input pr-10"
                  type={show ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  autoComplete={setup ? 'new-password' : 'current-password'}
                  autoFocus
                  placeholder={setup ? 'At least 8 characters' : ''}
                  disabled={busy}
                />
                <button
                  type="button"
                  onClick={() => setShow((v) => !v)}
                  className="absolute inset-y-0 right-0 flex items-center px-3 text-slate-400 hover:text-slate-200"
                  aria-label={show ? 'Hide password' : 'Show password'}
                >
                  {show ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>
            {setup ? (
              <div>
                <label htmlFor="hs-confirm" className="label">
                  Confirm password
                </label>
                <input
                  id="hs-confirm"
                  className="input"
                  type={show ? 'text' : 'password'}
                  value={confirm}
                  onChange={(e) => setConfirm(e.target.value)}
                  autoComplete="new-password"
                  disabled={busy}
                />
              </div>
            ) : null}

            {error ? <ErrorNote>{error}</ErrorNote> : null}

            <Button type="submit" size="lg" loading={busy} className="w-full">
              {setup ? 'Set password & open dashboard' : 'Sign in'}
            </Button>
          </form>

          {setup ? (
            <p className="mt-4 text-[11px] leading-relaxed text-slate-500">
              HomeSnitch only listens on your home network. Still, pick a password you do not reuse
              elsewhere — anyone who can reach this box could change your device rules.
            </p>
          ) : null}
        </div>

        <p className="mt-6 text-center text-[11px] text-slate-600">
          HomeSnitch{serverVersion(session?.version)} — your data stays on this device.
        </p>
      </div>
    </div>
  )
}

function serverVersion(v: string | undefined): string {
  return v && v !== 'dev' ? ` ${v}` : ''
}
