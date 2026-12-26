import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import { getSession, setCsrfToken, setUnauthorizedHandler } from './api'
import type { SessionInfo } from './types'

interface AuthValue {
  session: SessionInfo | null
  loading: boolean
  applySession: (s: SessionInfo) => void
  refresh: () => Promise<SessionInfo | null>
  signOutLocal: () => void
}

const AuthContext = createContext<AuthValue>({
  session: null,
  loading: true,
  applySession: () => {},
  refresh: async () => null,
  signOutLocal: () => {},
})

export function AuthProvider({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<SessionInfo | null>(null)
  const [loading, setLoading] = useState(true)

  const applySession = useCallback((s: SessionInfo) => {
    setCsrfToken(s.csrf_token)
    setSession(s)
  }, [])

  const signOutLocal = useCallback(() => {
    setCsrfToken('')
    setSession((cur) =>
      cur
        ? { ...cur, authenticated: false, method: undefined, name: undefined, csrf_token: undefined }
        : cur,
    )
  }, [])

  const refresh = useCallback(async () => {
    try {
      const s = await getSession()
      applySession(s)
      return s
    } catch {
      // The daemon may be restarting; keep the current session view and let the
      // user retry from the error state.
      return null
    } finally {
      setLoading(false)
    }
  }, [applySession])

  useEffect(() => {
    setUnauthorizedHandler(() => signOutLocal())
    void refresh()
    return () => setUnauthorizedHandler(null)
  }, [refresh, signOutLocal])

  const value = useMemo<AuthValue>(
    () => ({ session, loading, applySession, refresh, signOutLocal }),
    [session, loading, applySession, refresh, signOutLocal],
  )
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth(): AuthValue {
  return useContext(AuthContext)
}
