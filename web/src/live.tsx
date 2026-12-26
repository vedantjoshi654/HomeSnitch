import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import type { WSEvent } from './types'

export type LiveStatus = 'connecting' | 'connected' | 'offline'

type Listener = (ev: WSEvent) => void

interface LiveValue {
  status: LiveStatus
  subscribe: (fn: Listener) => () => void
}

const LiveContext = createContext<LiveValue>({ status: 'offline', subscribe: () => () => {} })

// LiveProvider opens the authenticated WebSocket feed (/api/ws) and fans
// events out to any subscribed component. It reconnects with backoff.
export function LiveProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<LiveStatus>('connecting')
  const listeners = useRef<Set<Listener>>(new Set())

  const subscribe = useCallback((fn: Listener) => {
    listeners.current.add(fn)
    return () => {
      listeners.current.delete(fn)
    }
  }, [])

  useEffect(() => {
    let ws: WebSocket | null = null
    let closed = false
    let retries = 0
    let timer: number | undefined

    const schedule = () => {
      if (closed) return
      retries = Math.min(retries + 1, 5)
      const delay = Math.min(1000 * 2 ** retries, 15000)
      window.clearTimeout(timer)
      timer = window.setTimeout(connect, delay)
    }

    const connect = () => {
      if (closed) return
      setStatus('connecting')
      const proto = window.location.protocol === 'https:' ? 'wss' : 'ws'
      try {
        ws = new WebSocket(`${proto}://${window.location.host}/api/ws`)
      } catch {
        schedule()
        return
      }
      ws.onopen = () => {
        retries = 0
        setStatus('connected')
      }
      ws.onmessage = (msg) => {
        try {
          const ev = JSON.parse(String(msg.data)) as WSEvent
          listeners.current.forEach((fn) => {
            try {
              fn(ev)
            } catch {
              /* a broken listener must not break the feed */
            }
          })
        } catch {
          /* ignore malformed frames */
        }
      }
      ws.onclose = () => {
        setStatus('offline')
        if (!closed) schedule()
      }
      ws.onerror = () => {
        try {
          ws?.close()
        } catch {
          /* ignore */
        }
      }
    }

    connect()
    return () => {
      closed = true
      window.clearTimeout(timer)
      try {
        ws?.close()
      } catch {
        /* ignore */
      }
    }
  }, [])

  const value = useMemo(() => ({ status, subscribe }), [status, subscribe])
  return <LiveContext.Provider value={value}>{children}</LiveContext.Provider>
}

export function useLive(): LiveValue {
  return useContext(LiveContext)
}

// useLiveEvent calls handler for every event of the given type.
export function useLiveEvent(type: string, handler: (ev: WSEvent) => void): void {
  const { subscribe } = useLive()
  const ref = useRef(handler)
  ref.current = handler
  useEffect(() => subscribe((ev) => (ev.type === type ? ref.current(ev) : undefined)), [subscribe, type])
}
