import { createContext, useCallback, useContext, useState } from 'react'
import { CheckCircle2, AlertTriangle, Info, X } from 'lucide-react'

const ToastCtx = createContext(() => {})

const STYLES = {
  success: ['border-emerald-500/40', 'text-emerald-300', CheckCircle2],
  error: ['border-red-500/40', 'text-red-300', AlertTriangle],
  info: ['border-cyan-500/40', 'text-cyan-300', Info],
}

export function ToastProvider({ children }) {
  const [toasts, setToasts] = useState([])
  const dismiss = (id) => setToasts((t) => t.filter((x) => x.id !== id))
  const push = useCallback((message, type = 'info', title) => {
    const id = Math.random().toString(36).slice(2)
    setToasts((t) => [...t, { id, message, type, title }])
    setTimeout(() => dismiss(id), 5000)
  }, [])
  return (
    <ToastCtx.Provider value={push}>
      {children}
      <div className="fixed right-4 bottom-4 z-50 flex flex-col gap-2 w-[min(380px,calc(100vw-2rem))]">
        {toasts.map((t) => {
          const [border, color, Icon] = STYLES[t.type] || STYLES.info
          return (
            <div key={t.id} className={`fade-in flex gap-3 rounded-lg border ${border} bg-ink-900/95 backdrop-blur px-4 py-3 shadow-2xl shadow-black/40`}>
              <Icon className={`size-5 shrink-0 mt-0.5 ${color}`} />
              <div className="flex-1 min-w-0">
                {t.title && <div className={`text-sm font-semibold ${color}`}>{t.title}</div>}
                <div className="text-sm text-slate-300 break-words">{t.message}</div>
              </div>
              <button onClick={() => dismiss(t.id)} className="text-slate-500 hover:text-slate-300" aria-label="Dismiss"><X className="size-4" /></button>
            </div>
          )
        })}
      </div>
    </ToastCtx.Provider>
  )
}

export const useToast = () => useContext(ToastCtx)
