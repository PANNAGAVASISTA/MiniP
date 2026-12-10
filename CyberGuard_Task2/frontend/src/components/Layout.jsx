import { useEffect, useState } from 'react'
import { NavLink, Outlet, useLocation } from 'react-router-dom'
import { Shield, LogOut, Menu, X, Database, Clock } from 'lucide-react'
import { useAuth } from '../auth'
import { NAV, ROLE_META } from '../roles'
import { Badge, cx } from './ui'

function Clock24() {
  const [now, setNow] = useState(new Date())
  useEffect(() => { const t = setInterval(() => setNow(new Date()), 1000); return () => clearInterval(t) }, [])
  return <span className="font-mono">{now.toLocaleTimeString('en-GB')}</span>
}

export default function Layout() {
  const { user, logout } = useAuth()
  const [open, setOpen] = useState(false)
  const loc = useLocation()
  useEffect(() => setOpen(false), [loc.pathname])
  const items = NAV.filter((n) => n.roles.includes(user.role))
  const sections = [...new Set(items.map((n) => n.section))]
  const current = NAV.find((n) => loc.pathname.startsWith(n.path))
  const role = ROLE_META[user.role]

  const sidebar = (
    <aside className="flex flex-col h-full w-64 bg-ink-900 border-r border-line">
      <div className="flex items-center gap-2.5 px-5 h-16 border-b border-line">
        <div className="grid place-items-center size-9 rounded-lg bg-cyan-500/10 border border-cyan-500/30">
          <Shield className="size-5 text-cyan-400" />
        </div>
        <div>
          <div className="text-[15px] font-semibold text-slate-50 leading-tight">CyberGuard <span className="text-cyan-400">AI</span></div>
          <div className="text-[10px] font-mono uppercase tracking-widest text-slate-500">Forensics Framework</div>
        </div>
      </div>
      <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-5">
        {sections.map((s) => (
          <div key={s}>
            <div className="px-2 mb-1.5 text-[10px] font-mono uppercase tracking-widest text-slate-600">{s}</div>
            <div className="space-y-0.5">
              {items.filter((n) => n.section === s).map(({ path, label, icon: Icon, fr }) => (
                <NavLink key={path} to={path} className={({ isActive }) => cx(
                  'group flex items-center gap-3 rounded-lg px-2.5 py-2 text-sm transition-colors relative',
                  isActive ? 'bg-cyan-500/10 text-cyan-300' : 'text-slate-400 hover:text-slate-200 hover:bg-ink-800')}>
                  {({ isActive }) => (<>
                    {isActive && <span className="absolute left-0 top-1.5 bottom-1.5 w-0.5 rounded-full bg-cyan-400" />}
                    <Icon className="size-4 shrink-0" />
                    <span className="flex-1 truncate">{label}</span>
                    {fr && <span className="font-mono text-[9px] text-slate-600 group-hover:text-slate-500">{fr}</span>}
                  </>)}
                </NavLink>
              ))}
            </div>
          </div>
        ))}
      </nav>
      <div className="m-3 rounded-lg border border-line bg-ink-950/60 p-3 space-y-2">
        <div className="flex items-center gap-2 text-xs text-emerald-300">
          <span className="relative flex size-2"><span className="absolute inset-0 rounded-full bg-emerald-400 animate-ping opacity-60" /><span className="relative size-2 rounded-full bg-emerald-400" /></span>
          System Operational
        </div>
        <div className="flex items-center gap-2 text-[11px] text-slate-500"><Database className="size-3" />Local Single-Instance Mode</div>
        <div className="flex items-center gap-2 text-[11px] text-slate-500"><Clock className="size-3" /><Clock24 /></div>
      </div>
    </aside>
  )

  return (
    <div className="flex h-full">
      <div className="hidden lg:block shrink-0">{sidebar}</div>
      {open && (
        <div className="fixed inset-0 z-40 lg:hidden">
          <div className="absolute inset-0 bg-black/60" onClick={() => setOpen(false)} />
          <div className="relative h-full w-64 fade-in">{sidebar}</div>
        </div>
      )}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-16 shrink-0 flex items-center gap-3 px-4 sm:px-6 border-b border-line bg-ink-900/60 backdrop-blur sticky top-0 z-30">
          <button className="lg:hidden text-slate-400 hover:text-slate-200" onClick={() => setOpen(!open)} aria-label="Toggle navigation">
            {open ? <X className="size-5" /> : <Menu className="size-5" />}
          </button>
          <div className="min-w-0 flex-1">
            <div className="text-[11px] font-mono text-slate-500 truncate">cyberguard://{current?.path.slice(1) || ''}</div>
            <div className="text-sm font-medium text-slate-200 truncate">{current?.label}</div>
          </div>
          <span className="hidden md:block">
            <Badge className="text-emerald-300 bg-emerald-500/10 border-emerald-500/30 font-mono">
              <span className="size-1.5 rounded-full bg-emerald-400" />Local Single-Instance Mode
            </Badge>
          </span>
          <div className="flex items-center gap-3 pl-3 border-l border-line">
            <div className="text-right hidden sm:block">
              <div className="text-sm text-slate-200 leading-tight">{user.username}</div>
              <div className="text-[11px] text-slate-500">{user.email}</div>
            </div>
            <Badge className={role.color}>{role.label}</Badge>
            <button onClick={logout} title="Sign out" className="p-2 rounded-lg text-slate-400 hover:text-red-300 hover:bg-red-500/10"><LogOut className="size-4" /></button>
          </div>
        </header>
        <main className="flex-1 overflow-y-auto grid-bg">
          <div className="max-w-[1500px] mx-auto px-4 sm:px-6 py-6 fade-in" key={loc.pathname}><Outlet /></div>
        </main>
      </div>
    </div>
  )
}
