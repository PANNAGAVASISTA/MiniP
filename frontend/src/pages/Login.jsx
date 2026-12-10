import { useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { Shield, KeyRound, User, Lock, ArrowRight, Fingerprint, Activity, Vault, Bot, Crown, ScanSearch, Microscope, Briefcase } from 'lucide-react'
import { useAuth } from '../auth'
import { useToast } from '../components/Toast'
import { Button, cx } from '../components/ui'
import { ROLE_META, NAV } from '../roles'

const DEMO_PASSWORD = 'CyberGuard@123'
const DEMOS = [
  { username: 'admin', icon: Crown },
  { username: 'analyst', icon: ScanSearch },
  { username: 'investigator', icon: Microscope },
  { username: 'manager', icon: Briefcase },
]

export default function Login() {
  const { login } = useAuth()
  const toast = useToast()
  const nav = useNavigate()
  const loc = useLocation()
  const [form, setForm] = useState({ username: '', password: '' })
  const [busy, setBusy] = useState(null)
  const [error, setError] = useState('')

  const doLogin = async (username, password, key) => {
    setBusy(key); setError('')
    try {
      const u = await login(username, password)
      toast(`Signed in as ${ROLE_META[u.role].label}`, 'success', 'Access granted')
      const from = loc.state?.from
      nav(from && NAV.find((n) => from.startsWith(n.path))?.roles.includes(u.role) ? from : '/dashboard', { replace: true })
    } catch (e) {
      setError(e.message)
    } finally { setBusy(null) }
  }

  return (
    <div className="min-h-full grid lg:grid-cols-[1.1fr_1fr] grid-bg">
      <div className="hidden lg:flex flex-col justify-between p-12 border-r border-line bg-gradient-to-br from-ink-900 via-ink-950 to-ink-950 relative overflow-hidden">
        <div className="absolute -top-40 -left-40 size-[500px] rounded-full bg-cyan-500/10 blur-3xl" />
        <div className="absolute bottom-0 right-0 size-[400px] rounded-full bg-emerald-500/5 blur-3xl" />
        <div className="relative flex items-center gap-3">
          <div className="grid place-items-center size-11 rounded-xl bg-cyan-500/10 border border-cyan-500/30"><Shield className="size-6 text-cyan-400" /></div>
          <div>
            <div className="text-xl font-semibold text-slate-50">CyberGuard <span className="text-cyan-400">AI</span></div>
            <div className="text-[11px] font-mono uppercase tracking-widest text-slate-500">Security Operations Center</div>
          </div>
        </div>
        <div className="relative max-w-lg">
          <h1 className="text-4xl font-semibold leading-tight text-slate-50">Evidence-driven autonomous <span className="text-cyan-400">cybersecurity investigation</span> &amp; digital forensics.</h1>
          <p className="mt-4 text-slate-400">Ingest logs, detect anomalies, correlate incidents, preserve evidence with SHA-256 integrity and generate explainable investigation reports from one workspace.</p>
          <div className="mt-8 grid grid-cols-2 gap-3">
            {[[Activity, 'Rule + ML anomaly detection'], [Fingerprint, 'Incident correlation timeline'], [Vault, 'SHA-256 evidence vault'], [Bot, 'RAG investigation assistant']].map(([I, t]) => (
              <div key={t} className="flex items-center gap-2.5 rounded-lg border border-line bg-ink-900/60 px-3 py-2.5 text-sm text-slate-300"><I className="size-4 text-emerald-400" />{t}</div>
            ))}
          </div>
        </div>
        <div className="relative font-mono text-[11px] text-slate-600">v0.3.0 · Phase 1 MVP · React + FastAPI + SQLite</div>
      </div>

      <div className="flex items-center justify-center p-6 sm:p-12">
        <div className="w-full max-w-md fade-in">
          <div className="lg:hidden flex items-center gap-2 mb-8"><Shield className="size-6 text-cyan-400" /><span className="text-lg font-semibold text-slate-50">CyberGuard <span className="text-cyan-400">AI</span></span></div>
          <h2 className="text-2xl font-semibold text-slate-50">Secure sign in</h2>
          <p className="text-sm text-slate-400 mt-1">Role-based access control is enforced on every module and API route.</p>

          <form className="mt-8 space-y-4" onSubmit={(e) => { e.preventDefault(); doLogin(form.username, form.password, 'form') }}>
            {[['username', 'Username', User, 'text'], ['password', 'Password', Lock, 'password']].map(([k, label, Icon, type]) => (
              <label key={k} className="block">
                <span className="text-xs font-medium text-slate-400">{label}</span>
                <div className="mt-1.5 flex items-center gap-2 rounded-lg border border-line-strong bg-ink-900 px-3 focus-within:border-cyan-500/60 focus-within:ring-2 focus-within:ring-cyan-500/20">
                  <Icon className="size-4 text-slate-500" />
                  <input type={type} required value={form[k]} onChange={(e) => setForm({ ...form, [k]: e.target.value })}
                    className="flex-1 bg-transparent py-2.5 text-sm text-slate-100 outline-none placeholder:text-slate-600 font-mono" placeholder={k === 'username' ? 'analyst' : '••••••••••'} />
                </div>
              </label>
            ))}
            {error && <div className="rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-sm text-red-300">{error}</div>}
            <Button type="submit" variant="primary" className="w-full py-2.5" loading={busy === 'form'} icon={KeyRound}>Sign in</Button>
          </form>

          <div className="mt-8">
            <div className="flex items-center gap-3 text-[11px] font-mono uppercase tracking-widest text-slate-500"><span className="h-px flex-1 bg-line" />One-click demo access<span className="h-px flex-1 bg-line" /></div>
            <div className="mt-4 grid grid-cols-2 gap-3">
              {DEMOS.map(({ username, icon: Icon }) => {
                const meta = ROLE_META[username]
                return (
                  <button key={username} disabled={!!busy} onClick={() => doLogin(username, DEMO_PASSWORD, username)}
                    className={cx('group text-left rounded-xl border p-3 transition-all hover:-translate-y-0.5 disabled:opacity-60', meta.color)}>
                    <div className="flex items-center justify-between">
                      <Icon className="size-4" />
                      <ArrowRight className="size-3.5 opacity-0 group-hover:opacity-100 transition-opacity" />
                    </div>
                    <div className="mt-2 text-sm font-semibold text-slate-100">{meta.label}</div>
                    <div className="font-mono text-[11px] opacity-70">{busy === username ? 'authenticating…' : username}</div>
                  </button>
                )
              })}
            </div>
            <p className="mt-4 text-center text-xs text-slate-500">Demo password for all accounts: <span className="font-mono text-slate-300">{DEMO_PASSWORD}</span></p>
          </div>
        </div>
      </div>
    </div>
  )
}
