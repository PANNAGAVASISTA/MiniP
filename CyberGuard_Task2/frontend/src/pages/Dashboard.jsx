import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { FileSearch, ShieldAlert, ShieldCheck, FolderSearch, Activity, Siren, BarChart3, ArrowUpRight, Briefcase } from 'lucide-react'
import { api } from '../api'
import { useAuth } from '../auth'
import { ROLE_META, canAccess } from '../roles'
import { Card, CardHeader, Mono, PageHeader, SeverityBadge, Spinner, StatusBadge, SEV_HEX, cx } from '../components/ui'

const tooltipStyle = { background: '#111827', border: '1px solid #2b3a55', borderRadius: 8, fontSize: 12, color: '#e2e8f0' }

function Kpi({ icon: Icon, label, value, sub, accent }) {
  return (
    <Card className="p-5 relative overflow-hidden">
      <div className={cx('absolute -right-6 -top-6 size-24 rounded-full blur-2xl opacity-30', accent.glow)} />
      <div className="flex items-center justify-between">
        <span className="text-xs font-medium text-slate-400">{label}</span>
        <div className={cx('grid place-items-center size-8 rounded-lg border', accent.box)}><Icon className="size-4" /></div>
      </div>
      <div className="mt-3 text-3xl font-semibold text-slate-50 font-mono tracking-tight">{value}</div>
      <div className="mt-1 text-xs text-slate-500">{sub}</div>
    </Card>
  )
}

export default function Dashboard() {
  const { user } = useAuth()
  const [data, setData] = useState(null)
  const [invs, setInvs] = useState([])
  const [err, setErr] = useState('')

  useEffect(() => {
    api('/dashboard/stats').then(setData).catch((e) => setErr(e.message))
    api('/investigations').then(setInvs).catch(() => {})
  }, [])

  if (err) return <Card className="p-6 text-red-300">{err}</Card>
  if (!data) return <Spinner />
  const k = data.kpis
  const totalFlagged = data.severity_distribution.reduce((s, d) => s + d.count, 0)
  const canThreats = canAccess(user.role, '/threats') || canAccess(user.role, '/timeline')

  return (
    <>
      <PageHeader tag="SOC Overview" title={`Welcome back, ${user.username}`}
        subtitle={`Signed in as ${ROLE_META[user.role].label}. Live view of parsed telemetry, detections, evidence integrity and case load.`} />

      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <Kpi icon={FileSearch} label="Total Logs Parsed" value={k.total_logs.toLocaleString()} sub={`across ${k.log_files} ingested log files`}
          accent={{ glow: 'bg-cyan-500', box: 'text-cyan-300 border-cyan-500/30 bg-cyan-500/10' }} />
        <Kpi icon={ShieldAlert} label="Flagged Anomalies" value={k.flagged_anomalies.toLocaleString()} sub={`${((k.flagged_anomalies / Math.max(k.total_logs, 1)) * 100).toFixed(1)}% of events flagged`}
          accent={{ glow: 'bg-red-500', box: 'text-red-300 border-red-500/30 bg-red-500/10' }} />
        <Kpi icon={ShieldCheck} label="Verified Evidence Items" value={`${k.verified_evidence}/${k.total_evidence}`} sub={k.verified_evidence === k.total_evidence ? 'all SHA-256 hashes intact' : `${k.total_evidence - k.verified_evidence} item(s) failed integrity`}
          accent={{ glow: 'bg-emerald-500', box: 'text-emerald-300 border-emerald-500/30 bg-emerald-500/10' }} />
        <Kpi icon={FolderSearch} label="Active Investigations" value={k.active_investigations} sub={`${k.total_investigations} total cases on record`}
          accent={{ glow: 'bg-amber-500', box: 'text-amber-300 border-amber-500/30 bg-amber-500/10' }} />
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4 mt-4">
        <Card className="xl:col-span-2">
          <CardHeader icon={Activity} title="Event Activity" subtitle={`Parsed events vs. flagged anomalies · ${data.activity_note}`} />
          <div className="h-64 p-3">
            <ResponsiveContainer>
              <AreaChart data={data.activity} margin={{ left: -8, right: 8, top: 8 }}>
                <defs>
                  <linearGradient id="gT" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#06B6D4" stopOpacity={0.35} /><stop offset="100%" stopColor="#06B6D4" stopOpacity={0} /></linearGradient>
                  <linearGradient id="gA" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#ef4444" stopOpacity={0.45} /><stop offset="100%" stopColor="#ef4444" stopOpacity={0} /></linearGradient>
                </defs>
                <CartesianGrid stroke="#1f2a3d" vertical={false} />
                <XAxis dataKey="bucket" tick={{ fill: '#64748b', fontSize: 10, fontFamily: 'JetBrains Mono' }} axisLine={false} tickLine={false} minTickGap={28} tickFormatter={(v) => v.slice(5)} />
                <YAxis tick={{ fill: '#64748b', fontSize: 10 }} axisLine={false} tickLine={false} width={56} tickFormatter={(v) => v >= 1000 ? `${Math.round(v / 1000)}k` : v} />
                <Tooltip contentStyle={tooltipStyle} />
                <Area type="monotone" dataKey="total" name="Events" stroke="#06B6D4" strokeWidth={2} fill="url(#gT)" />
                <Area type="monotone" dataKey="anomalous" name="Anomalies" stroke="#ef4444" strokeWidth={2} fill="url(#gA)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </Card>

        <Card>
          <CardHeader icon={BarChart3} title="Severity Distribution" subtitle={`${totalFlagged.toLocaleString()} flagged events by assessed severity`} />
          <div className="h-48 p-3">
            <ResponsiveContainer>
              <BarChart data={data.severity_distribution} layout="vertical" margin={{ left: 4, right: 56 }}>
                <XAxis type="number" hide />
                <YAxis type="category" dataKey="severity" tick={{ fill: '#94a3b8', fontSize: 12 }} axisLine={false} tickLine={false} width={64} />
                <Tooltip contentStyle={tooltipStyle} cursor={{ fill: 'rgba(148,163,184,.06)' }} />
                <Bar dataKey="count" name="Events" radius={[0, 4, 4, 0]} barSize={18} label={{ position: 'right', fill: '#cbd5e1', fontSize: 11, fontFamily: 'JetBrains Mono', formatter: (v) => v.toLocaleString() }}>
                  {data.severity_distribution.map((d) => <Cell key={d.severity} fill={SEV_HEX[d.severity]} />)}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
          <div className="grid grid-cols-4 border-t border-line">
            {data.severity_distribution.map((d) => (
              <div key={d.severity} className="py-3 text-center border-r last:border-r-0 border-line">
                <div className="text-[10px] uppercase tracking-wider text-slate-500">{d.severity}</div>
                <div className="font-mono text-sm" style={{ color: SEV_HEX[d.severity] }}>{totalFlagged ? Math.round((d.count / totalFlagged) * 100) : 0}%</div>
              </div>
            ))}
          </div>
        </Card>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4 mt-4">
        <Card className="xl:col-span-2">
          <CardHeader icon={Siren} title="Recent Alerts" subtitle="Most recent flagged events from rule engine and anomaly scorer"
            right={canThreats && <Link to={canAccess(user.role, '/threats') ? '/threats' : '/timeline'} className="text-xs text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1">View all<ArrowUpRight className="size-3" /></Link>} />
          <ul className="divide-y divide-line">
            {data.recent_alerts.map((a) => (
              <li key={a.id} className="px-5 py-3 flex items-start gap-3 hover:bg-ink-800/40">
                <span className="mt-1.5 size-2 rounded-full shrink-0" style={{ background: SEV_HEX[a.severity], boxShadow: `0 0 10px ${SEV_HEX[a.severity]}` }} />
                <div className="flex-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-medium text-slate-200">{a.detection_reason?.includes('->') ? 'Brute Force → Successful Login' : a.detection_reason?.includes('R-02') ? 'Brute-Force Campaign' : a.event_type.replace(/_/g, ' ')}</span>
                    <SeverityBadge severity={a.severity} />
                    <Mono className="text-[11px] text-slate-500">log #{a.id}{a.source_line ? ` · raw L${a.source_line}` : ''}</Mono>
                  </div>
                  <div className="text-xs text-slate-500 mt-0.5 truncate">{a.detection_reason}</div>
                </div>
                <div className="text-right shrink-0">
                  <Mono className="block text-xs text-cyan-300">{a.source_ip}</Mono>
                  <Mono className="block text-[11px] text-slate-500">{a.timestamp.slice(0, 16)}</Mono>
                </div>
              </li>
            ))}
          </ul>
        </Card>

        <Card>
          <CardHeader icon={Briefcase} title="Investigation Queue" subtitle="Cases by severity and status" />
          <ul className="divide-y divide-line">
            {invs.slice(0, 6).map((i) => (
              <li key={i.id} className="px-5 py-3">
                <div className="flex items-center gap-2"><Mono className="text-[11px] text-slate-500">{i.case_code}</Mono><SeverityBadge severity={i.severity} /><StatusBadge status={i.status} /></div>
                <div className="text-sm text-slate-300 mt-1 leading-snug">{i.title}</div>
              </li>
            ))}
          </ul>
        </Card>
      </div>
    </>
  )
}
