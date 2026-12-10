import { useEffect, useState } from 'react'
import { Network, Database, Server, Monitor, Cpu, KeyRound, ArrowDown, ChevronRight, Table2, Route, Check, X, CalendarRange, HardDrive } from 'lucide-react'
import { api } from '../api'
import { ALL_ROLES, NAV, ROLE_META } from '../roles'
import { Badge, Card, CardHeader, Mono, PageHeader, Spinner, cx } from '../components/ui'
import DatasetsCard from '../components/DatasetsCard'

const STATUS = {
  live: ['Implemented', 'text-emerald-300 border-emerald-500/30 bg-emerald-500/10'],
  partial: ['Partial', 'text-sky-300 border-sky-500/30 bg-sky-500/10'],
  mock: ['Mocked (Phase 1)', 'text-amber-300 border-amber-500/30 bg-amber-500/10'],
}

const LAYERS = [
  { name: 'Presentation Layer', tech: 'React 19 · Vite · Tailwind CSS · Recharts · jsPDF', icon: Monitor, color: 'cyan',
    items: [['Overview Dashboard', 'live'], ['Log Ingestion UI', 'live'], ['Threat Detection', 'live'], ['Incident Timeline', 'live'], ['Evidence Vault', 'live'], ['AI Assistant', 'live'], ['Report Preview + PDF', 'live']] },
  { name: 'API & Security Layer', tech: 'FastAPI · Pydantic · HMAC bearer tokens · PBKDF2', icon: KeyRound, color: 'fuchsia',
    items: [['Authentication', 'live'], ['RBAC (require_roles)', 'live'], ['REST routers', 'live'], ['Input validation', 'live']] },
  { name: 'Processing & Intelligence Layer', tech: 'Python · pandas-style parsing · scikit-learn · NetworkX · Gemini', icon: Cpu, color: 'emerald',
    items: [['Loghub Converter (raw → CSV)', 'live'], ['Log Parser & Validator', 'live'], ['Rule Engine (R-01, R-02)', 'live'], ['Isolation Forest Detector', 'mock'], ['Incident Correlation', 'partial'], ['SHA-256 Integrity Service', 'live'], ['Gemini RAG Assistant', 'mock'], ['Report Generator', 'live']] },
  { name: 'Data Layer', tech: 'SQLite (SQLAlchemy ORM) · local evidence file store', icon: Database, color: 'amber',
    items: [['users', 'live'], ['log_files', 'live'], ['security_events', 'live'], ['evidence_vault', 'live'], ['investigations', 'live'], ['evidence_store/ (files)', 'live'], ['datasets/ (Loghub, real logs)', 'live']] },
]
const LAYER_COLORS = { cyan: 'border-cyan-500/40 text-cyan-300', fuchsia: 'border-fuchsia-500/40 text-fuchsia-300', emerald: 'border-emerald-500/40 text-emerald-300', amber: 'border-amber-500/40 text-amber-300' }

const PIPELINE = ['Real Log Sources (Loghub OpenSSH + Linux)', 'Ingestion & Validation', 'Parse & Normalise → SQLite', 'Detection (Rules + Isolation Forest)', 'Correlation (IP / User pivot)', 'Evidence Preservation (SHA-256)', 'AI Analysis (RAG)', 'Investigation Report (PDF)']

const METHOD = { GET: 'text-emerald-300 bg-emerald-500/10 border-emerald-500/30', POST: 'text-cyan-300 bg-cyan-500/10 border-cyan-500/30', PATCH: 'text-amber-300 bg-amber-500/10 border-amber-500/30', DELETE: 'text-red-300 bg-red-500/10 border-red-500/30' }

const PLAN = [
  ['Weeks 1–2', 'Scope, requirements, architecture, SQLite schema, API plan', 'live'],
  ['Week 3', 'React dashboard, role-based auth, FastAPI backend structure', 'live'],
  ['Weeks 4–5', 'Train Isolation Forest on labelled logs; NetworkX correlation graph', 'mock'],
  ['Weeks 6–7', 'Gemini RAG over logs + evidence; evaluation metrics (Acc/P/R/F1/FPR)', 'mock'],
  ['Week 8+', 'Hardening, testing, final report & demo', 'mock'],
]

const TABS = [['arch', 'System Architecture', Network], ['data', 'Datasets', HardDrive], ['schema', 'ER Schema', Table2], ['api', 'REST API', Route], ['rbac', 'RBAC & Roadmap', CalendarRange]]

export default function Blueprint() {
  const [bp, setBp] = useState(null)
  const [tab, setTab] = useState('arch')
  useEffect(() => { api('/blueprint').then(setBp).catch(() => {}) }, [])

  const tags = bp ? [...new Set(bp.endpoints.map((e) => e.tag))] : []

  return (
    <>
      <PageHeader tag="Faculty Review" title="System Blueprint" subtitle="Architecture, database schema and API surface of CyberGuard AI, generated live from the running backend where possible." />
      <div className="flex flex-wrap gap-1 mb-4 rounded-xl border border-line bg-ink-900/80 p-1 w-fit">
        {TABS.map(([k, l, I]) => (
          <button key={k} onClick={() => setTab(k)} className={cx('flex items-center gap-2 rounded-lg px-3.5 py-2 text-sm transition-colors', tab === k ? 'bg-cyan-500/15 text-cyan-300' : 'text-slate-400 hover:text-slate-200')}>
            <I className="size-4" />{l}
          </button>
        ))}
      </div>

      {tab === 'arch' && (
        <div className="space-y-4 fade-in">
          <Card>
            <CardHeader icon={Network} title="Layered system architecture" subtitle="Local single-instance deployment: one FastAPI process, one SQLite file, one React SPA"
              right={<div className="hidden md:flex gap-1.5">{Object.values(STATUS).map(([l, c]) => <Badge key={l} className={c}>{l}</Badge>)}</div>} />
            <div className="p-5 space-y-2">
              {LAYERS.map((L, i) => (
                <div key={L.name}>
                  <div className={cx('rounded-xl border-l-4 border border-line bg-ink-950/50 p-4', LAYER_COLORS[L.color].split(' ')[0])}>
                    <div className="flex flex-wrap items-center gap-3 mb-3">
                      <L.icon className={cx('size-5', LAYER_COLORS[L.color].split(' ')[1])} />
                      <div className="font-semibold text-slate-100">{L.name}</div>
                      <Mono className="text-xs text-slate-500">{L.tech}</Mono>
                    </div>
                    <div className="flex flex-wrap gap-2">
                      {L.items.map(([n, s]) => (
                        <div key={n} className="flex items-center gap-2 rounded-lg border border-line-strong bg-ink-900 px-3 py-1.5 text-sm text-slate-300">
                          {L.name === 'Data Layer' ? <Mono className="text-xs">{n}</Mono> : n}
                          <span className={cx('size-1.5 rounded-full', s === 'live' ? 'bg-emerald-400' : s === 'partial' ? 'bg-sky-400' : 'bg-amber-400')} title={STATUS[s][0]} />
                        </div>
                      ))}
                    </div>
                  </div>
                  {i < LAYERS.length - 1 && <div className="flex justify-center py-1"><ArrowDown className="size-4 text-slate-600" /></div>}
                </div>
              ))}
            </div>
          </Card>
          <Card>
            <CardHeader icon={Server} title="Investigation data flow" subtitle="End-to-end pipeline from raw logs to report" />
            <div className="p-5 flex flex-wrap items-center gap-2">
              {PIPELINE.map((p, i) => (
                <div key={p} className="flex items-center gap-2">
                  <div className="rounded-lg border border-cyan-500/30 bg-cyan-500/5 px-3 py-2 text-sm text-slate-200"><Mono className="text-cyan-400 text-xs mr-1.5">{String(i + 1).padStart(2, '0')}</Mono>{p}</div>
                  {i < PIPELINE.length - 1 && <ChevronRight className="size-4 text-slate-600" />}
                </div>
              ))}
            </div>
          </Card>
        </div>
      )}

      {tab === 'data' && <div className="fade-in"><DatasetsCard /></div>}

      {tab === 'schema' && (!bp ? <Spinner /> : (
        <div className="fade-in">
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
            {bp.tables.map((t) => (
              <Card key={t.name} className="overflow-hidden">
                <div className="flex items-center gap-2 px-4 py-2.5 bg-ink-800 border-b border-line"><Table2 className="size-4 text-cyan-400" /><Mono className="text-sm font-semibold text-slate-100">{t.name}</Mono><span className="ml-auto text-[11px] text-slate-500">{t.columns.length} cols</span></div>
                <ul className="divide-y divide-line">
                  {t.columns.map((c) => (
                    <li key={c.name} className="flex items-center gap-2 px-4 py-1.5 text-xs">
                      <span className="w-7 shrink-0">{c.pk ? <Badge className="text-amber-300 border-amber-500/30 bg-amber-500/10 px-1">PK</Badge> : c.fk ? <Badge className="text-fuchsia-300 border-fuchsia-500/30 bg-fuchsia-500/10 px-1">FK</Badge> : null}</span>
                      <Mono className="text-slate-200">{c.name}</Mono>
                      {c.fk && <Mono className="text-[10px] text-fuchsia-300/70">→ {c.fk}</Mono>}
                      <Mono className="ml-auto text-slate-500">{c.type}{c.nullable && !c.pk ? '?' : ''}</Mono>
                    </li>
                  ))}
                </ul>
              </Card>
            ))}
          </div>
          <Card className="mt-4">
            <CardHeader title="Relationships" subtitle="Physical foreign keys and logical links" />
            <ul className="p-5 space-y-2 text-sm text-slate-300">
              <li><Mono className="text-cyan-300">log_files</Mono> 1 ─── * <Mono className="text-cyan-300">security_events</Mono> <span className="text-slate-500">(FK security_events.log_file_id, cascade delete)</span></li>
              <li><Mono className="text-cyan-300">users</Mono>.username ··· <Mono className="text-cyan-300">log_files</Mono>.uploaded_by, <Mono className="text-cyan-300">evidence_vault</Mono>.collected_by <span className="text-slate-500">(logical audit link)</span></li>
              <li><Mono className="text-cyan-300">investigations</Mono>.entity ··· <Mono className="text-cyan-300">security_events</Mono>.source_ip / username <span className="text-slate-500">(correlation pivot)</span></li>
              <li><Mono className="text-cyan-300">investigations</Mono>.summary ··· <Mono className="text-cyan-300">evidence_vault</Mono>.evidence_code <span className="text-slate-500">(cited evidence references)</span></li>
              <li><Mono className="text-cyan-300">security_events</Mono>.source_line ··· raw Loghub log line number <span className="text-slate-500">(provenance back to the original file)</span></li>
            </ul>
          </Card>
        </div>
      ))}

      {tab === 'api' && (!bp ? <Spinner /> : (
        <Card className="fade-in">
          <CardHeader icon={Route} title={`REST API endpoints (${bp.endpoints.length})`} subtitle="Introspected from the FastAPI router · interactive docs at /docs" />
          <div className="divide-y divide-line">
            {tags.map((tag) => (
              <div key={tag} className="px-5 py-3">
                <div className="text-[11px] font-mono uppercase tracking-widest text-slate-500 mb-2">{tag}</div>
                <ul className="space-y-1">
                  {bp.endpoints.filter((e) => e.tag === tag).map((e) => (
                    <li key={e.method + e.path} className="flex flex-wrap items-center gap-3 text-sm">
                      <Badge className={cx('w-16 justify-center font-mono', METHOD[e.method])}>{e.method}</Badge>
                      <Mono className="text-slate-200">{e.path}</Mono>
                      <span className="text-slate-500 text-xs">{e.summary}</span>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        </Card>
      ))}

      {tab === 'rbac' && (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-4 fade-in">
          <Card>
            <CardHeader icon={KeyRound} title="RBAC matrix" subtitle="FR-01 / NFR-03" />
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead className="text-xs border-b border-line"><tr><th className="px-4 py-2.5 text-left font-medium text-slate-500">Module</th>{ALL_ROLES.map((r) => <th key={r} className="px-3 py-2.5"><Badge className={ROLE_META[r].color}>{ROLE_META[r].short}</Badge></th>)}</tr></thead>
                <tbody className="divide-y divide-line">
                  {NAV.map((n) => <tr key={n.path}><td className="px-4 py-2 text-slate-300">{n.label}</td>{ALL_ROLES.map((r) => <td key={r} className="px-3 py-2 text-center">{n.roles.includes(r) ? <Check className="size-4 text-emerald-400 inline" /> : <X className="size-4 text-slate-700 inline" />}</td>)}</tr>)}
                </tbody>
              </table>
            </div>
          </Card>
          <Card>
            <CardHeader icon={CalendarRange} title="Implementation roadmap" subtitle="Current build covers Weeks 1–3" />
            <ol className="p-5 space-y-3">
              {PLAN.map(([w, d, s]) => (
                <li key={w} className="flex gap-3">
                  <span className={cx('mt-1 size-2.5 rounded-full shrink-0', s === 'live' ? 'bg-emerald-400' : 'bg-slate-600')} />
                  <div className="flex-1"><div className="flex items-center gap-2"><Mono className="text-sm text-slate-200">{w}</Mono><Badge className={s === 'live' ? STATUS.live[1] : 'text-slate-400 border-line-strong'}>{s === 'live' ? 'Done' : 'Planned'}</Badge></div><div className="text-sm text-slate-400 mt-0.5">{d}</div></div>
                </li>
              ))}
            </ol>
          </Card>
        </div>
      )}
    </>
  )
}
