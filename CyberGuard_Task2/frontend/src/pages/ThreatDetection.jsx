import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Search, ShieldAlert, Filter, ChevronLeft, ChevronRight, Siren, Brain, ListFilter } from 'lucide-react'
import { api } from '../api'
import { Button, Card, CardHeader, Empty, Mono, PageHeader, ScoreBar, SeverityBadge, Spinner, StatusBadge, cx } from '../components/ui'

const PAGE = 50

export default function ThreatDetection() {
  const [filters, setFilters] = useState({ q: '', event_type: '', status: '', anomalous_only: true })
  const [query, setQuery] = useState(filters)
  const [page, setPage] = useState(0)
  const [data, setData] = useState(null)
  const [summary, setSummary] = useState(null)

  useEffect(() => {
    const p = new URLSearchParams({ limit: PAGE, offset: page * PAGE })
    Object.entries(query).forEach(([k, v]) => v && p.set(k, v))
    setData(null)
    api(`/events?${p}`).then(setData).catch(() => setData({ items: [], total: 0, event_types: [] }))
  }, [query, page])

  useEffect(() => {
    api('/events/summary').then(setSummary).catch(() => {})
  }, [])

  const apply = (patch) => { const f = { ...filters, ...patch }; setFilters(f); setQuery(f); setPage(0) }
  const pages = data ? Math.max(1, Math.ceil(data.total / PAGE)) : 1

  return (
    <>
      <PageHeader tag="FR-03 · UC-02" title="Threat Detection" subtitle="Parsed security events with rule-based alerts and anomaly scores. Click an IP or user to open its correlated incident timeline." />

      {summary && (
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 mb-4">
          {[[ShieldAlert, 'Flagged events', summary.flagged, 'text-red-300'], [Siren, 'R-01 brute force → success', summary.r01_compromises, 'text-orange-300'],
            [ListFilter, `R-02 campaign hits (${summary.r02_sources} IPs)`, summary.r02_hits, 'text-amber-300'], [Brain, 'Isolation Forest (mock) hits', summary.ml_hits, 'text-fuchsia-300']].map(([I, l, v, c]) => (
            <Card key={l} className="p-4 flex items-center gap-3">
              <I className={cx('size-5', c)} />
              <div><div className="text-xs text-slate-500">{l}</div><div className={cx('font-mono text-xl font-semibold', c)}>{v.toLocaleString()}</div></div>
            </Card>
          ))}
        </div>
      )}

      <Card>
        <CardHeader icon={Filter} title="Security events" subtitle={data ? `${data.total.toLocaleString()} matching events (newest first)` : 'Loading…'} />
        <form className="flex flex-wrap items-center gap-2 px-5 py-3 border-b border-line" onSubmit={(e) => { e.preventDefault(); apply({}) }}>
          <div className="flex items-center gap-2 rounded-lg border border-line-strong bg-ink-950/60 px-3 flex-1 min-w-52">
            <Search className="size-4 text-slate-500" />
            <input value={filters.q} onChange={(e) => setFilters({ ...filters, q: e.target.value })} placeholder="Search IP, username or detection reason…"
              className="flex-1 bg-transparent py-2 text-sm font-mono text-slate-200 outline-none placeholder:text-slate-600 placeholder:font-sans" />
          </div>
          <select value={filters.event_type} onChange={(e) => apply({ event_type: e.target.value })} className="rounded-lg border border-line-strong bg-ink-950/60 px-2.5 py-2 text-sm text-slate-200 outline-none">
            <option value="">All event types</option>
            {data?.event_types.map((t) => <option key={t}>{t}</option>)}
          </select>
          <select value={filters.status} onChange={(e) => apply({ status: e.target.value })} className="rounded-lg border border-line-strong bg-ink-950/60 px-2.5 py-2 text-sm text-slate-200 outline-none">
            <option value="">Any status</option><option>SUCCESS</option><option>FAILED</option>
          </select>
          <label className="flex items-center gap-2 text-sm text-slate-300 px-2 cursor-pointer select-none">
            <input type="checkbox" checked={filters.anomalous_only} onChange={(e) => apply({ anomalous_only: e.target.checked })} className="accent-cyan-500" />
            Flagged only
          </label>
          <Button type="submit" variant="primary" icon={Search}>Apply</Button>
        </form>

        {!data ? <Spinner /> : data.items.length === 0 ? <Empty icon={ShieldAlert} title="No events match these filters" /> : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="text-xs text-slate-500 border-b border-line">
                <tr>{['Log ID', 'Timestamp', 'Source → Destination', 'User', 'Event', 'Status', 'Anomaly score', 'Severity', 'Detection reason'].map((h) => <th key={h} className="px-3 py-2.5 text-left font-medium whitespace-nowrap">{h}</th>)}</tr>
              </thead>
              <tbody className="divide-y divide-line">
                {data.items.map((e) => {
                  const rule = e.detection_reason?.includes('Rule R-')
                  return (
                    <tr key={e.id} className={cx('hover:bg-ink-800/40', e.is_anomalous && (rule ? 'bg-red-500/[0.06]' : 'bg-amber-500/[0.04]'))}>
                      <td className={cx('px-3 py-2.5 border-l-2', e.is_anomalous ? (rule ? 'border-red-500' : 'border-amber-500') : 'border-transparent')}><Mono className="block text-slate-500">#{e.id}</Mono>{e.source_line && <Mono className="block text-[10px] text-slate-600 whitespace-nowrap">raw L{e.source_line}</Mono>}</td>
                      <td className="px-3 py-2.5"><Mono className="block text-xs text-slate-300 whitespace-nowrap">{e.timestamp.slice(11)}</Mono><Mono className="block text-[11px] text-slate-500 whitespace-nowrap">{e.timestamp.slice(0, 10)}</Mono></td>
                      <td className="px-3 py-2.5">
                        <Link to={`/timeline?entity=${e.source_ip}`} className="block font-mono text-xs text-cyan-300 hover:underline">{e.source_ip}</Link>
                        <Mono className="block text-[11px] text-slate-500">→ {e.destination_ip || '—'}</Mono>
                      </td>
                      <td className="px-3 py-2.5">{e.username === '-' ? <span className="text-slate-600">—</span> : <Link to={`/timeline?entity=${e.username}`} className="font-mono text-xs text-slate-200 hover:text-cyan-300">{e.username}</Link>}</td>
                      <td className="px-3 py-2.5"><Mono className="text-xs text-slate-300">{e.event_type}</Mono></td>
                      <td className="px-3 py-2.5"><StatusBadge status={e.status} /></td>
                      <td className="px-3 py-2.5"><ScoreBar score={e.anomaly_score} /></td>
                      <td className="px-3 py-2.5"><SeverityBadge severity={e.severity} /></td>
                      <td className="px-3 py-2.5 text-xs text-slate-400 min-w-64">
                        {e.detection_reason ? e.detection_reason.split(' | ').map((r, i) => (
                          <div key={i} className={cx('leading-snug', r.startsWith('Rule') ? 'text-red-300' : 'text-amber-200/80')}>{r}</div>
                        )) : <span className="text-slate-600">Normal</span>}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
        <div className="flex items-center justify-between px-5 py-3 border-t border-line text-xs text-slate-500">
          <span>Page {page + 1} of {pages}</span>
          <div className="flex gap-2">
            <Button size="sm" icon={ChevronLeft} disabled={page === 0} onClick={() => setPage(page - 1)}>Prev</Button>
            <Button size="sm" disabled={page + 1 >= pages} onClick={() => setPage(page + 1)}>Next<ChevronRight className="size-3.5" /></Button>
          </div>
        </div>
      </Card>
    </>
  )
}
