import { useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { GitCommitVertical, Globe, User, Search, Link2, ArrowRight } from 'lucide-react'
import { api } from '../api'
import { Badge, Card, CardHeader, Empty, Mono, PageHeader, SeverityBadge, Spinner, StatusBadge, SEV_HEX, cx } from '../components/ui'

const LINK_LABEL = { ip: ['IP match', 'text-cyan-300 border-cyan-500/30 bg-cyan-500/10'], user: ['User match', 'text-emerald-300 border-emerald-500/30 bg-emerald-500/10'], pivot: ['Correlated pivot', 'text-fuchsia-300 border-fuchsia-500/30 bg-fuchsia-500/10'] }

export default function Timeline() {
  const [params, setParams] = useSearchParams()
  const entity = params.get('entity')
  const [entities, setEntities] = useState([])
  const [data, setData] = useState(null)
  const [flaggedOnly, setFlaggedOnly] = useState(false)
  const [custom, setCustom] = useState('')

  useEffect(() => {
    api('/timeline/entities').then((list) => {
      setEntities(list)
      if (!entity && list[0]) setParams({ entity: list[0].entity }, { replace: true })
    }).catch(() => {})
  }, []) // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (!entity) return
    setData(null)
    api(`/timeline?entity=${encodeURIComponent(entity)}&flagged_only=${flaggedOnly}`).then(setData).catch(() => setData({ events: [], linked_users: [], linked_ips: [], total: 0 }))
  }, [entity, flaggedOnly])

  const events = data ? data.events : []
  let lastDay = null

  return (
    <>
      <PageHeader tag="FR-04 · UC-02" title="Chronological Incident Timeline" subtitle="Events correlated by IP address or user account, including pivots to linked accounts and hosts, ordered in time." />
      <div className="grid grid-cols-1 lg:grid-cols-[300px_1fr] gap-4">
        <Card className="h-fit lg:sticky lg:top-4">
          <CardHeader icon={Link2} title="Pivot entities" subtitle="Ranked by flagged event count" />
          <form className="p-3 border-b border-line" onSubmit={(e) => { e.preventDefault(); custom.trim() && setParams({ entity: custom.trim() }) }}>
            <div className="flex items-center gap-2 rounded-lg border border-line-strong bg-ink-950/60 px-3">
              <Search className="size-4 text-slate-500" />
              <input value={custom} onChange={(e) => setCustom(e.target.value)} placeholder="Any IP or username…" className="flex-1 bg-transparent py-2 text-sm font-mono text-slate-200 outline-none placeholder:text-slate-600" />
            </div>
          </form>
          <ul className="p-2 space-y-0.5 max-h-[60vh] overflow-y-auto">
            {entities.map((e) => (
              <li key={e.kind + e.entity}>
                <button onClick={() => setParams({ entity: e.entity })} className={cx('w-full flex items-center gap-2.5 rounded-lg px-3 py-2 text-left transition-colors',
                  entity === e.entity ? 'bg-cyan-500/10 text-cyan-300' : 'text-slate-300 hover:bg-ink-800')}>
                  {e.kind === 'ip' ? <Globe className="size-4 shrink-0 text-slate-500" /> : <User className="size-4 shrink-0 text-slate-500" />}
                  <Mono className="flex-1 text-sm truncate">{e.entity}</Mono>
                  {e.tag && <span className="font-mono text-[10px] rounded bg-orange-500/20 text-orange-300 px-1">{e.tag}</span>}<span className="font-mono text-[11px] rounded bg-red-500/15 text-red-300 px-1.5">{e.anomalies.toLocaleString()}</span>
                </button>
              </li>
            ))}
          </ul>
        </Card>

        <Card>
          <CardHeader icon={GitCommitVertical} title={entity ? <>Timeline for <Mono className="text-cyan-300">{entity}</Mono></> : 'Select an entity'}
            subtitle={data ? (data.truncated ? `Showing the first ${data.limit} of ${data.total.toLocaleString()} matching events (chronological)` : `${data.total.toLocaleString()} matching events · ${events.filter((e) => e.is_anomalous).length} flagged`) : ''}
            right={<label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer select-none"><input type="checkbox" className="accent-cyan-500" checked={flaggedOnly} onChange={(e) => setFlaggedOnly(e.target.checked)} />Flagged only</label>} />
          {data && (data.linked_users.length > 0 || data.linked_ips.length > 0) && (
            <div className="flex flex-wrap items-center gap-2 px-5 py-3 border-b border-line text-xs">
              <span className="text-slate-500">Correlated via successful logins:</span>
              {data.linked_users.map((u) => <button key={u} onClick={() => setParams({ entity: u })}><Badge className="text-emerald-300 border-emerald-500/30 bg-emerald-500/10 font-mono hover:bg-emerald-500/20"><User className="size-3" />{u}</Badge></button>)}
              {data.linked_ips.map((u) => <button key={u} onClick={() => setParams({ entity: u })}><Badge className="text-cyan-300 border-cyan-500/30 bg-cyan-500/10 font-mono hover:bg-cyan-500/20"><Globe className="size-3" />{u}</Badge></button>)}
            </div>
          )}
          {!entity ? <Empty icon={GitCommitVertical} title="Choose an IP or user to build its timeline" /> : !data ? <Spinner /> : events.length === 0 ? <Empty icon={GitCommitVertical} title="No events for this entity" /> : (
            <ol className="relative px-5 py-6">
              <span className="absolute left-[calc(1.25rem+88px+11px)] top-6 bottom-6 w-px bg-gradient-to-b from-cyan-500/50 via-line-strong to-transparent hidden sm:block" />
              {events.map((e) => {
                const day = e.timestamp.slice(0, 10)
                const showDay = day !== lastDay
                lastDay = day
                const color = e.is_anomalous ? SEV_HEX[e.severity] : '#334155'
                const [lbl, lcls] = LINK_LABEL[e.link]
                return (
                  <li key={e.id}>
                    {showDay && <div className="sm:ml-[112px] mb-3 mt-1 font-mono text-[11px] uppercase tracking-widest text-slate-500">{day}</div>}
                    <div className="flex gap-3 sm:gap-0 mb-3">
                      <div className="hidden sm:block w-[88px] shrink-0 pt-2.5 text-right pr-3"><Mono className="text-xs text-slate-400">{e.timestamp.slice(11)}</Mono></div>
                      <div className="relative w-6 shrink-0 flex justify-center pt-3">
                        <span className="relative z-10 size-3 rounded-full border-2 border-ink-900" style={{ background: color, boxShadow: e.is_anomalous ? `0 0 12px ${color}` : 'none' }} />
                      </div>
                      <div className={cx('flex-1 min-w-0 rounded-lg border px-4 py-2.5 ml-2', e.is_anomalous ? 'border-line-strong bg-ink-800/60' : 'border-line bg-ink-950/30')}>
                        <div className="flex flex-wrap items-center gap-2">
                          <Mono className="sm:hidden text-xs text-slate-400">{e.timestamp.slice(11)}</Mono>
                          <Mono className={cx('text-sm font-medium', e.is_anomalous ? 'text-slate-100' : 'text-slate-400')}>{e.event_type}</Mono>
                          <StatusBadge status={e.status} />
                          {e.is_anomalous && <SeverityBadge severity={e.severity} />}
                          <Badge className={lcls}>{lbl}</Badge>
                          <Mono className="ml-auto text-[11px] text-slate-500">log #{e.id}{e.source_line ? ` · raw L${e.source_line}` : ''} · score {e.anomaly_score.toFixed(2)}</Mono>
                        </div>
                        <div className="mt-1 flex flex-wrap items-center gap-1.5 text-xs font-mono text-slate-400">
                          <span className="text-slate-300">{e.username}</span>@<span className="text-cyan-300">{e.source_ip}</span>
                          {e.destination_ip && <><ArrowRight className="size-3 text-slate-600" /><span>{e.destination_ip}</span></>}
                        </div>
                        {e.detection_reason && <div className="mt-1.5 text-xs text-amber-200/80 leading-snug">{e.detection_reason}</div>}
                      </div>
                    </div>
                  </li>
                )
              })}
            </ol>
          )}
        </Card>
      </div>
    </>
  )
}
