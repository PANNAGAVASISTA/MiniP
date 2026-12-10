import { useEffect, useState } from 'react'
import { Database, FolderOpen, ExternalLink, FileArchive, FileText, FileSpreadsheet, FlaskConical } from 'lucide-react'
import { api } from '../api'
import { Badge, Card, CardHeader, Mono, Spinner, fmtBytes } from './ui'

function PathRow({ icon: Icon, label, f }) {
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
      <span className="flex items-center gap-1.5 w-24 shrink-0 text-slate-500"><Icon className="size-3.5" />{label}</span>
      <Mono className="text-slate-200 break-all">{f.path}</Mono>
      <span className="text-slate-500">{f.exists ? fmtBytes(f.size) : 'missing'}</span>
    </div>
  )
}

export default function DatasetsCard() {
  const [d, setD] = useState(null)
  useEffect(() => { api('/datasets').then(setD).catch(() => {}) }, [])
  return (
    <Card>
      <CardHeader icon={Database} title="Real datasets in use" subtitle="Public, real-world security logs; no synthetic events"
        right={d && <Badge className="text-emerald-300 border-emerald-500/30 bg-emerald-500/10">{d.source.license}</Badge>} />
      {!d ? <Spinner /> : (
        <div className="p-5 space-y-5">
          <div className="text-sm text-slate-300">
            <b className="text-slate-100">{d.source.name}</b>
            <div className="text-xs text-slate-500 mt-0.5">{d.source.authors} ·{' '}
              <a href={d.source.url} target="_blank" rel="noreferrer" className="text-cyan-400 hover:underline inline-flex items-center gap-1">{d.source.url}<ExternalLink className="size-3" /></a>
            </div>
          </div>
          {d.datasets.map((ds) => (
            <div key={ds.key} className="rounded-lg border border-line bg-ink-950/50 p-4 space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-sm font-semibold text-slate-100">{ds.title}</span>
                <Badge className="text-cyan-300 border-cyan-500/30 bg-cyan-500/10">{ds.source_type}</Badge>
                <Mono className="text-xs text-emerald-300">{ds.events_loaded.toLocaleString()} events loaded</Mono>
              </div>
              <p className="text-xs text-slate-400 leading-relaxed">{ds.description}</p>
              <div className="space-y-1.5 pt-1">
                <PathRow icon={FileArchive} label="Archive" f={ds.archive} />
                <PathRow icon={FileText} label="Raw log" f={ds.raw} />
                <PathRow icon={FileSpreadsheet} label="Processed" f={ds.processed} />
              </div>
              <p className="text-[11px] text-slate-500">{ds.year_note}</p>
            </div>
          ))}
          <div className="rounded-lg border border-amber-500/30 bg-amber-500/5 p-4 space-y-1.5">
            <div className="flex items-center gap-2 text-sm font-semibold text-amber-300"><FlaskConical className="size-4" />Held-out upload sample (real, not pre-loaded)</div>
            <PathRow icon={FileSpreadsheet} label="File" f={d.holdout} />
            <p className="text-xs text-slate-400">OpenSSH events from <Mono>{d.holdout.window[0]}</Mono> to <Mono>{d.holdout.window[1]}</Mono>, held back from the initial import so a live upload can trigger detection.</p>
          </div>
          <div className="flex items-center gap-2 text-xs text-slate-500"><FolderOpen className="size-3.5" />Converter (raw → CSV schema): <Mono className="text-slate-300">{d.converter}</Mono></div>
        </div>
      )}
    </Card>
  )
}
