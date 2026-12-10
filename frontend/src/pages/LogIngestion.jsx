import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { UploadCloud, Download, FileText, CheckCircle2, XCircle, ShieldAlert, Database, Files, Siren, X } from 'lucide-react'
import { api, downloadSample } from '../api'
import { useToast } from '../components/Toast'
import { Button, Card, CardHeader, Mono, PageHeader, StatusBadge, cx, fmtBytes } from '../components/ui'
import DatasetsCard from '../components/DatasetsCard'

const REQUIRED = ['timestamp', 'source_ip', 'username', 'event_type', 'status']

function splitCsvLine(line) {
  return line.split(',').map((s) => s.trim().replace(/^"|"$/g, '').toLowerCase())
}

export default function LogIngestion() {
  const toast = useToast()
  const inputRef = useRef(null)
  const [file, setFile] = useState(null)
  const [preview, setPreview] = useState(null)
  const [sourceType, setSourceType] = useState('System')
  const [drag, setDrag] = useState(false)
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState(null)
  const [files, setFiles] = useState([])

  const loadFiles = () => api('/logs/files').then(setFiles).catch(() => {})
  useEffect(() => { loadFiles() }, [])

  const pick = async (f) => {
    if (!f) return
    setResult(null)
    setFile(f)
    const text = await f.slice(0, 64 * 1024).text()
    const lines = text.replace(/^﻿/, '').split(/\r?\n/).filter(Boolean)
    const header = splitCsvLine(lines[0] || '')
    setPreview({ header, rows: lines.slice(1, 6).map((l) => l.split(',')), missing: REQUIRED.filter((c) => !header.includes(c)) })
  }

  const upload = async () => {
    const fd = new FormData()
    fd.append('file', file)
    fd.append('source_type', sourceType)
    setBusy(true)
    try {
      const res = await api('/logs/upload', { method: 'POST', form: fd })
      setResult(res)
      toast(`${res.inserted} records parsed and stored in SQLite. ${res.flagged} flagged.`, 'success', `Ingested ${res.log_file.filename}`)
      if (res.brute_force_incidents.length) {
        toast(`${res.brute_force_incidents.length} brute force → successful login pattern(s); Critical investigation opened and evidence preserved.`, 'error', 'Rule R-01 triggered')
      }
      if (res.campaign_count) toast(`${res.campaign_count} source IP(s) exceeded 20 failed attempts / 10 min.`, 'error', 'Rule R-02 brute-force campaign')
      loadFiles()
    } catch (e) {
      toast(e.message, 'error', 'Validation failed')
    } finally { setBusy(false) }
  }

  const reset = () => { setFile(null); setPreview(null); setResult(null); if (inputRef.current) inputRef.current.value = '' }
  const valid = preview && preview.missing.length === 0

  return (
    <>
      <PageHeader tag="FR-02 · UC-01" title="Log Ingestion" subtitle="Upload System, Network or User activity logs as CSV. Columns are validated, rows parsed into SQLite, and the detection engine runs on ingest."
        right={<Button icon={Download} onClick={downloadSample}>Download Sample Security Log CSV (real Loghub excerpt)</Button>} />

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <Card className="xl:col-span-2">
          <CardHeader icon={UploadCloud} title="Upload log file" subtitle="Accepted: .csv / .log / .txt (comma-separated, header row required, max 64 MB)" />
          <div className="p-5 space-y-4">
            <div
              onDragOver={(e) => { e.preventDefault(); setDrag(true) }} onDragLeave={() => setDrag(false)}
              onDrop={(e) => { e.preventDefault(); setDrag(false); pick(e.dataTransfer.files[0]) }}
              onClick={() => inputRef.current?.click()}
              className={cx('relative cursor-pointer rounded-xl border-2 border-dashed px-6 py-10 text-center transition-colors overflow-hidden',
                drag ? 'border-cyan-400 bg-cyan-500/10' : 'border-line-strong hover:border-cyan-500/50 bg-ink-950/40')}>
              {busy && <div className="absolute inset-x-0 top-0 h-0.5 bg-ink-800"><div className="h-full w-1/4 bg-cyan-400 scanline" /></div>}
              <input ref={inputRef} type="file" accept=".csv,.log,.txt" className="hidden" onChange={(e) => pick(e.target.files[0])} />
              <UploadCloud className={cx('size-10 mx-auto', drag ? 'text-cyan-300' : 'text-slate-500')} />
              <div className="mt-3 text-sm text-slate-200">Drag &amp; drop a log file here, or <span className="text-cyan-400">browse</span></div>
              <div className="mt-1 text-xs text-slate-500">Required columns: <Mono>{REQUIRED.join(', ')}</Mono> · optional <Mono>destination_ip</Mono></div>
            </div>

            {file && preview && (
              <div className="rounded-xl border border-line bg-ink-950/50 fade-in">
                <div className="flex flex-wrap items-center gap-3 px-4 py-3 border-b border-line">
                  <FileText className="size-4 text-cyan-400" />
                  <Mono className="text-sm text-slate-200">{file.name}</Mono>
                  <span className="text-xs text-slate-500">{fmtBytes(file.size)}</span>
                  <button onClick={reset} className="ml-auto text-slate-500 hover:text-slate-300" aria-label="Remove file"><X className="size-4" /></button>
                </div>
                <div className="px-4 py-3">
                  <div className="text-xs text-slate-400 mb-2">Column validation</div>
                  <div className="flex flex-wrap gap-2">
                    {REQUIRED.map((c) => {
                      const ok = preview.header.includes(c)
                      return (
                        <span key={c} className={cx('inline-flex items-center gap-1.5 rounded-md border px-2 py-1 font-mono text-xs',
                          ok ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300' : 'border-red-500/40 bg-red-500/10 text-red-300')}>
                          {ok ? <CheckCircle2 className="size-3.5" /> : <XCircle className="size-3.5" />}{c}
                        </span>
                      )
                    })}
                  </div>
                  {preview.missing.length > 0 && <div className="mt-3 text-sm text-red-300">Missing required column(s): <Mono>{preview.missing.join(', ')}</Mono>. Upload is blocked.</div>}
                  {preview.rows.length > 0 && (
                    <div className="mt-4 overflow-x-auto rounded-lg border border-line">
                      <table className="w-full text-xs font-mono">
                        <thead className="bg-ink-800/60 text-slate-400"><tr>{preview.header.map((h) => <th key={h} className="px-3 py-1.5 text-left font-medium whitespace-nowrap">{h}</th>)}</tr></thead>
                        <tbody className="divide-y divide-line">{preview.rows.map((r, i) => <tr key={i}>{r.map((c, j) => <td key={j} className="px-3 py-1.5 text-slate-300 whitespace-nowrap">{c}</td>)}</tr>)}</tbody>
                      </table>
                    </div>
                  )}
                </div>
                <div className="flex flex-wrap items-center gap-3 px-4 py-3 border-t border-line">
                  <label className="text-xs text-slate-400">Source type</label>
                  <select value={sourceType} onChange={(e) => setSourceType(e.target.value)} className="rounded-lg border border-line-strong bg-ink-900 px-2.5 py-1.5 text-sm text-slate-200 outline-none focus:border-cyan-500/60">
                    {['System', 'Network', 'User'].map((s) => <option key={s}>{s}</option>)}
                  </select>
                  <Button variant="primary" className="ml-auto" icon={Database} loading={busy} disabled={!valid} onClick={upload}>Parse &amp; Ingest</Button>
                </div>
              </div>
            )}
          </div>
        </Card>

        <Card>
          <CardHeader icon={ShieldAlert} title="Ingestion pipeline" subtitle="What happens on upload" />
          <ol className="p-5 space-y-4 text-sm">
            {[
              ['Validate', 'Header checked for the 5 required columns; malformed rows (bad IP / timestamp / status) are skipped and reported.'],
              ['Parse & store', 'Rows normalised (status → SUCCESS/FAILED, ISO timestamps) and inserted into security_events.'],
              ['Rules R-01 / R-02', 'R-01: 5+ failed logins for an account within 30 min, then a success (opens a Critical case). R-02: 20+ failed attempts from one IP within 10 min (brute-force campaign).'],
              ['Anomaly score', 'Each event receives an Isolation-Forest-style score (mocked in Phase 1) from burst rate, per-IP failure volume, invalid-user/recon indicators, success-after-failure and time features.'],
            ].map(([t, d], i) => (
              <li key={t} className="flex gap-3">
                <span className="grid place-items-center size-6 shrink-0 rounded-full border border-cyan-500/40 bg-cyan-500/10 font-mono text-xs text-cyan-300">{i + 1}</span>
                <div><div className="font-medium text-slate-200">{t}</div><div className="text-xs text-slate-500 mt-0.5 leading-relaxed">{d}</div></div>
              </li>
            ))}
          </ol>
        </Card>
      </div>

      {result && (
        <Card className="mt-4 fade-in border-cyan-500/30">
          <CardHeader icon={CheckCircle2} title={`Ingestion result: ${result.log_file.filename}`} subtitle={`Log file #${result.log_file.id} · ${result.log_file.source_type} · uploaded by ${result.log_file.uploaded_by}`} />
          <div className="p-5 grid grid-cols-2 md:grid-cols-4 gap-3">
            {[['Records stored', result.inserted, 'text-cyan-300'], ['Flagged anomalies', result.flagged, 'text-red-300'], ['R-01 compromises', result.brute_force_incidents.length, 'text-orange-300'], ['R-02 campaigns', result.campaign_count, 'text-amber-300']].map(([l, v, c]) => (
              <div key={l} className="rounded-lg border border-line bg-ink-950/50 p-3"><div className="text-xs text-slate-500">{l}</div><div className={cx('text-2xl font-mono font-semibold mt-1', c)}>{v.toLocaleString()}</div></div>
            ))}
          </div>
          {result.brute_force_incidents.map((inc, i) => (
            <div key={i} className="mx-5 mb-4 rounded-lg border border-red-500/40 bg-red-500/10 p-4">
              <div className="flex items-center gap-2 text-sm font-semibold text-red-300"><Siren className="size-4" />Brute Force Followed by Successful Login (Rule R-01)</div>
              <div className="mt-1 text-sm text-slate-300"><Mono>{inc.failed_count}</Mono> failed logins for <Mono className="text-slate-100">{inc.username}</Mono> from <Mono className="text-cyan-300">{inc.source_ip}</Mono>, followed by SUCCESS at <Mono>{inc.success_at}</Mono>.</div>
              <div className="mt-1 text-xs text-slate-400">Log IDs: <Mono>{inc.event_ids.map((x) => `#${x}`).join(', ')}</Mono></div>
              <Link to={`/timeline?entity=${encodeURIComponent(inc.source_ip)}`} className="inline-block mt-2 text-xs text-cyan-400 hover:text-cyan-300">Open correlated timeline →</Link>
            </div>
          ))}
          {result.skipped_rows.length > 0 && <div className="mx-5 mb-5 text-xs text-amber-300 font-mono">{result.skipped_rows.join(' · ')}</div>}
        </Card>
      )}

      <div className="mt-4"><DatasetsCard /></div>

      <Card className="mt-4">
        <CardHeader icon={Files} title="Ingested log files" subtitle="log_files table" />
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="text-xs text-slate-500 border-b border-line"><tr>{['ID', 'Filename', 'Source', 'Records', 'Uploaded by', 'Uploaded at', 'Status'].map((h) => <th key={h} className="px-5 py-2.5 text-left font-medium">{h}</th>)}</tr></thead>
            <tbody className="divide-y divide-line">
              {files.map((f) => (
                <tr key={f.id} className="hover:bg-ink-800/40">
                  <td className="px-5 py-2.5"><Mono className="text-slate-500">#{f.id}</Mono></td>
                  <td className="px-5 py-2.5"><Mono className="text-slate-200">{f.filename}</Mono></td>
                  <td className="px-5 py-2.5 text-slate-400">{f.source_type}</td>
                  <td className="px-5 py-2.5"><Mono className="text-cyan-300">{f.record_count.toLocaleString()}</Mono></td>
                  <td className="px-5 py-2.5 text-slate-400">{f.uploaded_by}</td>
                  <td className="px-5 py-2.5"><Mono className="text-xs text-slate-400">{f.uploaded_at}</Mono></td>
                  <td className="px-5 py-2.5"><StatusBadge status={f.status} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </>
  )
}
