import { useEffect, useRef, useState } from 'react'
import { Vault, ShieldCheck, ShieldX, FlaskConical, RotateCcw, Fingerprint, UploadCloud, X, Lock } from 'lucide-react'
import { api } from '../api'
import { useToast } from '../components/Toast'
import { Button, Card, CardHeader, Mono, PageHeader, Spinner, StatusBadge, cx, fmtBytes } from '../components/ui'

function HashDiff({ a, b }) {
  return (
    <span className="font-mono text-xs break-all leading-relaxed">
      {b.split('').map((ch, i) => <span key={i} className={ch === a[i] ? 'text-slate-300' : 'text-red-400 bg-red-500/20'}>{ch}</span>)}
    </span>
  )
}

export default function EvidenceVault() {
  const toast = useToast()
  const fileRef = useRef(null)
  const [items, setItems] = useState(null)
  const [busy, setBusy] = useState({})
  const [result, setResult] = useState(null)

  const load = () => api('/evidence').then(setItems).catch((e) => toast(e.message, 'error'))
  useEffect(() => { load() }, []) // eslint-disable-line react-hooks/exhaustive-deps

  const run = async (id, action) => {
    setBusy((b) => ({ ...b, [id]: action }))
    try {
      const res = await api(`/evidence/${id}/${action}`, { method: 'POST' })
      if (action === 'verify') {
        setResult(res)
        toast(res.message, res.match ? 'success' : 'error', res.evidence.evidence_code)
      } else if (action === 'tamper') {
        toast(res.message, 'info', 'Tamper simulated')
      } else {
        toast('Original file restored from the preserved copy. Verify again to confirm.', 'info', 'Restored')
      }
      await load()
    } catch (e) { toast(e.message, 'error') } finally { setBusy((b) => ({ ...b, [id]: null })) }
  }

  const collect = async (f) => {
    if (!f) return
    const fd = new FormData()
    fd.append('file', f)
    setBusy((b) => ({ ...b, upload: true }))
    try {
      const ev = await api('/evidence/upload', { method: 'POST', form: fd })
      toast(`SHA-256 ${ev.sha256_hash.slice(0, 16)}…`, 'success', `${ev.evidence_code} preserved`)
      load()
    } catch (e) { toast(e.message, 'error') } finally { setBusy((b) => ({ ...b, upload: false })); fileRef.current.value = '' }
  }

  return (
    <>
      <PageHeader tag="FR-05 · FR-06 · UC-03" title="Digital Evidence Vault" subtitle="Evidence files are hashed with SHA-256 at collection. Verification recomputes the digest on the server (hashlib.sha256) and compares it with the stored value."
        right={<>
          <input ref={fileRef} type="file" className="hidden" onChange={(e) => collect(e.target.files[0])} />
          <Button variant="success" icon={UploadCloud} loading={busy.upload} onClick={() => fileRef.current.click()}>Collect New Evidence</Button>
        </>} />

      {result && (
        <Card className={cx('mb-4 fade-in', result.match ? 'border-emerald-500/40' : 'border-red-500/50')}>
          <div className={cx('flex items-start gap-4 p-5', result.match ? 'bg-emerald-500/[0.06]' : 'bg-red-500/[0.08]')}>
            <div className={cx('grid place-items-center size-12 rounded-xl border shrink-0', result.match ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300' : 'border-red-500/50 bg-red-500/15 text-red-300')}>
              {result.match ? <ShieldCheck className="size-6" /> : <ShieldX className="size-6" />}
            </div>
            <div className="flex-1 min-w-0">
              <div className={cx('text-lg font-semibold', result.match ? 'text-emerald-300' : 'text-red-300')}>{result.message}</div>
              <div className="text-xs text-slate-400 mt-0.5"><Mono>{result.evidence.evidence_code}</Mono> · <Mono>{result.evidence.filename}</Mono> · verified {result.evidence.last_verified_at}</div>
              <div className="mt-3 grid gap-2">
                <div className="rounded-lg border border-line bg-ink-950/60 px-3 py-2">
                  <div className="text-[10px] uppercase tracking-widest text-slate-500 mb-1">Stored hash (at collection)</div>
                  <Mono className="text-xs text-slate-300 break-all">{result.stored_hash}</Mono>
                </div>
                <div className="rounded-lg border border-line bg-ink-950/60 px-3 py-2">
                  <div className="text-[10px] uppercase tracking-widest text-slate-500 mb-1">Recomputed hash (now)</div>
                  {result.computed_hash ? <HashDiff a={result.stored_hash} b={result.computed_hash} /> : <span className="text-xs text-red-300">file not found</span>}
                </div>
              </div>
            </div>
            <button onClick={() => setResult(null)} className="text-slate-500 hover:text-slate-300" aria-label="Close"><X className="size-4" /></button>
          </div>
        </Card>
      )}

      <Card>
        <CardHeader icon={Vault} title="Preserved evidence" subtitle={items ? `${items.length} items · ${items.filter((i) => i.integrity_status === 'VERIFIED').length} verified` : ''} />
        {!items ? <Spinner /> : (
          <div className="divide-y divide-line">
            {items.map((ev) => (
              <div key={ev.id} className={cx('px-5 py-4 grid gap-3 lg:grid-cols-[minmax(220px,1fr)_minmax(320px,2fr)_auto] items-center', ev.integrity_status === 'TAMPERED' && 'bg-red-500/[0.05]')}>
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <Lock className="size-3.5 text-slate-500" />
                    <Mono className="text-xs text-cyan-300">{ev.evidence_code}</Mono>
                    <StatusBadge status={ev.integrity_status} />
                    {ev.can_tamper && <span className="text-[10px] font-mono uppercase tracking-wider text-amber-400/80">demo item</span>}
                  </div>
                  <Mono className="block text-sm text-slate-200 mt-1 truncate" title={ev.filename}>{ev.filename}</Mono>
                  <div className="text-xs text-slate-500 mt-0.5">{fmtBytes(ev.file_size)} · collected by {ev.collected_by} · <Mono>{ev.collected_at}</Mono></div>
                </div>
                <div className="rounded-lg border border-line bg-ink-950/60 px-3 py-2 min-w-0">
                  <div className="flex items-center gap-1.5 text-[10px] uppercase tracking-widest text-slate-500 mb-1"><Fingerprint className="size-3" />SHA-256</div>
                  <Mono className="text-xs text-emerald-300/90 break-all leading-relaxed">{ev.sha256_hash}</Mono>
                  <div className="text-[11px] text-slate-500 mt-1">Last verified: <Mono>{ev.last_verified_at || 'never'}</Mono></div>
                </div>
                <div className="flex flex-wrap lg:flex-col gap-2 lg:w-40">
                  <Button size="sm" variant="primary" icon={ShieldCheck} loading={busy[ev.id] === 'verify'} onClick={() => run(ev.id, 'verify')}>Verify Integrity</Button>
                  {ev.can_tamper && <Button size="sm" variant="danger" icon={FlaskConical} loading={busy[ev.id] === 'tamper'} onClick={() => run(ev.id, 'tamper')}>Simulate Tamper</Button>}
                  {ev.can_tamper && <Button size="sm" icon={RotateCcw} loading={busy[ev.id] === 'restore'} onClick={() => run(ev.id, 'restore')}>Restore Original</Button>}
                </div>
              </div>
            ))}
          </div>
        )}
      </Card>
      <p className="mt-3 text-xs text-slate-500">Demo flow: on <Mono>{items?.find((i) => i.can_tamper)?.evidence_code || 'the demo item'}</Mono> click <b>Verify Integrity</b> (match), then <b>Simulate Tamper</b> (appends a line to the file on disk), then <b>Verify Integrity</b> again to see the mismatch. <b>Restore Original</b> resets the demo.</p>
    </>
  )
}
