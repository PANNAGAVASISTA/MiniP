import { useEffect, useState } from 'react'
import { jsPDF } from 'jspdf'
import autoTable from 'jspdf-autotable'
import { FileText, FileDown, Shield, ListChecks, Gauge, Fingerprint, GitCommitVertical, AlertTriangle } from 'lucide-react'
import { api } from '../api'
import { useToast } from '../components/Toast'
import { Button, Card, CardHeader, Empty, Mono, PageHeader, SeverityBadge, Spinner, StatusBadge, cx, fmtBytes } from '../components/ui'

const METRICS = [['accuracy', 'Accuracy'], ['precision', 'Precision'], ['recall', 'Recall'], ['f1', 'F1-Score'], ['fpr', 'False Positive Rate']]

function exportPdf(r) {
  const inv = r.investigation
  const doc = new jsPDF({ unit: 'pt', format: 'a4' })
  const W = doc.internal.pageSize.getWidth()
  doc.setFillColor(11, 17, 32)
  doc.rect(0, 0, W, 86, 'F')
  doc.setTextColor(6, 182, 212); doc.setFont('helvetica', 'bold'); doc.setFontSize(18)
  doc.text('CyberGuard AI', 40, 38)
  doc.setTextColor(203, 213, 225); doc.setFont('helvetica', 'normal'); doc.setFontSize(10)
  doc.text('Investigation Report  |  Evidence-Driven Cybersecurity Investigation & Digital Forensics', 40, 56)
  doc.text(`Generated ${r.generated_at}  |  CONFIDENTIAL`, 40, 72)

  let y = 116
  doc.setTextColor(15, 23, 42); doc.setFont('helvetica', 'bold'); doc.setFontSize(14)
  const title = doc.splitTextToSize(`${inv.case_code}: ${inv.title}`, W - 80)
  doc.text(title, 40, y); y += title.length * 17
  doc.setFont('helvetica', 'normal'); doc.setFontSize(10); doc.setTextColor(71, 85, 105)
  doc.text(`Severity: ${inv.severity}    Status: ${inv.status}    Pivot entity: ${inv.entity || '-'}    Opened: ${inv.created_at}`, 40, y); y += 22

  const section = (t) => { doc.setFont('helvetica', 'bold'); doc.setFontSize(11); doc.setTextColor(8, 145, 178); doc.text(t, 40, y); y += 14; doc.setFont('helvetica', 'normal'); doc.setFontSize(10); doc.setTextColor(30, 41, 59) }
  section('1. Incident Summary')
  const sum = doc.splitTextToSize(inv.summary, W - 80)
  doc.text(sum, 40, y); y += sum.length * 13 + 10

  const table = (head, body, opts = {}) => {
    autoTable(doc, { startY: y, head: [head], body, margin: { left: 40, right: 40 }, styles: { fontSize: 8, cellPadding: 4 },
      headStyles: { fillColor: [17, 24, 39], textColor: [6, 182, 212] }, alternateRowStyles: { fillColor: [241, 245, 249] }, ...opts })
    y = doc.lastAutoTable.finalY + 20
  }
  section(`2. Correlated Timeline (${r.timeline.length} of ${r.timeline_total.toLocaleString()} events)`)
  table(['Log', 'Timestamp', 'User', 'Source IP', 'Destination', 'Event', 'Status', 'Score'],
    r.timeline.map((e) => [`#${e.id}`, e.timestamp, e.username, e.source_ip, e.destination_ip || '-', e.event_type, e.status, e.anomaly_score.toFixed(2)]))
  section('3. Flagged Events & Detection Reasons')
  table(['Log', 'Severity', 'Reason'], r.flagged_events.map((e) => [`#${e.id}`, e.severity, e.detection_reason]), { columnStyles: { 2: { cellWidth: 360 } } })
  if (r.evidence.length) {
    section('4. Preserved Evidence (SHA-256)')
    table(['Code', 'File', 'Size', 'SHA-256', 'Integrity'], r.evidence.map((e) => [e.evidence_code, e.filename, fmtBytes(e.file_size), e.sha256_hash, e.integrity_status]),
      { columnStyles: { 3: { font: 'courier', fontSize: 6.5, cellWidth: 200 } } })
  }
  section(`${r.evidence.length ? 5 : 4}. Evaluation Metrics`)
  table(['Metric', 'Value'], METRICS.map(([k, l]) => [l, r.metrics[k] ?? 'Pending (Phase 3)']))
  if (y > 700) { doc.addPage(); y = 50 }
  section(`${r.evidence.length ? 6 : 5}. Recommendations`)
  inv.recommendations.forEach((rec) => { const l = doc.splitTextToSize(`- ${rec}`, W - 90); if (y > 780) { doc.addPage(); y = 50 } doc.text(l, 48, y); y += l.length * 13 + 2 })

  const pages = doc.getNumberOfPages()
  for (let p = 1; p <= pages; p++) {
    doc.setPage(p); doc.setFontSize(8); doc.setTextColor(148, 163, 184)
    doc.text(`CyberGuard AI  |  ${inv.case_code}  |  Page ${p} of ${pages}`, 40, doc.internal.pageSize.getHeight() - 24)
  }
  doc.save(`${inv.case_code}_investigation_report.pdf`)
}

export default function Reports() {
  const toast = useToast()
  const [invs, setInvs] = useState(null)
  const [sel, setSel] = useState(null)
  const [report, setReport] = useState(null)

  useEffect(() => { api('/investigations').then((l) => { setInvs(l); if (l[0]) setSel(l.find((i) => i.severity === 'Critical')?.id ?? l[0].id) }) }, [])
  useEffect(() => { if (sel) { setReport(null); api(`/investigations/${sel}/report`).then(setReport).catch((e) => toast(e.message, 'error')) } }, [sel]) // eslint-disable-line react-hooks/exhaustive-deps

  const setStatus = async (status) => {
    const upd = await api(`/investigations/${sel}`, { method: 'PATCH', body: { status } })
    setInvs((l) => l.map((i) => (i.id === upd.id ? upd : i)))
    setReport((r) => ({ ...r, investigation: upd }))
    toast(`${upd.case_code} marked ${status}`, 'success')
  }

  const inv = report?.investigation

  return (
    <>
      <PageHeader tag="FR-07 · UC-04" title="Investigation Reports" subtitle="Preview the structured investigation report and export it as a PDF for stakeholders."
        right={report && <Button variant="primary" icon={FileDown} onClick={() => { exportPdf(report); toast('PDF report downloaded', 'success') }}>Export Investigation Report (PDF)</Button>} />
      <div className="grid grid-cols-1 lg:grid-cols-[320px_1fr] gap-4">
        <Card className="h-fit">
          <CardHeader icon={FileText} title="Investigations" subtitle="investigations table" />
          {!invs ? <Spinner /> : (
            <ul className="p-2 space-y-1">
              {invs.map((i) => (
                <li key={i.id}>
                  <button onClick={() => setSel(i.id)} className={cx('w-full text-left rounded-lg px-3 py-2.5 border transition-colors', sel === i.id ? 'border-cyan-500/40 bg-cyan-500/10' : 'border-transparent hover:bg-ink-800')}>
                    <div className="flex items-center gap-1.5 flex-wrap"><Mono className="text-[11px] text-slate-500">{i.case_code}</Mono><SeverityBadge severity={i.severity} /><StatusBadge status={i.status} /></div>
                    <div className="text-sm text-slate-300 mt-1 leading-snug">{i.title}</div>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Card>

        {!sel ? <Card><Empty icon={FileText} title="No investigations yet" /></Card> : !report ? <Card><Spinner label="Compiling report…" /></Card> : (
          <Card className="overflow-hidden fade-in">
            <div className="bg-gradient-to-r from-ink-950 to-ink-800 border-b border-line px-6 py-5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2 text-cyan-400"><Shield className="size-5" /><span className="font-semibold">CyberGuard AI</span><span className="text-slate-500 text-sm">· Investigation Report</span></div>
                <div className="flex items-center gap-2">
                  <span className="text-xs text-slate-500">Status</span>
                  <select value={inv.status} onChange={(e) => setStatus(e.target.value)} className="rounded-md border border-line-strong bg-ink-900 px-2 py-1 text-xs text-slate-200 outline-none">
                    {['Open', 'In Progress', 'Under Review', 'Closed'].map((s) => <option key={s}>{s}</option>)}
                  </select>
                </div>
              </div>
              <h2 className="mt-4 text-xl font-semibold text-slate-50"><Mono className="text-cyan-300">{inv.case_code}</Mono> {inv.title}</h2>
              <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-400">
                <span className="flex items-center gap-1.5">Severity <SeverityBadge severity={inv.severity} /></span>
                <span>Pivot entity <Mono className="text-cyan-300">{inv.entity}</Mono></span>
                <span>Opened <Mono>{inv.created_at}</Mono></span>
                <span>Generated <Mono>{report.generated_at}</Mono></span>
              </div>
            </div>

            <div className="p-6 space-y-7">
              <section>
                <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-100 mb-2"><AlertTriangle className="size-4 text-amber-400" />Incident Summary</h3>
                <p className="text-sm text-slate-300 leading-relaxed">{inv.summary}</p>
              </section>

              <section>
                <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-100 mb-2"><GitCommitVertical className="size-4 text-cyan-400" />Correlated Timeline <span className="text-slate-500 font-normal">({report.timeline.length < report.timeline_total ? `first ${report.timeline.length} of ${report.timeline_total.toLocaleString()}` : report.timeline.length} events)</span></h3>
                <div className="overflow-x-auto rounded-lg border border-line max-h-80">
                  <table className="w-full text-xs">
                    <thead className="sticky top-0 bg-ink-800 text-slate-400"><tr>{['Log', 'Timestamp', 'User', 'Source → Destination', 'Event', 'Status', 'Score'].map((h) => <th key={h} className="px-3 py-2 text-left font-medium whitespace-nowrap">{h}</th>)}</tr></thead>
                    <tbody className="divide-y divide-line font-mono">
                      {report.timeline.map((e) => (
                        <tr key={e.id} className={e.is_anomalous ? 'bg-red-500/[0.05]' : ''}>
                          <td className="px-3 py-1.5 text-slate-500">#{e.id}</td>
                          <td className="px-3 py-1.5 text-slate-400 whitespace-nowrap">{e.timestamp}</td>
                          <td className="px-3 py-1.5 text-slate-200">{e.username}</td>
                          <td className="px-3 py-1.5 text-cyan-300 whitespace-nowrap">{e.source_ip} → {e.destination_ip || '—'}</td>
                          <td className="px-3 py-1.5 text-slate-300">{e.event_type}</td>
                          <td className="px-3 py-1.5"><StatusBadge status={e.status} /></td>
                          <td className={cx('px-3 py-1.5', e.is_anomalous ? 'text-red-300' : 'text-slate-500')}>{e.anomaly_score.toFixed(2)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>

              <section>
                <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-100 mb-2"><AlertTriangle className="size-4 text-red-400" />Flagged Events <span className="text-slate-500 font-normal">({report.flagged_events.length < report.flagged_total ? `${report.flagged_events.length} of ${report.flagged_total}` : report.flagged_events.length} in this timeline)</span></h3>
                <ul className="space-y-1.5">
                  {report.flagged_events.map((e) => (
                    <li key={e.id} className="flex items-start gap-2 text-xs rounded-lg border border-line bg-ink-950/40 px-3 py-2">
                      <Mono className="text-slate-500 shrink-0">#{e.id}</Mono><SeverityBadge severity={e.severity} /><span className="text-slate-300">{e.detection_reason}</span>
                    </li>
                  ))}
                </ul>
              </section>

              {report.evidence.length > 0 && (
                <section>
                  <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-100 mb-2"><Fingerprint className="size-4 text-emerald-400" />Preserved Evidence</h3>
                  <div className="space-y-2">
                    {report.evidence.map((ev) => (
                      <div key={ev.id} className="rounded-lg border border-line bg-ink-950/40 px-3 py-2">
                        <div className="flex items-center gap-2 text-xs"><Mono className="text-cyan-300">{ev.evidence_code}</Mono><Mono className="text-slate-300">{ev.filename}</Mono><StatusBadge status={ev.integrity_status} /></div>
                        <Mono className="block text-[11px] text-emerald-300/80 break-all mt-1">{ev.sha256_hash}</Mono>
                      </div>
                    ))}
                  </div>
                </section>
              )}

              <section>
                <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-100 mb-2"><Gauge className="size-4 text-fuchsia-400" />Detection Evaluation Metrics</h3>
                <div className="grid grid-cols-2 sm:grid-cols-5 gap-2">
                  {METRICS.map(([k, l]) => (
                    <div key={k} className="rounded-lg border border-dashed border-line-strong bg-ink-950/40 p-3 text-center">
                      <div className="text-[11px] text-slate-500">{l}</div>
                      <div className="font-mono text-lg text-slate-400 mt-1">{report.metrics[k] ?? '—'}</div>
                    </div>
                  ))}
                </div>
                <p className="text-xs text-slate-500 mt-2">{report.metrics.note}</p>
              </section>

              <section>
                <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-100 mb-2"><ListChecks className="size-4 text-emerald-400" />Recommendations</h3>
                <ol className="space-y-1.5">
                  {inv.recommendations.map((r, i) => (
                    <li key={i} className="flex gap-2.5 text-sm text-slate-300"><span className="grid place-items-center size-5 shrink-0 rounded-full bg-emerald-500/15 text-emerald-300 font-mono text-[11px]">{i + 1}</span>{r}</li>
                  ))}
                </ol>
              </section>
            </div>
          </Card>
        )}
      </div>
    </>
  )
}
