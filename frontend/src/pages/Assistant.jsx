import { useEffect, useRef, useState } from 'react'
import { Bot, Send, User, Sparkles, FileSearch, Fingerprint, Briefcase, Database } from 'lucide-react'
import { api } from '../api'
import { Badge, Button, Card, CardHeader, Markdown, Mono, PageHeader, SeverityBadge, StatusBadge, cx } from '../components/ui'

const BASE_SUGGESTED = [
  'Summarise the brute-force attack',
  'Which IPs probed the server?',
  'Verify the evidence hashes',
  'Was any data exfiltrated?',
  'What should we do next?',
]

const WELCOME = {
  role: 'assistant',
  answer: "**CyberGuard Investigation Assistant online.**\n\nI retrieve stored log records, evidence hashes and case files from the local SQLite store and answer with citations to the exact log IDs and SHA-256 digests I used.\n\nPick a case on the left or try a suggested question below.",
  citations: [],
}

export default function Assistant() {
  const [messages, setMessages] = useState([WELCOME])
  const [input, setInput] = useState('')
  const [busy, setBusy] = useState(false)
  const [invs, setInvs] = useState([])
  const endRef = useRef(null)

  useEffect(() => { api('/investigations').then(setInvs).catch(() => {}) }, [])
  const SUGGESTED = [...BASE_SUGGESTED.slice(0, 1), ...invs.slice(0, 2).map((i) => `Investigate ${i.entity}`), ...BASE_SUGGESTED.slice(1)]
  useEffect(() => { endRef.current?.scrollIntoView({ behavior: 'smooth' }) }, [messages, busy])

  const send = async (text) => {
    const msg = (text ?? input).trim()
    if (!msg || busy) return
    setInput('')
    setMessages((m) => [...m, { role: 'user', answer: msg }])
    setBusy(true)
    const started = Date.now()
    try {
      const res = await api('/assistant/chat', { method: 'POST', body: { message: msg } })
      await new Promise((r) => setTimeout(r, Math.max(0, 700 - (Date.now() - started))))
      setMessages((m) => [...m, { role: 'assistant', ...res }])
    } catch (e) {
      setMessages((m) => [...m, { role: 'assistant', answer: `**Error:** ${e.message}`, citations: [] }])
    } finally { setBusy(false) }
  }

  return (
    <>
      <PageHeader tag="FR-08 · UC-06" title="AI Investigation Assistant" subtitle="Retrieval-augmented Q&A over stored logs, evidence and case files. Phase 1 uses a retrieval + template stub in place of the Gemini RAG pipeline." />
      <div className="grid grid-cols-1 lg:grid-cols-[320px_1fr] gap-4 lg:h-[calc(100vh-13rem)] lg:min-h-[560px]">
        <Card className="flex flex-col min-h-0">
          <CardHeader icon={Briefcase} title="Case context" subtitle="Click a case to query it" />
          <ul className="flex-1 overflow-y-auto divide-y divide-line">
            {invs.map((i) => (
              <li key={i.id}>
                <button onClick={() => send(`Investigate ${i.entity}`)} className="w-full text-left px-4 py-3 hover:bg-ink-800/50 transition-colors">
                  <div className="flex items-center gap-1.5 flex-wrap"><Mono className="text-[11px] text-slate-500">{i.case_code}</Mono><SeverityBadge severity={i.severity} /><StatusBadge status={i.status} /></div>
                  <div className="text-sm text-slate-300 mt-1 leading-snug">{i.title}</div>
                  <Mono className="text-[11px] text-cyan-400/80">pivot: {i.entity}</Mono>
                </button>
              </li>
            ))}
          </ul>
          <div className="border-t border-line p-4 space-y-2 text-xs text-slate-500">
            <div className="flex items-center gap-2"><Database className="size-3.5 text-cyan-400" />Retrieval source: SQLite (security_events, evidence_vault, investigations)</div>
            <div className="flex items-center gap-2"><Sparkles className="size-3.5 text-fuchsia-400" />Generator: mock RAG stub (Gemini in Phase 4)</div>
          </div>
        </Card>

        <Card className="flex flex-col min-h-[520px] lg:min-h-0">
          <CardHeader icon={Bot} title="Investigation chat" subtitle="Answers cite log IDs (#) and evidence SHA-256 hashes"
            right={<Badge className="text-emerald-300 border-emerald-500/30 bg-emerald-500/10"><span className="size-1.5 rounded-full bg-emerald-400" />Context loaded</Badge>} />
          <div className="flex-1 overflow-y-auto px-5 py-5 space-y-5">
            {messages.map((m, i) => (
              <div key={i} className={cx('flex gap-3 fade-in', m.role === 'user' && 'flex-row-reverse')}>
                <div className={cx('grid place-items-center size-8 rounded-lg border shrink-0', m.role === 'user' ? 'border-line-strong bg-ink-800 text-slate-300' : 'border-cyan-500/40 bg-cyan-500/10 text-cyan-300')}>
                  {m.role === 'user' ? <User className="size-4" /> : <Bot className="size-4" />}
                </div>
                <div className={cx('max-w-[85%] min-w-0 rounded-xl border px-4 py-3', m.role === 'user' ? 'border-cyan-500/30 bg-cyan-500/10 text-slate-100 text-sm' : 'border-line bg-ink-950/60')}>
                  {m.role === 'user' ? m.answer : <Markdown text={m.answer} />}
                  {m.citations?.length > 0 && (
                    <div className="mt-3 pt-3 border-t border-line">
                      <div className="text-[10px] uppercase tracking-widest text-slate-500 mb-2">Sources retrieved ({m.citations.length})</div>
                      <div className="flex flex-wrap gap-1.5">
                        {m.citations.map((c, j) => (
                          <span key={j} title={c.detail} className={cx('inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 font-mono text-[11px]',
                            c.kind === 'log' ? 'border-cyan-500/30 bg-cyan-500/10 text-cyan-300' : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300')}>
                            {c.kind === 'log' ? <FileSearch className="size-3" /> : <Fingerprint className="size-3" />}
                            {c.ref}{c.kind === 'evidence' && <span className="text-emerald-400/60">·{c.detail.slice(0, 10)}…</span>}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}
                  {m.model && <div className="mt-2 text-[10px] font-mono text-slate-600">{m.model}</div>}
                </div>
              </div>
            ))}
            {busy && (
              <div className="flex gap-3">
                <div className="grid place-items-center size-8 rounded-lg border border-cyan-500/40 bg-cyan-500/10 text-cyan-300"><Bot className="size-4" /></div>
                <div className="rounded-xl border border-line bg-ink-950/60 px-4 py-3 text-xs text-slate-400 flex items-center gap-2">
                  <span className="flex gap-1">{[0, 1, 2].map((d) => <span key={d} className="size-1.5 rounded-full bg-cyan-400 animate-bounce" style={{ animationDelay: `${d * 120}ms` }} />)}</span>
                  Retrieving logs and evidence…
                </div>
              </div>
            )}
            <div ref={endRef} />
          </div>
          <div className="border-t border-line p-4">
            <div className="flex flex-wrap gap-1.5 mb-3">
              {SUGGESTED.map((s) => <button key={s} disabled={busy} onClick={() => send(s)} className="rounded-full border border-line-strong px-2.5 py-1 text-xs text-slate-400 hover:border-cyan-500/50 hover:text-cyan-300 disabled:opacity-50">{s}</button>)}
            </div>
            <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); send() }}>
              <input value={input} onChange={(e) => setInput(e.target.value)} placeholder="Ask about an IP, user, incident or evidence item…"
                className="flex-1 rounded-lg border border-line-strong bg-ink-950/60 px-3.5 py-2.5 text-sm text-slate-100 outline-none focus:border-cyan-500/60 placeholder:text-slate-600" />
              <Button type="submit" variant="primary" icon={Send} loading={busy} disabled={!input.trim()}>Send</Button>
            </form>
          </div>
        </Card>
      </div>
    </>
  )
}
