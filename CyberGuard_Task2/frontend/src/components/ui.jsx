import { Loader2 } from 'lucide-react'

export const cx = (...c) => c.filter(Boolean).join(' ')

export function Card({ className, children, ...rest }) {
  return <div className={cx('rounded-xl border border-line bg-ink-900/80', className)} {...rest}>{children}</div>
}

export function CardHeader({ title, subtitle, icon: Icon, right }) {
  return (
    <div className="flex items-start justify-between gap-3 px-5 pt-4 pb-3 border-b border-line">
      <div className="flex items-center gap-2.5 min-w-0">
        {Icon && <Icon className="size-4 text-cyan-400 shrink-0" />}
        <div className="min-w-0">
          <h3 className="text-sm font-semibold text-slate-100 truncate">{title}</h3>
          {subtitle && <p className="text-xs text-slate-500 mt-0.5">{subtitle}</p>}
        </div>
      </div>
      {right}
    </div>
  )
}

export function PageHeader({ title, subtitle, tag, right }) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-4 mb-6">
      <div>
        {tag && <div className="font-mono text-[11px] tracking-widest text-cyan-400/80 uppercase mb-1">{tag}</div>}
        <h1 className="text-2xl font-semibold text-slate-50 tracking-tight">{title}</h1>
        {subtitle && <p className="text-sm text-slate-400 mt-1 max-w-3xl">{subtitle}</p>}
      </div>
      {right && <div className="flex flex-wrap gap-2">{right}</div>}
    </div>
  )
}

const BTN = {
  primary: 'bg-cyan-500 text-ink-950 hover:bg-cyan-400 font-semibold',
  success: 'bg-emerald-500 text-ink-950 hover:bg-emerald-400 font-semibold',
  ghost: 'border border-line-strong text-slate-300 hover:border-cyan-500/50 hover:text-cyan-300 bg-ink-800/40',
  danger: 'border border-red-500/40 text-red-300 hover:bg-red-500/10',
  warn: 'border border-amber-500/40 text-amber-300 hover:bg-amber-500/10',
}

export function Button({ variant = 'ghost', className, loading, icon: Icon, children, size = 'md', ...rest }) {
  return (
    <button
      className={cx('inline-flex items-center justify-center gap-2 rounded-lg transition-colors disabled:opacity-50 disabled:cursor-not-allowed',
        size === 'sm' ? 'text-xs px-2.5 py-1.5' : 'text-sm px-3.5 py-2', BTN[variant], className)}
      disabled={loading || rest.disabled}
      {...rest}
    >
      {loading ? <Loader2 className="size-4 animate-spin" /> : Icon && <Icon className={size === 'sm' ? 'size-3.5' : 'size-4'} />}
      {children}
    </button>
  )
}

const SEV = {
  Critical: 'text-red-300 bg-red-500/15 border-red-500/40',
  High: 'text-orange-300 bg-orange-500/15 border-orange-500/40',
  Medium: 'text-amber-300 bg-amber-500/15 border-amber-500/40',
  Low: 'text-sky-300 bg-sky-500/10 border-sky-500/30',
}
export const SEV_HEX = { Critical: '#ef4444', High: '#f97316', Medium: '#f59e0b', Low: '#38bdf8' }

export function Badge({ className, children }) {
  return <span className={cx('inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-medium whitespace-nowrap', className)}>{children}</span>
}

export const SeverityBadge = ({ severity }) => severity ? <Badge className={SEV[severity]}>{severity}</Badge> : <span className="text-slate-600">—</span>

export function StatusBadge({ status }) {
  const map = {
    SUCCESS: 'text-emerald-300 bg-emerald-500/10 border-emerald-500/30',
    FAILED: 'text-red-300 bg-red-500/10 border-red-500/30',
    VERIFIED: 'text-emerald-300 bg-emerald-500/10 border-emerald-500/30',
    TAMPERED: 'text-red-300 bg-red-500/15 border-red-500/40',
    PARSED: 'text-cyan-300 bg-cyan-500/10 border-cyan-500/30',
    Open: 'text-red-300 bg-red-500/10 border-red-500/30',
    'In Progress': 'text-amber-300 bg-amber-500/10 border-amber-500/30',
    'Under Review': 'text-sky-300 bg-sky-500/10 border-sky-500/30',
    Closed: 'text-slate-400 bg-slate-500/10 border-slate-500/30',
  }
  return <Badge className={map[status] || 'text-slate-300 border-line-strong'}>{status}</Badge>
}

export const Mono = ({ className, children, ...rest }) => <span className={cx('font-mono', className)} {...rest}>{children}</span>

export function ScoreBar({ score }) {
  const color = score >= 0.9 ? 'bg-red-500' : score >= 0.75 ? 'bg-orange-500' : score >= 0.5 ? 'bg-amber-500' : 'bg-slate-500'
  return (
    <div className="flex items-center gap-2 min-w-24">
      <div className="h-1.5 flex-1 rounded-full bg-ink-800 overflow-hidden"><div className={cx('h-full rounded-full', color)} style={{ width: `${score * 100}%` }} /></div>
      <Mono className="text-xs text-slate-300 w-9 text-right">{score.toFixed(2)}</Mono>
    </div>
  )
}

export function Spinner({ label = 'Loading…' }) {
  return <div className="flex items-center justify-center gap-2 py-16 text-sm text-slate-500"><Loader2 className="size-4 animate-spin text-cyan-400" />{label}</div>
}

export function Empty({ icon: Icon, title, hint }) {
  return (
    <div className="flex flex-col items-center justify-center text-center py-14 px-6">
      {Icon && <Icon className="size-8 text-slate-600 mb-3" />}
      <div className="text-sm text-slate-300">{title}</div>
      {hint && <div className="text-xs text-slate-500 mt-1 max-w-sm">{hint}</div>}
    </div>
  )
}

export const fmtBytes = (n) => n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(2)} MB`

/** Minimal markdown: **bold**, `code`, *italic*, "- " bullets, blank-line paragraphs. */
export function Markdown({ text }) {
  const inline = (s, key) => {
    const parts = s.split(/(\*\*[^*]+\*\*|`[^`]+`|\*[^*]+\*)/g)
    return parts.map((p, i) => {
      if (p.startsWith('**')) return <strong key={`${key}-${i}`} className="text-slate-100 font-semibold">{p.slice(2, -2)}</strong>
      if (p.startsWith('`')) return <code key={`${key}-${i}`} className="font-mono text-[12px] text-cyan-300 bg-cyan-500/10 rounded px-1 py-px break-all">{p.slice(1, -1)}</code>
      if (p.startsWith('*') && p.length > 2) return <em key={`${key}-${i}`} className="text-slate-300">{p.slice(1, -1)}</em>
      return p
    })
  }
  const blocks = []
  let list = null
  text.split('\n').forEach((line, i) => {
    if (line.startsWith('- ')) {
      if (!list) { list = []; blocks.push({ type: 'ul', items: list }) }
      list.push(line.slice(2))
    } else if (line.startsWith('  ') && list) {
      list[list.length - 1] += '\n' + line.trim()
    } else {
      list = null
      if (line.trim()) blocks.push({ type: 'p', text: line.replace(/ {2}$/, ''), i })
    }
  })
  return (
    <div className="space-y-2 text-sm leading-relaxed text-slate-300">
      {blocks.map((b, i) => b.type === 'ul'
        ? <ul key={i} className="space-y-1 pl-4 list-disc marker:text-cyan-500">{b.items.map((it, j) => <li key={j}>{it.split('\n').map((l, k) => <div key={k}>{inline(l, `${i}-${j}-${k}`)}</div>)}</li>)}</ul>
        : <p key={i}>{inline(b.text, i)}</p>)}
    </div>
  )
}
