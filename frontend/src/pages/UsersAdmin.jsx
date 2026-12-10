import { useEffect, useState } from 'react'
import { Users, UserPlus, Trash2, Check, X } from 'lucide-react'
import { api } from '../api'
import { useAuth } from '../auth'
import { useToast } from '../components/Toast'
import { ALL_ROLES, NAV, ROLE_META } from '../roles'
import { Badge, Button, Card, CardHeader, Mono, PageHeader, Spinner, cx } from '../components/ui'

const EMPTY = { username: '', email: '', password: '', role: 'analyst' }

export default function UsersAdmin() {
  const { user: me } = useAuth()
  const toast = useToast()
  const [users, setUsers] = useState(null)
  const [form, setForm] = useState(EMPTY)
  const [busy, setBusy] = useState(false)

  const load = () => api('/users').then(setUsers).catch((e) => toast(e.message, 'error'))
  useEffect(() => { load() }, []) // eslint-disable-line react-hooks/exhaustive-deps

  const create = async (e) => {
    e.preventDefault()
    setBusy(true)
    try { const u = await api('/users', { method: 'POST', body: form }); toast(`${u.username} created as ${ROLE_META[u.role].label}`, 'success'); setForm(EMPTY); load() }
    catch (err) { toast(err.message, 'error') } finally { setBusy(false) }
  }
  const changeRole = async (u, role) => {
    try { await api(`/users/${u.id}/role`, { method: 'PATCH', body: { role } }); toast(`${u.username} is now ${ROLE_META[role].label}`, 'success'); load() }
    catch (err) { toast(err.message, 'error') }
  }
  const remove = async (u) => {
    if (!window.confirm(`Delete user ${u.username}?`)) return
    try { await api(`/users/${u.id}`, { method: 'DELETE' }); toast(`${u.username} deleted`, 'info'); load() }
    catch (err) { toast(err.message, 'error') }
  }

  const input = 'w-full rounded-lg border border-line-strong bg-ink-950/60 px-3 py-2 text-sm text-slate-100 outline-none focus:border-cyan-500/60 placeholder:text-slate-600'

  return (
    <>
      <PageHeader tag="FR-01 · UC-05 · NFR-03" title="User & Role Management" subtitle="Administer accounts and role assignments. Roles drive both UI navigation and server-side API authorisation." />
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <Card className="xl:col-span-2">
          <CardHeader icon={Users} title="Accounts" subtitle="users table" />
          {!users ? <Spinner /> : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead className="text-xs text-slate-500 border-b border-line"><tr>{['ID', 'Username', 'Email', 'Role', ''].map((h) => <th key={h} className="px-5 py-2.5 text-left font-medium">{h}</th>)}</tr></thead>
                <tbody className="divide-y divide-line">
                  {users.map((u) => (
                    <tr key={u.id} className="hover:bg-ink-800/40">
                      <td className="px-5 py-3"><Mono className="text-slate-500">#{u.id}</Mono></td>
                      <td className="px-5 py-3"><Mono className="text-slate-200">{u.username}</Mono>{u.id === me.id && <span className="ml-2 text-[10px] text-cyan-400">(you)</span>}</td>
                      <td className="px-5 py-3 text-slate-400">{u.email}</td>
                      <td className="px-5 py-3">
                        <select value={u.role} disabled={u.id === me.id} onChange={(e) => changeRole(u, e.target.value)}
                          className={cx('rounded-md border px-2 py-1 text-xs outline-none disabled:opacity-70', ROLE_META[u.role].color)}>
                          {ALL_ROLES.map((r) => <option key={r} value={r}>{ROLE_META[r].label}</option>)}
                        </select>
                      </td>
                      <td className="px-5 py-3 text-right">{u.id !== me.id && <Button size="sm" variant="danger" icon={Trash2} onClick={() => remove(u)}>Delete</Button>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>

        <Card>
          <CardHeader icon={UserPlus} title="Create account" subtitle="Password stored as PBKDF2-SHA256 hash" />
          <form className="p-5 space-y-3" onSubmit={create}>
            <input className={input} placeholder="username" required value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} />
            <input className={input} placeholder="email" type="email" required value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} />
            <input className={input} placeholder="password (min 8 chars)" type="password" required minLength={8} value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} />
            <select className={input} value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
              {ALL_ROLES.map((r) => <option key={r} value={r}>{ROLE_META[r].label}</option>)}
            </select>
            <Button type="submit" variant="primary" className="w-full" icon={UserPlus} loading={busy}>Create user</Button>
          </form>
        </Card>
      </div>

      <Card className="mt-4">
        <CardHeader title="Role-based access matrix" subtitle="Enforced in the React router and in FastAPI dependencies (require_roles)" />
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="text-xs text-slate-500 border-b border-line"><tr><th className="px-5 py-2.5 text-left font-medium">Module</th>{ALL_ROLES.map((r) => <th key={r} className="px-5 py-2.5 text-center"><Badge className={ROLE_META[r].color}>{ROLE_META[r].short}</Badge></th>)}</tr></thead>
            <tbody className="divide-y divide-line">
              {NAV.map((n) => (
                <tr key={n.path}>
                  <td className="px-5 py-2.5 text-slate-300">{n.label}</td>
                  {ALL_ROLES.map((r) => <td key={r} className="px-5 py-2.5 text-center">{n.roles.includes(r) ? <Check className="size-4 text-emerald-400 inline" /> : <X className="size-4 text-slate-700 inline" />}</td>)}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </>
  )
}
