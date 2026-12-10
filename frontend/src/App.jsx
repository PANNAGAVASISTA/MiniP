import { Navigate, Route, Routes, useLocation } from 'react-router-dom'
import { ShieldOff } from 'lucide-react'
import { useAuth } from './auth'
import { canAccess, NAV, ROLE_META } from './roles'
import Layout from './components/Layout'
import { Card, Spinner } from './components/ui'
import Login from './pages/Login'
import Dashboard from './pages/Dashboard'
import LogIngestion from './pages/LogIngestion'
import ThreatDetection from './pages/ThreatDetection'
import Timeline from './pages/Timeline'
import EvidenceVault from './pages/EvidenceVault'
import Assistant from './pages/Assistant'
import Reports from './pages/Reports'
import UsersAdmin from './pages/UsersAdmin'
import Blueprint from './pages/Blueprint'

const PAGES = {
  '/dashboard': Dashboard, '/logs': LogIngestion, '/threats': ThreatDetection, '/timeline': Timeline,
  '/evidence': EvidenceVault, '/assistant': Assistant, '/reports': Reports, '/users': UsersAdmin, '/blueprint': Blueprint,
}

function Guard({ path, children }) {
  const { user } = useAuth()
  if (canAccess(user.role, path)) return children
  const allowed = NAV.find((n) => n.path === path)?.roles.map((r) => ROLE_META[r].label).join(', ')
  return (
    <Card className="max-w-lg mx-auto mt-16 p-8 text-center">
      <ShieldOff className="size-10 text-red-400 mx-auto mb-4" />
      <h2 className="text-lg font-semibold text-slate-100">403 · Access Denied</h2>
      <p className="text-sm text-slate-400 mt-2">Your role <b className="text-slate-200">{ROLE_META[user.role].label}</b> is not authorised for this module.</p>
      <p className="text-xs text-slate-500 mt-3 font-mono">Permitted roles: {allowed}</p>
    </Card>
  )
}

export default function App() {
  const { user, ready } = useAuth()
  const loc = useLocation()
  if (!ready) return <Spinner label="Restoring session…" />
  if (!user) return loc.pathname === '/login' ? <Login /> : <Navigate to="/login" replace state={{ from: loc.pathname }} />
  return (
    <Routes>
      <Route path="/login" element={<Navigate to="/dashboard" replace />} />
      <Route element={<Layout />}>
        {Object.entries(PAGES).map(([path, Page]) => (
          <Route key={path} path={path} element={<Guard path={path}><Page /></Guard>} />
        ))}
        <Route path="*" element={<Navigate to="/dashboard" replace />} />
      </Route>
    </Routes>
  )
}
