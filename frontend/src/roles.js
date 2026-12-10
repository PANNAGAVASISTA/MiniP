import { LayoutDashboard, Upload, ShieldAlert, GitCommitVertical, Vault, Bot, FileText, Users, Network } from 'lucide-react'

export const ROLE_META = {
  admin: { label: 'Administrator', short: 'Admin', color: 'text-fuchsia-300 bg-fuchsia-500/10 border-fuchsia-500/30' },
  analyst: { label: 'Security Analyst', short: 'Analyst', color: 'text-cyan-300 bg-cyan-500/10 border-cyan-500/30' },
  investigator: { label: 'Forensics Investigator', short: 'Investigator', color: 'text-emerald-300 bg-emerald-500/10 border-emerald-500/30' },
  manager: { label: 'IT Manager', short: 'Manager', color: 'text-amber-300 bg-amber-500/10 border-amber-500/30' },
}

export const ALL_ROLES = ['admin', 'analyst', 'investigator', 'manager']

export const NAV = [
  { path: '/dashboard', label: 'Overview Dashboard', icon: LayoutDashboard, roles: ALL_ROLES, section: 'Operations' },
  { path: '/logs', label: 'Log Ingestion', icon: Upload, roles: ['admin', 'analyst'], section: 'Operations', fr: 'FR-02' },
  { path: '/threats', label: 'Threat Detection', icon: ShieldAlert, roles: ['admin', 'analyst'], section: 'Operations', fr: 'FR-03' },
  { path: '/timeline', label: 'Incident Timeline', icon: GitCommitVertical, roles: ['admin', 'analyst', 'investigator'], section: 'Operations', fr: 'FR-04' },
  { path: '/evidence', label: 'Evidence Vault', icon: Vault, roles: ['admin', 'investigator'], section: 'Forensics', fr: 'FR-05/06' },
  { path: '/assistant', label: 'AI Investigation Assistant', icon: Bot, roles: ['admin', 'manager'], section: 'Forensics', fr: 'FR-08' },
  { path: '/reports', label: 'Investigation Reports', icon: FileText, roles: ['admin', 'manager'], section: 'Forensics', fr: 'FR-07' },
  { path: '/users', label: 'User & Role Management', icon: Users, roles: ['admin'], section: 'Administration', fr: 'FR-01' },
  { path: '/blueprint', label: 'System Blueprint', icon: Network, roles: ALL_ROLES, section: 'Administration' },
]

export const canAccess = (role, path) => NAV.find((n) => path.startsWith(n.path))?.roles.includes(role) ?? false
