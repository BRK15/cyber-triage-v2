import { BarChart3, Cpu, ShieldHalf } from 'lucide-react'
import { NavLink, Navigate, Route, Routes } from 'react-router-dom'
import { health } from './api'
import { Eval } from './pages/Eval'
import { Incident } from './pages/Incident'
import { Incidents } from './pages/Incidents'
import { useApi } from './useApi'

function SystemStatus() {
  const api = useApi(health, 'health', 10_000)
  const online = api.data?.status === 'ok' && !api.error
  return (
    <div className="sys" role="status" aria-live="polite">
      <div className="sys-row">
        <span className={`sys-dot ${online ? 'on' : api.loading ? '' : 'off'}`} aria-hidden="true" />
        API {online ? 'online' : api.loading ? 'connecting' : 'offline'}
      </div>
      <div className="sys-row muted">
        <Cpu size={13} aria-hidden="true" /> agent mode A · single
      </div>
    </div>
  )
}

export default function App() {
  return (
    <div className="shell">
      <a href="#main" className="skip-link" onClick={(e) => (e.preventDefault(), document.getElementById('main')?.focus())}>
        Skip to content
      </a>
      <aside className="sidebar">
        <div className="brand" aria-label="Cyber Triage">
          <span className="brand-mark" aria-hidden="true">
            <ShieldHalf size={20} />
          </span>
          <span className="brand-text glitch" data-text="CYBER_TRIAGE">
            CYBER_TRIAGE
          </span>
        </div>
        <nav aria-label="Main">
          <NavLink to="/incidents">
            <ShieldHalf size={18} aria-hidden="true" /> Incidents
          </NavLink>
          <NavLink to="/eval">
            <BarChart3 size={18} aria-hidden="true" /> Eval
          </NavLink>
        </nav>
        <SystemStatus />
      </aside>
      <main id="main" tabIndex={-1}>
        <Routes>
          <Route path="/" element={<Navigate to="/incidents" replace />} />
          <Route path="/incidents" element={<Incidents />} />
          <Route path="/incidents/:id" element={<Incident />} />
          <Route path="/eval" element={<Eval />} />
          <Route
            path="*"
            element={
              <div className="empty hud">
                <p className="mono">ERR 404 :: route not found</p>
              </div>
            }
          />
        </Routes>
      </main>
    </div>
  )
}
