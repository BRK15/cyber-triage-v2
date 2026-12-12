import { useMemo, useState } from 'react'
import type { FormEvent } from 'react'
import { Activity, CheckCircle2, ChevronRight, Crosshair, Hourglass, Layers, Play, Search, Siren } from 'lucide-react'
import { Link, useNavigate } from 'react-router-dom'
import { createIncident, listDatasets, listIncidents } from '../api'
import type { Status } from '../api'
import { SeverityBadge, StatusBadge } from '../components/Badges'
import { KpiStrip } from '../components/Kpis'
import { Skeleton } from '../components/Skeleton'
import { tacticName } from '../lib/attack'
import { kpis, timeAgo } from '../lib/derive'
import { useApi } from '../useApi'

type Filter = 'all' | 'active' | 'awaiting' | 'closed' | 'failed'
const FILTERS: { key: Filter; label: string; match: (s: Status) => boolean }[] = [
  { key: 'all', label: 'All', match: () => true },
  { key: 'active', label: 'Active', match: (s) => s === 'running' || s === 'closing' },
  { key: 'awaiting', label: 'Awaiting', match: (s) => s === 'awaiting_approval' },
  { key: 'closed', label: 'Closed', match: (s) => s === 'closed' },
  { key: 'failed', label: 'Failed', match: (s) => s === 'failed' },
]

export function Incidents() {
  const incidents = useApi(listIncidents, 'incidents', 4000)
  const datasets = useApi(listDatasets, 'datasets')
  const [choice, setChoice] = useState('')
  const [starting, setStarting] = useState(false)
  const [startError, setStartError] = useState<string | null>(null)
  const [filter, setFilter] = useState<Filter>('all')
  const [query, setQuery] = useState('')
  const navigate = useNavigate()

  async function start(e: FormEvent) {
    e.preventDefault()
    if (!choice) return
    setStarting(true)
    setStartError(null)
    try {
      const { id } = await createIncident(choice)
      navigate(`/incidents/${id}`)
    } catch (err) {
      setStartError(String(err))
      setStarting(false)
    }
  }

  const rows = useMemo(() => incidents.data ?? [], [incidents.data])
  const titles = useMemo(
    () => Object.fromEntries((datasets.data ?? []).map((d) => [d.dataset_id, d.title])),
    [datasets.data],
  )
  const k = kpis(rows)
  const match = FILTERS.find((f) => f.key === filter)!.match
  const q = query.trim().toLowerCase()
  const shown = rows.filter(
    (r) =>
      match(r.status) &&
      (!q || [r.id, r.dataset_id, titles[r.dataset_id] ?? '', r.tactic_id ?? ''].some((v) => v.toLowerCase().includes(q))),
  )

  return (
    <div className="page">
      <header className="page-head">
        <div>
          <p className="eyebrow">// security operations</p>
          <h1 className="glow">
            Incidents<span className="caret" aria-hidden="true" />
          </h1>
        </div>
      </header>

      <KpiStrip
        items={[
          { label: 'Total', value: k.total, icon: Layers, tone: 'green' },
          { label: 'Investigating', value: k.active, icon: Activity, tone: 'cyan' },
          { label: 'Awaiting you', value: k.awaiting, icon: Hourglass, tone: 'amber', hint: k.awaiting ? 'needs a decision' : undefined },
          { label: 'High / critical', value: k.severe, icon: Siren, tone: 'red' },
          { label: 'Closed', value: k.closed, icon: CheckCircle2, tone: 'muted' },
        ]}
      />

      <form className="launch hud" onSubmit={start}>
        <div className="launch-title">
          <Crosshair size={18} aria-hidden="true" />
          <label htmlFor="dataset">Launch triage on an attack recording</label>
        </div>
        <div className="launch-row">
          <select id="dataset" value={choice} onChange={(e) => setChoice(e.target.value)} disabled={!datasets.data || starting}>
            <option value="">{datasets.data ? `Choose one of ${datasets.data.length} Mordor recordings…` : 'Loading recordings…'}</option>
            {datasets.data?.map((d) => (
              <option key={d.dataset_id} value={d.dataset_id}>
                {d.title} · {d.dataset_id}
              </option>
            ))}
          </select>
          <button type="submit" className="btn btn-primary" disabled={!choice || starting}>
            <Play size={16} aria-hidden="true" />
            {starting ? 'Deploying agent…' : 'Run triage'}
          </button>
        </div>
        {(startError || Boolean(datasets.error)) && (
          <p role="alert" className="error">
            {startError ?? `Could not load recordings: ${String(datasets.error)}`}
          </p>
        )}
      </form>

      <div className="toolbar">
        <div className="filters" role="group" aria-label="Filter by status">
          {FILTERS.map((f) => (
            <button
              key={f.key}
              type="button"
              className={`filter${filter === f.key ? ' on' : ''}`}
              aria-pressed={filter === f.key}
              onClick={() => setFilter(f.key)}
            >
              {f.label}
              <span className="filter-n">{rows.filter((r) => f.match(r.status)).length}</span>
            </button>
          ))}
        </div>
        <label className="search">
          <Search size={16} aria-hidden="true" />
          <span className="sr-only">Search incidents</span>
          <input
            type="search"
            placeholder="Search id, recording, tactic…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </label>
      </div>

      {incidents.loading && !incidents.data ? (
        <Skeleton rows={5} />
      ) : incidents.error && !incidents.data ? (
        <div className="empty hud">
          <p className="mono">ERR :: API unreachable: {String(incidents.error)}</p>
          <button type="button" className="btn" onClick={incidents.reload}>
            Retry
          </button>
        </div>
      ) : rows.length === 0 ? (
        <div className="empty hud">
          <p className="mono">&gt; no incidents in queue</p>
          <p className="muted">Launch triage on a recording above to deploy Sigma detection and the agent.</p>
        </div>
      ) : shown.length === 0 ? (
        <div className="empty hud">
          <p className="muted">No incidents match this filter.</p>
        </div>
      ) : (
        <div className="table-wrap hud">
          <table className="grid">
            <thead>
              <tr>
                <th scope="col">Incident</th>
                <th scope="col">Recording</th>
                <th scope="col">Status</th>
                <th scope="col">Severity</th>
                <th scope="col">Tactic</th>
                <th scope="col" className="num">
                  Alerts
                </th>
                <th scope="col">Started</th>
                <th scope="col">
                  <span className="sr-only">Open</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {shown.map((r, i) => (
                <tr
                  key={r.id}
                  className={`row sev-row-${r.severity ?? 'none'}`}
                  style={{ animationDelay: `${Math.min(i, 12) * 35}ms` }}
                  onClick={() => navigate(`/incidents/${r.id}`)}
                >
                  <td>
                    <Link to={`/incidents/${r.id}`} className="mono" onClick={(e) => e.stopPropagation()}>
                      {r.id}
                    </Link>
                  </td>
                  <td>
                    <div className="cell-title">{titles[r.dataset_id] ?? r.dataset_id}</div>
                    <div className="cell-sub mono">{r.dataset_id}</div>
                  </td>
                  <td>
                    <StatusBadge status={r.status} />
                  </td>
                  <td>
                    <SeverityBadge severity={r.severity} />
                  </td>
                  <td>
                    {r.tactic_id ? (
                      <>
                        <div className="cell-title">{tacticName(r.tactic_id)}</div>
                        <div className="cell-sub mono">{r.tactic_id}</div>
                      </>
                    ) : (
                      <span className="muted">—</span>
                    )}
                  </td>
                  <td className="num mono">{r.alerts}</td>
                  <td className="muted" title={new Date(r.created).toLocaleString()}>
                    {timeAgo(r.created)}
                  </td>
                  <td className="go" aria-hidden="true">
                    <ChevronRight size={18} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
