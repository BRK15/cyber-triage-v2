import { useState } from 'react'
import type { FormEvent } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { createIncident, listDatasets, listIncidents } from '../api'
import { SeverityBadge, StatusBadge } from '../components/Badges'
import { useApi } from '../useApi'

const fmtTime = (iso: string) =>
  new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })

export function Incidents() {
  const incidents = useApi(listIncidents, 'incidents', 4000)
  const datasets = useApi(listDatasets, 'datasets')
  const [choice, setChoice] = useState('')
  const [starting, setStarting] = useState(false)
  const [startError, setStartError] = useState<string | null>(null)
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

  const rows = incidents.data ?? []
  return (
    <>
      <div className="page-head">
        <h1>Incidents</h1>
        <form className="triage-form" onSubmit={start}>
          <label htmlFor="dataset">Triage a recording</label>
          <select
            id="dataset"
            value={choice}
            onChange={(e) => setChoice(e.target.value)}
            disabled={!datasets.data || starting}
          >
            <option value="">{datasets.data ? 'Choose a Mordor recording…' : 'Loading recordings…'}</option>
            {datasets.data?.map((d) => (
              <option key={d.dataset_id} value={d.dataset_id}>
                {d.title} ({d.dataset_id})
              </option>
            ))}
          </select>
          <button type="submit" className="primary" disabled={!choice || starting}>
            {starting ? 'Starting…' : 'Triage'}
          </button>
        </form>
      </div>
      {(startError || datasets.error) && (
        <p role="alert" className="error">
          {startError ?? `Could not load recordings: ${String(datasets.error)}`}
        </p>
      )}

      {incidents.loading && !incidents.data ? (
        <p className="muted">Loading incidents…</p>
      ) : incidents.error && !incidents.data ? (
        <div className="empty">
          <p>Could not reach the API: {String(incidents.error)}</p>
          <button type="button" onClick={incidents.reload}>
            Retry
          </button>
        </div>
      ) : rows.length === 0 ? (
        <div className="empty">
          <p>No incidents yet.</p>
          <p className="muted">Pick a recording above to run Sigma detection and the triage agent on it.</p>
        </div>
      ) : (
        <table className="incidents">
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
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.id}>
                <td>
                  <Link to={`/incidents/${r.id}`}>
                    <code>{r.id}</code>
                  </Link>
                </td>
                <td>
                  <code>{r.dataset_id}</code>
                </td>
                <td>
                  <StatusBadge status={r.status} />
                </td>
                <td>
                  <SeverityBadge severity={r.severity} />
                </td>
                <td>{r.tactic_id ? <code>{r.tactic_id}</code> : <span className="muted">—</span>}</td>
                <td className="num">{r.alerts}</td>
                <td className="muted">{fmtTime(r.created)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  )
}
