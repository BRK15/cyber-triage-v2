import { useEffect, useReducer } from 'react'
import { Link, useParams } from 'react-router-dom'
import { getIncident, streamIncident } from '../api'
import type { Incident as IncidentT, Status, Step, StreamEvent, Verdict } from '../api'
import { ApprovalBar } from '../components/ApprovalBar'
import { StatusBadge } from '../components/Badges'
import { Timeline } from '../components/Timeline'
import { VerdictCard } from '../components/VerdictCard'
import { useApi } from '../useApi'

interface Live {
  steps: Step[]
  verdict: Verdict | null
  status: Status | null
}

function live(state: Live, e: StreamEvent | { type: 'clear' }): Live {
  switch (e.type) {
    case 'clear':
      return { steps: [], verdict: null, status: null }
    case 'reset':
      return { ...state, steps: [] }
    case 'step':
      return { ...state, steps: [...state.steps, e.step] }
    case 'verdict':
      return { ...state, verdict: e.verdict }
    case 'status':
      return { ...state, status: e.status }
  }
}

export function Incident() {
  const { id = '' } = useParams()
  const incident = useApi(() => getIncident(id), `incident:${id}`)
  const [stream, dispatch] = useReducer(live, { steps: [], verdict: null, status: null })
  const { reload } = incident

  useEffect(() => {
    dispatch({ type: 'clear' })
    return streamIncident(id, (e) => {
      dispatch(e)
      // Status changes carry new alerts / errors / verdict: refresh the full record.
      if (e.type === 'status') reload()
    })
  }, [id, reload])

  if (incident.loading && !incident.data) return <p className="muted">Loading incident…</p>
  if (!incident.data) {
    return (
      <div className="empty">
        <p>Incident not found or API unreachable: {String(incident.error)}</p>
        <Link to="/incidents">Back to incidents</Link>
      </div>
    )
  }

  const data: IncidentT = incident.data
  const status = stream.status ?? data.status
  const verdict = stream.verdict ?? data.verdict
  const running = status === 'running' || status === 'closing'

  return (
    <>
      <div className="page-head">
        <div>
          <Link to="/incidents" className="crumb">
            ← Incidents
          </Link>
          <h1>
            <code>{data.id}</code>
          </h1>
          <p className="muted">
            Recording <code>{data.dataset_id}</code> · {data.alerts.length} Sigma alert
            {data.alerts.length === 1 ? '' : 's'}
            {data.detection_miss && ' · detection miss: agent worked from raw events'}
          </p>
        </div>
        <StatusBadge status={status} />
      </div>
      {data.error && (
        <p role="alert" className="error">
          Triage failed: {data.error}
        </p>
      )}
      <div className="incident-grid">
        <Timeline steps={stream.steps.length ? stream.steps : data.steps} live={running} />
        <div className="side">
          {verdict ? (
            <>
              <VerdictCard verdict={verdict} />
              <ApprovalBar incidentId={data.id} status={status} actions={verdict.actions} onDecided={reload} />
            </>
          ) : (
            <section className="panel">
              <h2>Verdict</h2>
              <p className="muted">{running ? 'The agent is still investigating.' : 'No verdict was produced.'}</p>
            </section>
          )}
          {data.alerts.length > 0 && (
            <section className="panel" aria-label="Sigma alerts">
              <h2>Sigma alerts</h2>
              <ul className="alerts">
                {data.alerts.map((a) => (
                  <li key={`${a.rule_id}:${a.host}`}>
                    <span className={`lvl lvl-${a.level}`}>{a.level}</span> {a.title}
                    <span className="muted">
                      {' '}
                      · {a.host} · {a.event_refs.length} event{a.event_refs.length === 1 ? '' : 's'}
                    </span>
                  </li>
                ))}
              </ul>
            </section>
          )}
        </div>
      </div>
    </>
  )
}
