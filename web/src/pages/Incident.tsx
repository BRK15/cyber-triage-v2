import { useEffect, useReducer, useState } from 'react'
import { ArrowLeft, Bell, Clock, Database, Server } from 'lucide-react'
import { Link, useParams } from 'react-router-dom'
import { getIncident, listDatasets, streamIncident } from '../api'
import type { Incident as IncidentT, Status, Step, StreamEvent, Verdict } from '../api'
import { ApprovalBar } from '../components/ApprovalBar'
import { StatusBadge } from '../components/Badges'
import { Pipeline } from '../components/Pipeline'
import { Skeleton } from '../components/Skeleton'
import { Timeline } from '../components/Timeline'
import { VerdictCard } from '../components/VerdictCard'
import { pipeline } from '../lib/derive'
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

/** Seconds since `iso`, ticking every second while `running`. */
function useElapsed(iso: string | undefined, running: boolean) {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    if (!running) return
    const id = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(id)
  }, [running])
  if (!iso) return null
  const s = Math.max(0, Math.floor((now - Date.parse(iso)) / 1000))
  return `${String(Math.floor(s / 60)).padStart(2, '0')}:${String(s % 60).padStart(2, '0')}`
}

export function Incident() {
  const { id = '' } = useParams()
  const incident = useApi(() => getIncident(id), `incident:${id}`)
  const datasets = useApi(listDatasets, 'datasets')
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

  const data: IncidentT | undefined = incident.data
  const status = stream.status ?? data?.status ?? 'running'
  const running = status === 'running' || status === 'closing'
  const elapsed = useElapsed(data?.created, running)

  if (incident.loading && !data) {
    return (
      <div className="page">
        <Skeleton rows={1} height={72} />
        <div className="incident-grid">
          <Skeleton rows={6} height={56} />
          <Skeleton rows={3} height={120} />
        </div>
      </div>
    )
  }
  if (!data) {
    return (
      <div className="empty hud">
        <p className="mono">ERR :: incident not found or API unreachable</p>
        <p className="muted">{String(incident.error)}</p>
        <Link to="/incidents" className="btn">
          <ArrowLeft size={16} aria-hidden="true" /> Back to incidents
        </Link>
      </div>
    )
  }

  const verdict = stream.verdict ?? data.verdict
  const steps = stream.steps.length ? stream.steps : data.steps
  const title = datasets.data?.find((d) => d.dataset_id === data.dataset_id)?.title
  const hosts = [...new Set(data.alerts.map((a) => a.host))]

  return (
    <div className="page">
      <Link to="/incidents" className="crumb">
        <ArrowLeft size={16} aria-hidden="true" /> Incidents
      </Link>
      <header className="incident-head hud">
        <div className="incident-id">
          <p className="eyebrow">// incident</p>
          <h1 className="glow mono">{data.id}</h1>
          <p className="incident-title">{title ?? 'Mordor recording'}</p>
        </div>
        <dl className="facts">
          <div>
            <dt>
              <Database size={14} aria-hidden="true" /> Recording
            </dt>
            <dd className="mono">{data.dataset_id}</dd>
          </div>
          <div>
            <dt>
              <Bell size={14} aria-hidden="true" /> Sigma alerts
            </dt>
            <dd className="mono">{data.alerts.length}</dd>
          </div>
          <div>
            <dt>
              <Server size={14} aria-hidden="true" /> Hosts
            </dt>
            <dd className="mono">{hosts.length ? hosts.join(', ') : '—'}</dd>
          </div>
          <div>
            <dt>
              <Clock size={14} aria-hidden="true" /> {running ? 'Elapsed' : 'Started'}
            </dt>
            <dd className="mono">{running ? elapsed : new Date(data.created).toLocaleTimeString()}</dd>
          </div>
        </dl>
        <div aria-live="polite">
          <StatusBadge status={status} />
        </div>
      </header>

      <Pipeline stages={pipeline(status, Boolean(verdict), steps.length)} />

      {data.detection_miss && (
        <p className="notice tone-amber">Sigma raised no alerts: the agent triaged from raw events.</p>
      )}
      {data.error && (
        <p role="alert" className="error">
          Triage failed: {data.error}
        </p>
      )}

      <div className="incident-grid">
        <Timeline steps={steps} live={running} />
        <div className="side">
          {verdict ? (
            <>
              <VerdictCard verdict={verdict} />
              <ApprovalBar incidentId={data.id} status={status} actions={verdict.actions} onDecided={reload} />
            </>
          ) : (
            <section className="panel hud pending-verdict">
              <div className="radar" aria-hidden="true" />
              <p className="mono">{running ? 'Agent investigating: verdict pending' : 'No verdict was produced.'}</p>
            </section>
          )}
          {data.alerts.length > 0 && (
            <section className="panel hud" aria-label="Sigma alerts">
              <header className="panel-head">
                <h2>
                  <Bell size={16} aria-hidden="true" /> Sigma alerts
                </h2>
              </header>
              <ul className="alerts">
                {data.alerts.map((a) => (
                  <li key={`${a.rule_id}:${a.host}`}>
                    <span className={`lvl lvl-${a.level}`}>{a.level}</span>
                    <span className="alert-title">{a.title}</span>
                    <span className="muted small mono">
                      {a.host} · {a.event_refs.length} evt
                    </span>
                  </li>
                ))}
              </ul>
            </section>
          )}
        </div>
      </div>
    </div>
  )
}
