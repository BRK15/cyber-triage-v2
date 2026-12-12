import { useRef, useState } from 'react'
import { ApiError, decide as apiDecide } from '../api'
import type { Decision, Incident, ProposedAction, Status } from '../api'

const ACTION_LABEL: Record<ProposedAction['kind'], string> = {
  isolate_host: 'Isolate host',
  disable_account: 'Disable account',
  kill_process: 'Kill process',
  block_ip: 'Block IP',
  block_hash: 'Block hash',
}

interface Props {
  incidentId: string
  status: Status
  actions: ProposedAction[]
  decide?: (id: string, decision: Decision) => Promise<Incident | void>
  onDecided?: (incident: Incident | void) => void
}

/** Proposed response actions with Approve/Reject. Nothing executes until a human decides. */
export function ApprovalBar({ incidentId, status, actions, decide = apiDecide, onDecided }: Props) {
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const inFlight = useRef(false) // blocks a second click before React re-renders the disabled state

  async function submit(approved: boolean) {
    if (inFlight.current) return
    inFlight.current = true
    setPending(true)
    setError(null)
    try {
      const result = await decide(incidentId, { approved, channel: 'dashboard' })
      onDecided?.(result)
    } catch (e) {
      setError(e instanceof ApiError && e.status === 409 ? 'Already decided' : `Decision failed: ${String(e)}`)
    } finally {
      inFlight.current = false
      setPending(false)
    }
  }

  return (
    <section className="approval" aria-label="Response actions">
      <h2>Proposed actions</h2>
      {actions.length === 0 ? (
        <p className="muted">The agent proposed no response actions.</p>
      ) : (
        <ul className="actions">
          {actions.map((a) => (
            <li key={`${a.kind}:${a.target}`}>
              <span className="action-kind">{ACTION_LABEL[a.kind]}</span>
              <code>{a.target}</code>
              <span className="muted">{a.reason}</span>
            </li>
          ))}
        </ul>
      )}
      {status === 'awaiting_approval' && (
        <div className="approval-buttons">
          <button type="button" className="approve" disabled={pending} onClick={() => submit(true)}>
            Approve
          </button>
          <button type="button" className="reject" disabled={pending} onClick={() => submit(false)}>
            Reject
          </button>
          {pending && <span className="muted">Sending…</span>}
        </div>
      )}
      {error && (
        <p role="alert" className="error">
          {error}
        </p>
      )}
    </section>
  )
}
