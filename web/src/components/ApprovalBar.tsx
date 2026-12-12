import { useRef, useState } from 'react'
import { Ban, Check, FileX2, Loader2, OctagonX, ShieldAlert, Unplug, UserX, X } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { ApiError, decide as apiDecide } from '../api'
import type { Decision, Incident, ProposedAction, Status } from '../api'

const ACTION: Record<ProposedAction['kind'], { label: string; icon: LucideIcon }> = {
  isolate_host: { label: 'Isolate host', icon: Unplug },
  disable_account: { label: 'Disable account', icon: UserX },
  kill_process: { label: 'Kill process', icon: OctagonX },
  block_ip: { label: 'Block IP', icon: Ban },
  block_hash: { label: 'Block hash', icon: FileX2 },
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
  const [pending, setPending] = useState<'approve' | 'reject' | null>(null)
  const [error, setError] = useState<string | null>(null)
  const inFlight = useRef(false) // blocks a second click before React re-renders the disabled state

  async function submit(approved: boolean) {
    if (inFlight.current) return
    inFlight.current = true
    setPending(approved ? 'approve' : 'reject')
    setError(null)
    try {
      const result = await decide(incidentId, { approved, channel: 'dashboard' })
      onDecided?.(result)
    } catch (e) {
      setError(e instanceof ApiError && e.status === 409 ? 'Already decided' : `Decision failed: ${String(e)}`)
    } finally {
      inFlight.current = false
      setPending(null)
    }
  }

  const awaiting = status === 'awaiting_approval'
  return (
    <section className={`panel hud approval${awaiting ? ' awaiting' : ''}`} aria-label="Response actions">
      <header className="panel-head">
        <h2>
          <ShieldAlert size={16} aria-hidden="true" /> Response
        </h2>
        {awaiting && <span className="tag tone-amber">Human approval required</span>}
        {status === 'closed' && <span className="tag tone-green">Decided</span>}
      </header>
      {actions.length === 0 ? (
        <p className="muted">The agent proposed no response actions.</p>
      ) : (
        <ul className="actions">
          {actions.map((a) => {
            const { label, icon: Icon } = ACTION[a.kind]
            return (
              <li key={`${a.kind}:${a.target}`}>
                <span className="action-icon" aria-hidden="true">
                  <Icon size={16} />
                </span>
                <div>
                  <div className="action-title">
                    {label} <code>{a.target}</code>
                  </div>
                  <p className="muted">{a.reason}</p>
                </div>
              </li>
            )
          })}
        </ul>
      )}
      {awaiting && (
        <div className="approval-buttons">
          <button type="button" className="btn btn-approve" disabled={pending !== null} onClick={() => submit(true)}>
            {pending === 'approve' ? <Loader2 size={16} className="spin" aria-hidden="true" /> : <Check size={16} aria-hidden="true" />}
            Approve
          </button>
          <button type="button" className="btn btn-reject" disabled={pending !== null} onClick={() => submit(false)}>
            {pending === 'reject' ? <Loader2 size={16} className="spin" aria-hidden="true" /> : <X size={16} aria-hidden="true" />}
            Reject
          </button>
          <span className="muted small">Actions are simulated: nothing real is touched.</span>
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
