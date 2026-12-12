import type { Severity, Status } from '../api'

const STATUS_LABEL: Record<Status, string> = {
  running: 'Running',
  awaiting_approval: 'Awaiting approval',
  closing: 'Executing',
  closed: 'Closed',
  failed: 'Failed',
}

export function StatusBadge({ status }: { status: Status }) {
  return <span className={`badge status-${status}`}>{STATUS_LABEL[status]}</span>
}

export function SeverityBadge({ severity }: { severity: Severity | null | undefined }) {
  if (!severity) return <span className="muted">—</span>
  return <span className={`badge sev-${severity}`}>{severity}</span>
}
