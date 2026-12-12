import { AlertOctagon, CheckCircle2, CircleDashed, Hourglass, Loader2, TriangleAlert } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import type { Severity, Status } from '../api'

const STATUS: Record<Status, { label: string; icon: LucideIcon; tone: string }> = {
  running: { label: 'Investigating', icon: Loader2, tone: 'cyan' },
  awaiting_approval: { label: 'Awaiting approval', icon: Hourglass, tone: 'amber' },
  closing: { label: 'Executing', icon: Loader2, tone: 'cyan' },
  closed: { label: 'Closed', icon: CheckCircle2, tone: 'green' },
  failed: { label: 'Failed', icon: AlertOctagon, tone: 'red' },
}

export function StatusBadge({ status }: { status: Status }) {
  const { label, icon: Icon, tone } = STATUS[status]
  const spinning = status === 'running' || status === 'closing'
  return (
    <span className={`badge tone-${tone}`}>
      <Icon size={14} aria-hidden="true" className={spinning ? 'spin' : undefined} />
      {label}
    </span>
  )
}

const SEV_BARS: Record<Severity, number> = { low: 1, medium: 2, high: 3, critical: 4 }

/** Severity as text + a 4-segment bar, so it never relies on colour alone. */
export function SeverityBadge({ severity }: { severity: Severity | null | undefined }) {
  if (!severity) {
    return (
      <span className="sev sev-none">
        <CircleDashed size={14} aria-hidden="true" /> —
      </span>
    )
  }
  return (
    <span className={`sev sev-${severity}`}>
      <span className="sev-bars" aria-hidden="true">
        {[1, 2, 3, 4].map((n) => (
          <i key={n} className={n <= SEV_BARS[severity] ? 'on' : undefined} />
        ))}
      </span>
      {severity === 'critical' && <TriangleAlert size={14} aria-hidden="true" />}
      {severity}
    </span>
  )
}
