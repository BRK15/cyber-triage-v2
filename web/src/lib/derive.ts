// Pure view-model helpers: everything the pages compute from API data lives here, so it is testable.
import type { IncidentRow, Status } from '../api'

export type StageKey = 'detect' | 'investigate' | 'verdict' | 'approve' | 'closed'
export type StageState = 'done' | 'active' | 'todo' | 'failed'

export const STAGES: { key: StageKey; label: string }[] = [
  { key: 'detect', label: 'Detect' },
  { key: 'investigate', label: 'Investigate' },
  { key: 'verdict', label: 'Verdict' },
  { key: 'approve', label: 'Approve' },
  { key: 'closed', label: 'Closed' },
]

/** Where an incident is in Sigma → agent → verdict → human approval → response. */
export function pipeline(status: Status, hasVerdict: boolean, steps: number) {
  // index of the stage in progress (STAGES.length means all done)
  const current = {
    running: steps > 0 ? 1 : 0,
    awaiting_approval: 3,
    closing: 4,
    closed: STAGES.length,
    failed: hasVerdict ? 3 : 1,
  }[status]
  return STAGES.map((s, i) => ({
    ...s,
    state: (i < current ? 'done' : i > current ? 'todo' : status === 'failed' ? 'failed' : 'active') as StageState,
  }))
}

export function timeAgo(iso: string, now = Date.now()): string {
  const s = Math.max(0, Math.round((now - Date.parse(iso)) / 1000))
  if (s < 60) return `${s}s ago`
  if (s < 3600) return `${Math.floor(s / 60)}m ago`
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`
  return `${Math.floor(s / 86400)}d ago`
}

export function kpis(rows: IncidentRow[]) {
  const count = (pred: (r: IncidentRow) => boolean) => rows.filter(pred).length
  return {
    total: rows.length,
    active: count((r) => r.status === 'running' || r.status === 'closing'),
    awaiting: count((r) => r.status === 'awaiting_approval'),
    severe: count((r) => r.severity === 'critical' || r.severity === 'high'),
    closed: count((r) => r.status === 'closed'),
  }
}
