import { Check, Gavel, Radar, ScanSearch, ShieldCheck, UserCheck, X } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import type { StageKey, StageState } from '../lib/derive'

const ICON: Record<StageKey, LucideIcon> = {
  detect: Radar,
  investigate: ScanSearch,
  verdict: Gavel,
  approve: UserCheck,
  closed: ShieldCheck,
}

const STATE_TEXT: Record<StageState, string> = { done: 'done', active: 'in progress', todo: 'pending', failed: 'failed' }

/** Detect → Investigate → Verdict → Approve → Closed, with the live stage pulsing. */
export function Pipeline({ stages }: { stages: { key: StageKey; label: string; state: StageState }[] }) {
  return (
    <ol className="pipeline hud" aria-label="Triage progress">
      {stages.map((s) => {
        const Icon = s.state === 'done' ? Check : s.state === 'failed' ? X : ICON[s.key]
        return (
          <li key={s.key} className={`stage stage-${s.state}`} aria-current={s.state === 'active' ? 'step' : undefined}>
            <span className="stage-node">
              <Icon size={18} aria-hidden="true" />
            </span>
            <span className="stage-label">{s.label}</span>
            <span className="sr-only"> ({STATE_TEXT[s.state]})</span>
          </li>
        )
      })}
    </ol>
  )
}
