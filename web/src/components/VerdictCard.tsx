import { Crosshair, ExternalLink, FileSearch } from 'lucide-react'
import type { Verdict } from '../api'
import { attackUrl, tacticName } from '../lib/attack'
import { SeverityBadge } from './Badges'

const EVIDENCE_SHOWN = 12
const LEVELS = ['low', 'medium', 'high', 'critical'] as const

/** The agent's structured verdict: tactic, top techniques with confidence, severity, evidence. */
export function VerdictCard({ verdict }: { verdict: Verdict }) {
  const extra = verdict.evidence.length - EVIDENCE_SHOWN
  const level = LEVELS.indexOf(verdict.severity)
  return (
    <section className={`panel hud verdict edge-${verdict.severity}`} aria-label="Verdict">
      <header className="panel-head">
        <h2>
          <Crosshair size={16} aria-hidden="true" /> Verdict
        </h2>
        <SeverityBadge severity={verdict.severity} />
      </header>

      <div className="threat" aria-hidden="true">
        <span className="threat-label">Threat level</span>
        <div className="threat-meter">
          {LEVELS.map((l, i) => (
            <i key={l} className={i <= level ? `on lvl-${verdict.severity}` : undefined} />
          ))}
        </div>
      </div>

      <a className="tactic" href={attackUrl(verdict.tactic_id)} target="_blank" rel="noreferrer">
        <span className="tactic-id">{verdict.tactic_id}</span>
        <span className="tactic-name">{tacticName(verdict.tactic_id)}</span>
        <ExternalLink size={14} aria-hidden="true" />
        <span className="sr-only">(opens MITRE ATT&CK)</span>
      </a>

      <h3>Techniques</h3>
      <ul className="techniques">
        {verdict.techniques.map((t, i) => {
          const pct = Math.round(t.confidence * 100)
          return (
            <li key={t.technique_id}>
              <a href={attackUrl(t.technique_id)} target="_blank" rel="noreferrer">
                <code>{t.technique_id}</code>
              </a>
              <span
                className="bar"
                role="meter"
                aria-label={`${t.technique_id} confidence`}
                aria-valuemin={0}
                aria-valuemax={100}
                aria-valuenow={pct}
              >
                <span style={{ transform: `scaleX(${t.confidence})`, animationDelay: `${i * 120}ms` }} />
              </span>
              <span className="pct">{pct}%</span>
            </li>
          )
        })}
      </ul>

      <p className="summary">{verdict.summary}</p>

      <h3>
        <FileSearch size={14} aria-hidden="true" /> Evidence ({verdict.evidence.length})
      </h3>
      {verdict.evidence.length === 0 ? (
        <p className="muted">No event references cited.</p>
      ) : (
        <ul className="chips">
          {verdict.evidence.slice(0, EVIDENCE_SHOWN).map((ref) => (
            <li key={ref}>
              <code className="chip">{ref.split(':').pop()}</code>
            </li>
          ))}
          {extra > 0 && <li className="muted">+{extra} more</li>}
        </ul>
      )}
    </section>
  )
}
