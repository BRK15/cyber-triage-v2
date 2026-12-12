import type { Verdict } from '../api'
import { SeverityBadge } from './Badges'

const EVIDENCE_SHOWN = 12

const attackUrl = (id: string) =>
  id.startsWith('TA')
    ? `https://attack.mitre.org/tactics/${id}/`
    : `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`

/** The agent's structured verdict: tactic, top techniques with confidence, severity, evidence. */
export function VerdictCard({ verdict }: { verdict: Verdict }) {
  const extra = verdict.evidence.length - EVIDENCE_SHOWN
  return (
    <section className={`panel verdict sev-edge-${verdict.severity}`} aria-label="Verdict">
      <div className="verdict-head">
        <h2>Verdict</h2>
        <SeverityBadge severity={verdict.severity} />
      </div>
      <dl className="verdict-grid">
        <dt>Tactic</dt>
        <dd>
          <a href={attackUrl(verdict.tactic_id)} target="_blank" rel="noreferrer">
            <code>{verdict.tactic_id}</code>
          </a>
        </dd>
        <dt>Techniques</dt>
        <dd>
          <ul className="techniques">
            {verdict.techniques.map((t) => (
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
                  aria-valuenow={Math.round(t.confidence * 100)}
                >
                  <span style={{ width: `${t.confidence * 100}%` }} />
                </span>
                <span className="pct">{Math.round(t.confidence * 100)}%</span>
              </li>
            ))}
          </ul>
        </dd>
      </dl>
      <p className="summary">{verdict.summary}</p>
      <h3>Evidence</h3>
      {verdict.evidence.length === 0 ? (
        <p className="muted">No event references cited.</p>
      ) : (
        <ul className="evidence">
          {verdict.evidence.slice(0, EVIDENCE_SHOWN).map((ref) => (
            <li key={ref}>
              <code>{ref}</code>
            </li>
          ))}
          {extra > 0 && <li className="muted">+{extra} more</li>}
        </ul>
      )}
    </section>
  )
}
