import { BookOpen, Flag, Globe, History, Radar, Search, Terminal } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import type { Step } from '../api'

const TOOL: Record<string, { icon: LucideIcon; verb: string }> = {
  sigma: { icon: Radar, verb: 'Sigma detection' },
  search_events: { icon: Search, verb: 'Searched event logs' },
  threat_intel: { icon: Globe, verb: 'Threat intel lookup' },
  search_playbooks: { icon: BookOpen, verb: 'Consulted ATT&CK playbooks' },
  similar_incidents: { icon: History, verb: 'Recalled similar incidents' },
  finish: { icon: Flag, verb: 'Submitted verdict' },
}

function argChips(args: Record<string, unknown>): string[] {
  const out: string[] = []
  for (const [k, v] of Object.entries(args)) {
    if (v === null || v === undefined || v === '') continue
    if (k === 'filters' && v && typeof v === 'object') {
      for (const [fk, fv] of Object.entries(v)) out.push(`${fk}=${String(fv)}`)
    } else if (typeof v !== 'object') {
      out.push(`${k}=${String(v)}`)
    }
  }
  return out.map((c) => (c.length > 60 ? `${c.slice(0, 57)}…` : c)).slice(0, 6)
}

/** The agent's tool calls in order, as they stream in. */
export function Timeline({ steps, live }: { steps: Step[]; live: boolean }) {
  return (
    <section className="panel hud timeline" aria-label="Agent timeline">
      <header className="panel-head">
        <h2>
          <Terminal size={16} aria-hidden="true" /> Agent trace
        </h2>
        {live ? (
          <span className="live" role="status">
            <span className="live-dot" aria-hidden="true" /> LIVE
          </span>
        ) : (
          <span className="muted mono">{steps.length} steps</span>
        )}
      </header>
      {steps.length === 0 ? (
        <p className="terminal-line">
          {live ? 'Booting agent, waiting for first tool call' : 'No steps recorded.'}
          {live && <span className="caret" aria-hidden="true" />}
        </p>
      ) : (
        <ol className="trace">
          {steps.map((s, i) => {
            const meta = TOOL[s.tool] ?? { icon: Terminal, verb: s.tool }
            const Icon = meta.icon
            const latest = live && i === steps.length - 1
            return (
              // Steps are append-only and replayed in order, so the index is a stable key.
              <li key={i} className={latest ? 'latest' : undefined}>
                <span className="trace-node" aria-hidden="true">
                  <Icon size={14} />
                </span>
                <div className="trace-body">
                  <div className="trace-title">
                    <span className="trace-n">{String(i + 1).padStart(2, '0')}</span>
                    <span>{meta.verb}</span>
                    <code className="trace-tool">{s.tool}</code>
                  </div>
                  {argChips(s.args).length > 0 && (
                    <div className="chips">
                      {argChips(s.args).map((c) => (
                        <code key={c} className="chip">
                          {c}
                        </code>
                      ))}
                    </div>
                  )}
                  {s.summary && (
                    <p className="trace-summary">
                      {s.summary}
                      {latest && <span className="caret" aria-hidden="true" />}
                    </p>
                  )}
                </div>
              </li>
            )
          })}
        </ol>
      )}
    </section>
  )
}
